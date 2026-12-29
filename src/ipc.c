/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ipc.h"
#include "clock_page.h"
#include "ea01_gate.h"
#include "ea01_pending.h"
#include "ea01_ref.h"
#include "region.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
static const ipm_ea01_result_t completed = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};

static void collect(ipm_ipc_t *ipc, bool cancel);

/* 未配信分だけを破棄する。送信済みの予算と受領票は変更しない。 */
static void discard_pending(ipm_ipc_t *ipc) {
	if (!ipc->pending.serial) return;
	memset(ipc->snapshot, 0, sizeof(ipc->snapshot));
	ipc->pending = (ipm_ipc_message_t){0};
}

/* 両端から同時に停止されても、旧メッセージを再公開しない。 */
static bool close_channel(void *context, ipm_ea01_ref_t channel) {
	ipm_ipc_t *ipc = context;
	if (!same_ref(channel, ipc->channel)) return false;
	if (__atomic_exchange_n(&ipc->closed, true, __ATOMIC_ACQ_REL)) return true;
	discard_pending(ipc);
	collect(ipc, true);
	return true;
}

static ipm_ea01_control_phase_t stopped(void *context, ipm_ea01_ref_t channel) {
	const ipm_ipc_t *ipc = context;
	if (!same_ref(ipc->channel, channel) || !__atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE))
		return IpmEa01ControlBlocked;
	return ipc->awaiting ? IpmEa01ControlDraining : IpmEa01ControlStopped;
}

/* 受付と直列化された主体終了処理から呼ぶ。受領票が不明なら記録を残す。 */
bool ipm_ipc_stop(ipm_ipc_t *ipc) {
	if (!ipc || !ipc->bound) return false;
	const bool closed = __atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE);
	if (!close_channel(ipc, ipc->channel)) return false;
	/* 初回の遮断で取消を依頼した。未確認なら次の照会まで待つ。 */
	if (!closed && ipc->awaiting && ipc->receipt == IpmIpcUnknown) return false;
	if (ipc->awaiting && !ipm_ipc_poll(ipc)) return false;
	return !ipc->pending.serial && stopped(ipc, ipc->channel) == IpmEa01ControlStopped;
}

/* 停止の進行状態は変わるが、停止・照会の権限と台帳の予約は登録時に固定する。 */
static ipm_ipc_endpoint_t endpoint(const ipm_ea01_scope_config_t *side) {
	const ipm_ea01_control_record_t *control = side->controls.records;
	return (ipm_ipc_endpoint_t){
		.scope = side->scope, .owner = side->owner, .recipient = side->recipient,
		.epoch = side->reference_epoch, .records = side->records, .envelopes = side->envelopes,
		.count = side->count, .capacity = side->envelope_capacity, .control = control,
		.id = control->id, .stopper = control->stopper, .observer = control->observer};
}

static bool registered(const ipm_ipc_endpoint_t *saved, const ipm_ea01_scope_config_t *side,
		       ipm_ea01_ref_t channel) {
	const ipm_ea01_control_record_t *control = side->controls.records;
	return same_ref(saved->scope, side->scope) && same_ref(saved->owner, side->owner) &&
	       same_ref(saved->recipient, side->recipient) && saved->epoch == side->reference_epoch &&
	       saved->records == side->records && saved->envelopes == side->envelopes &&
	       saved->count == side->count && saved->capacity == side->envelope_capacity &&
	       side->controls.count == 1 && saved->control == control && same_ref(control->target, channel) &&
	       same_ref(saved->id, control->id) && same_ref(saved->stopper, control->stopper) &&
	       same_ref(saved->observer, control->observer);
}

static bool original_registration(const ipm_ipc_t *ipc) {
	return registered(&ipc->sender, &ipc->source.config, ipc->channel) &&
	       registered(&ipc->receiver, &ipc->target.config, ipc->channel) &&
	       ipc->storage == ipc->policy.storage && ipc->capacity == ipc->policy.capacity &&
	       same_ref(ipc->channel, ipc->policy.channel) && same_ref(ipc->buffer, ipc->policy.buffer);
}

/* 旧 ControlId の照会には制御記録だけを残す。全通番の ACK 後は新規受理できない。 */
static bool final_ack(const ipm_ea01_scope_t *scope) {
	const ipm_ea01_control_record_t *control = scope->config.controls.records;
	if (scope->retired_through != UINT64_MAX || !control->closed ||
	    control->phase != IpmEa01ControlStopped) return false;
	for (size_t i = 0; i < scope->config.count; ++i) {
		if (scope->config.records[i].serial) return false;
	}
	return true;
}

static void release_endpoint(ipm_ipc_endpoint_t *side, ipm_ea01_scope_t *scope) {
	memset(side->envelopes, 0, side->capacity);
	memset(side->records, 0, side->count * sizeof(*side->records));
	side->records = scope->config.records = NULL;
	side->envelopes = scope->config.envelopes = NULL;
	side->capacity = scope->config.envelope_capacity = 0;
	side->count = scope->config.count = 0;
	scope->envelope_stride = 0;
}

static void erase_payload(ipm_ipc_t *ipc) {
	volatile uint8_t *buffer = ipc->storage;
	volatile uint8_t *snapshot = ipc->snapshot;
	for (size_t i = 0; i < ipc->capacity; ++i) buffer[i] = 0;
	for (size_t i = 0; i < sizeof(ipc->snapshot); ++i) snapshot[i] = 0;
}

/* 停止と ACK は別の証拠。両端を保持し、未確定の転送がないときだけ一括で消去する。 */
static void reclaim(ipm_ipc_t *ipc) {
	if (!ipc->storage || !ipm_ea01_begin_observation(&ipc->source)) return;
	if (!ipm_ea01_begin_observation(&ipc->target)) {
		ipm_ea01_finish_receive(&ipc->source);
		return;
	}

	if (ipc->closed && !ipc->awaiting && !ipc->delivery_record && !ipc->pending.serial &&
	    original_registration(ipc) && final_ack(&ipc->source) && final_ack(&ipc->target)) {
		release_endpoint(&ipc->sender, &ipc->source);
		release_endpoint(&ipc->receiver, &ipc->target);
		erase_payload(ipc);
		ipc->storage = ipc->policy.storage = NULL;
		ipc->capacity = ipc->policy.capacity = 0;
	}
	ipm_ea01_finish_receive(&ipc->target);
	ipm_ea01_finish_receive(&ipc->source);
}

bool ipm_ipc_retire(ipm_ipc_t *ipc) {
	if (!ipm_ipc_stop(ipc) || !original_registration(ipc) ||
	    !ipm_ea01_disconnect(&ipc->source) || !ipm_ea01_disconnect(&ipc->target)) return false;
	ipc->retired = true;
	ipc->sender.peer = ipc->receiver.peer = (ipm_ipc_peer_t){0};
	reclaim(ipc);
	return true;
}

/* 両方の受付を保持中に限る。登録を戻しても旧通信路は再開しない。 */
static bool current(ipm_ipc_t *ipc) {
	if (__atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE)) return false;
	if (original_registration(ipc) && ipm_time_matches(&ipc->registered_time, ipc->policy.limit))
		return true;
	close_channel(ipc, ipc->channel);
	return false;
}

bool ipm_ipc_attach(ipm_ipc_t *ipc, ipm_ipc_peer_t client, ipm_ipc_peer_t server) {
	if (!ipc || !ipc->bound || ipc->retired || ipc->connected || ipc->sender.peer.vm.id ||
	    ipc->receiver.peer.vm.id || __atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE) ||
	    !valid_ref(client.vm) || !valid_ref(server.vm) || client.port == server.port ||
	    client.vm.id != ipc->sender.recipient.id || server.vm.id != ipc->receiver.recipient.id ||
	    !original_registration(ipc)) return false;

	ipc->sender.peer = client;
	ipc->receiver.peer = server;
	return true;
}

/* 閉鎖後も確定結果の照会には元の端点を使う。登録解除後は経路を残さない。 */
const ipm_ipc_endpoint_t *ipm_ipc_resolve(const ipm_ipc_t *ipc, uint64_t epoch, ipm_ipc_peer_t peer) {
	if (!ipc || !ipc->bound || ipc->retired || !valid_ref(peer.vm)) return NULL;
	const ipm_ipc_endpoint_t *side = peer.port == ipc->sender.peer.port ? &ipc->sender : &ipc->receiver;
	if (side->epoch != epoch || side->peer.port != peer.port || !same_ref(side->peer.vm, peer.vm)) return NULL;
	return side;
}

/* 停止済みの送信元だけを外す。本文の消去を受領確認や台帳回収の代わりにはしない。 */
bool ipm_ipc_release_sender(ipm_ipc_t *ipc, uint64_t epoch, ipm_ipc_peer_t sender) {
	if (!ipc || ipm_ipc_resolve(ipc, epoch, sender) != &ipc->sender ||
	    !ipm_ea01_begin_observation(&ipc->source)) return false;
	if (!ipm_ea01_begin_observation(&ipc->target)) {
		ipm_ea01_finish_receive(&ipc->source);
		return false;
	}

	const bool ready = __atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE) && !ipc->awaiting &&
		!ipc->delivery_record && !ipc->pending.serial && ipc->storage && original_registration(ipc);
	if (ready) {
		erase_payload(ipc);
		ipc->sender.peer.vm = (ipm_ea01_ref_t){0};
	}
	ipm_ea01_finish_receive(&ipc->target);
	ipm_ea01_finish_receive(&ipc->source);
	return ready;
}

/* 再送、結果照会、ACK も登録時の端点に限定する。 */
size_t ipm_ipc_receive(ipm_ipc_t *ipc, ipm_ea01_scope_t *side, ipm_ea01_source_t source,
		       const uint8_t *frame, size_t size, uint8_t *reply, size_t capacity) {
	if (!ipc || !ipc->bound || (side != &ipc->source && side != &ipc->target)) return 0;
	if (!registered(side == &ipc->source ? &ipc->sender : &ipc->receiver, &side->config, ipc->channel)) {
		ipm_ipc_poll(ipc);
		return 0;
	}
	const size_t length = ipm_ea01_receive(side, source, frame, size, reply, capacity);
	if (ipc->retired && side->retired_through == UINT64_MAX) reclaim(ipc);
	return length;
}

static bool matches(ipm_cbor_reader_t *reader, ipm_ea01_ref_t object, uint64_t epoch) {
	ipm_ea01_ref_t ref;
	return read_ref(reader, &ref) && same_ref(ref, wire_ref(object, epoch));
}

static bool allows(const ipm_ipc_t *ipc, ipm_ea01_ref_t authority, uint32_t right, ipm_ea01_ref_t object) {
	const ipm_ea01_scope_t *side = right == IpmIpcReceive ? &ipc->target : &ipc->source;
	return ipc->policy.check(ipc->policy.context, side->config.owner, authority, right, object, 0, 1);
}

static bool may_send(const ipm_ipc_t *ipc, const ipm_ipc_message_t *unit) {
	return allows(ipc, unit->authority, IpmIpcSend, unit->channel) &&
	       ipc->policy.check(ipc->policy.context, ipc->source.config.owner, unit->authority,
				 IpmIpcRead, unit->buffer, unit->offset, unit->length);
}

/* 両方の受付を保持したまま、停止要求と確定の先後を決める。 */
static bool commit(ipm_ipc_t *ipc) {
	if (!current(ipc)) return false;
	ipm_time_limit_t *limit = ipc->policy.limit;
	if (!ipm_time_permits(limit)) {
		if (limit->closed) close_channel(ipc, ipc->policy.channel);
		return false;
	}
	return ipm_ea01_begin_handoff(&ipc->source) && ipm_ea01_begin_handoff(&ipc->target);
}

static const char connect_name[] = "::ea::core::ipc_connect";

static bool connect_channel(ipm_ipc_t *ipc, ipm_ea01_ref_t authority, ipm_cbor_reader_t *reader) {
	const uint64_t epoch = ipc->source.config.reference_epoch;
	const ipm_ea01_ref_t from = ipc->source.config.recipient, to = ipc->target.config.recipient;
	if (ipc->connected || !matches(reader, from, epoch) || !matches(reader, to, epoch) ||
	    ipm_cbor_finish(reader) != IpmCborOk || !allows(ipc, authority, IpmIpcLink, from) ||
	    !allows(ipc, authority, IpmIpcLink, to) || !commit(ipc)) return false;

	ipc->connected = true;
	return true;
}

/* 通常の受付記録、制御記録、通信路の内部状態を Buffer として開示しない。 */
static bool separate_storage(ipm_region_t region, const ipm_ea01_scope_config_t *side) {
	if (side->count > SIZE_MAX / sizeof(*side->records) || side->controls.count != 1) return false;
	const ipm_region_t storage[] = {
		{side->records, side->count * sizeof(*side->records)},
		{side->envelopes, side->envelope_capacity},
		{side->controls.records, sizeof(*side->controls.records)}};
	return ipm_disjoint(region, storage, sizeof(storage) / sizeof(storage[0]));
}

static bool separate_buffer(const ipm_ipc_t *ipc, ipm_cbor_span_t input) {
	const ipm_region_t buffer = {input.data, input.len};
	const ipm_time_limit_t *limit = ipc->policy.limit;
	const ipm_region_t state[] = {
		{ipc, sizeof(*ipc)}, {limit, limit ? sizeof(*limit) : 0},
		{limit ? (const void *)limit->clock.page : NULL, limit ? sizeof(ipm_clock_page_t) : 0}};
	return ipm_disjoint(buffer, state, sizeof(state) / sizeof(state[0])) &&
	       separate_storage(buffer, &ipc->source.config) && separate_storage(buffer, &ipc->target.config);
}

static bool replace_locked(ipm_ipc_t *ipc, ipm_ea01_source_t source, ipm_ipc_update_t update) {
	const ipm_ipc_policy_t *policy = &ipc->policy;
	const ipm_ea01_scope_config_t *sender = &ipc->source.config;
	if (!ipc->connected || ipc->closed || ipc->version == UINT64_MAX || update.previous != ipc->version ||
	    update.epoch != sender->reference_epoch || !same_ref(source.principal, sender->owner) ||
	    !same_ref(source.reply_endpoint, sender->recipient) || !same_ref(update.buffer, policy->buffer) ||
	    (ipc->send_authority.id && !same_ref(ipc->send_authority, update.authority)) ||
	    !valid_ref(update.authority) || update.bytes.len != policy->capacity) return false;

	const ipm_region_t storage = {policy->storage, policy->capacity};
	const ipm_region_t input = {update.bytes.data, update.bytes.len};
	if (!separate_buffer(ipc, update.bytes) || !ipm_disjoint(input, &storage, 1) ||
	    !policy->check(policy->context, sender->owner, update.authority, IpmIpcWrite,
			   update.buffer, 0, policy->capacity) || !commit(ipc)) return false;

	/* 送出済みのスナップショットには触れず、全体を複製してから版を進める。 */
	memcpy(policy->storage, update.bytes.data, policy->capacity);
	ipc->version++;
	return true;
}

bool ipm_ipc_replace(ipm_ipc_t *ipc, ipm_ea01_source_t source, ipm_ipc_update_t update) {
	if (!ipc || !ipc->bound || !ipm_ea01_begin_observation(&ipc->source)) return false;
	bool changed = false;
	if (ipm_ea01_begin_observation(&ipc->target)) {
		changed = current(ipc) && replace_locked(ipc, source, update);
		ipm_ea01_finish_receive(&ipc->target);
	}
	ipm_ea01_finish_receive(&ipc->source);
	return changed;
}

static bool enqueue(ipm_ipc_t *ipc, const ipm_ea01_submit_t *request, ipm_cbor_reader_t *reader) {
	const ipm_ipc_policy_t *policy = &ipc->policy;
	ipm_ipc_message_t unit = {
		.channel = policy->channel, .source = ipc->source.config.recipient, .target = ipc->target.config.recipient,
		.buffer = policy->buffer, .authority = request->authority, .serial = request->serial,
		.version = ipc->version};
	if (ipc->pending.serial || !unit.version || !policy->storage ||
	    !matches(reader, unit.buffer, ipc->source.config.reference_epoch) ||
	    ipm_cbor_read_uint(reader, &unit.offset) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &unit.length) != IpmCborOk || ipm_cbor_finish(reader) != IpmCborOk ||
	    !unit.length || unit.length > policy->max_length || unit.offset > policy->capacity ||
	    unit.length > policy->capacity - unit.offset || ipc->sent >= policy->messages ||
	    ipc->bytes > policy->bytes || unit.length > policy->bytes - ipc->bytes) return false;

	/* 受信先にはまだ見せない。送出枠は受信取消や応答喪失でも返却しない。 */
	const ipm_cbor_span_t input = {policy->storage, policy->capacity};
	if (!separate_buffer(ipc, input) || !may_send(ipc, &unit) || unit.version != ipc->version ||
	    input.data != policy->storage || input.len != policy->capacity) return false;
	memcpy(ipc->snapshot, input.data + unit.offset, (size_t)unit.length);
	if (!commit(ipc)) return false;
	ipc->sent++;
	ipc->bytes += unit.length;
	ipc->pending = unit;
	return true;
}

static bool authorized(const ipm_ipc_t *ipc, const ipm_ipc_transfer_t *transfer) {
	return allows(ipc, transfer->recipient_authority, IpmIpcReceive, transfer->message.channel) &&
	       may_send(ipc, &transfer->message);
}

static bool same_transfer(const ipm_ipc_transfer_t *a, const ipm_ipc_transfer_t *b) {
	const ipm_ipc_message_t *x = &a->message, *y = &b->message;
	return a->deadline.clock_epoch == b->deadline.clock_epoch &&
	       a->deadline.not_before == b->deadline.not_before &&
	       a->deadline.expires_at == b->deadline.expires_at &&
	       a->epoch == b->epoch && a->receive_serial == b->receive_serial &&
	       same_ref(a->recipient_authority, b->recipient_authority) &&
	       same_ref(x->channel, y->channel) && same_ref(x->source, y->source) &&
	       same_ref(x->target, y->target) && same_ref(x->authority, y->authority) &&
	       same_ref(x->buffer, y->buffer) && x->serial == y->serial && x->version == y->version &&
	       x->offset == y->offset && x->length == y->length;
}

/* 停止側は受領票だけを保存する。要求記録には両端の受付を確保してから反映する。 */
static void collect(ipm_ipc_t *ipc, bool cancel) {
	if (!ipc->awaiting || ipc->receipt != IpmIpcUnknown) return;
	ipc->cancelling |= cancel;

	ipm_ipc_transfer_t receipt = {0};
	const ipm_ipc_receipt_t result = ipc->policy.poll(ipc->policy.context, ipc->cancelling, &receipt);
	if ((result == IpmIpcDelivered || result == IpmIpcWithdrawn) && same_transfer(&ipc->transfer, &receipt))
		ipc->receipt = result;
}

static bool pending_delivery(const ipm_ipc_t *ipc, const ipm_ea01_record_t *record) {
	return record && record == ipc->delivery_record && record->serial == ipc->transfer.receive_serial &&
	       record->size == ipc->delivery_size && record->result.phase == IpmEa01IssuedUnknown;
}

/* 停止失敗と区別するため、同じ受信要求と送出記録が残っていることを確認する。 */
bool ipm_ipc_draining(const ipm_ipc_t *ipc, const ipm_ipc_transfer_t *queued) {
	return ipc && queued && ipc->bound && !ipc->retired && original_registration(ipc) &&
	       __atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE) && !ipc->pending.serial &&
	       ipc->awaiting && ipc->cancelling && ipc->receipt == IpmIpcUnknown &&
	       pending_delivery(ipc, ipc->delivery_record) && same_transfer(&ipc->transfer, queued);
}

static bool settle(ipm_ipc_t *ipc) {
	if (!ipc->awaiting) return false;
	ipm_ea01_record_t *record = ipc->delivery_record;
	if (!pending_delivery(ipc, record)) return false;

	/* 受領済みなら期限後も事実を保存する。未受領なら保証を失った時点で取り消す。 */
	ipm_time_limit_t *limit = ipc->policy.limit;
	if (!ipc->closed && !ipc->cancelling && !ipm_time_permits(limit)) {
		if (limit->closed) close_channel(ipc, ipc->policy.channel);
		else collect(ipc, true);
	} else {
		const bool cancel = ipc->closed || ipc->cancelling || !authorized(ipc, &ipc->transfer);
		/* 再認可中に時計が変われば、元の受領票の回収だけを続ける。 */
		if (ipc->closed || current(ipc)) collect(ipc, cancel);
	}
	if (ipc->receipt == IpmIpcUnknown || !pending_delivery(ipc, record)) return false;

	if (ipc->receipt == IpmIpcDelivered) {
		ipc->received++;
		ipc->last_delivery = ipc->transfer.message;
		record->result = (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	} else {
		record->result = (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	}
	ipc->delivery_record = NULL;
	ipc->delivery_size = 0;
	ipc->transfer = (ipm_ipc_transfer_t){0};
	ipc->cancelling = false;
	ipc->receipt = IpmIpcUnknown;
	ipc->awaiting = false;
	return true;
}

bool ipm_ipc_poll(ipm_ipc_t *ipc) {
	if (!ipc || !ipc->bound || !ipm_ea01_begin_observation(&ipc->source)) return false;
	bool confirmed = false;
	if (ipm_ea01_begin_observation(&ipc->target)) {
		const bool closed = __atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE);
		if (closed || current(ipc) || ipc->receipt != IpmIpcUnknown)
			confirmed = settle(ipc);
		ipm_ea01_finish_receive(&ipc->target);
	}
	ipm_ea01_finish_receive(&ipc->source);
	return confirmed;
}

static bool disclose(ipm_ipc_t *ipc, const ipm_ea01_submit_t *request, ipm_ea01_record_t *record) {
	const ipm_ea01_ref_t authority = request->authority;
	const ipm_ipc_message_t *unit = &ipc->pending;
	if (ipc->awaiting || !unit->serial || !allows(ipc, authority, IpmIpcReceive, unit->channel)) return false;

	/* 発行後に元の開示権限を失った場合は、再許可されても旧本文を渡さない。 */
	if (!may_send(ipc, unit)) {
		discard_pending(ipc);
		return false;
	}
	if (!commit(ipc)) return false;

	if (ipc->policy.poll) {
		const ipm_time_limit_t *limit = ipc->policy.limit;
		const ipm_eap1_deadline_t deadline = limit ? limit->deadline : (ipm_eap1_deadline_t){0};
		ipc->transfer = (ipm_ipc_transfer_t){
			.message = *unit, .recipient_authority = authority, .deadline = deadline,
			.epoch = ipc->target.config.reference_epoch, .receive_serial = request->serial};
		ipc->delivery_record = record;
		ipc->delivery_size = record->size;
		ipc->awaiting = true;
		ipc->pending = (ipm_ipc_message_t){0};
		if (limit) ipc->policy.timed_handoff(ipc->policy.context, &ipc->transfer, ipc->snapshot);
		else ipc->policy.handoff(ipc->policy.context, &ipc->transfer, ipc->snapshot);
		return true;
	}

	ipc->received++;
	ipc->last_delivery = *unit;
	ipc->pending = (ipm_ipc_message_t){0};
	ipc->policy.deliver(ipc->policy.context, &ipc->last_delivery, ipc->snapshot);
	return true;
}

static bool named(ipm_cbor_span_t name, const char *expected, size_t length) {
	return name.len == length && !memcmp(name.data, expected, length);
}

static bool operate(ipm_ipc_t *ipc, const ipm_ea01_submit_t *request, bool sender,
		    ipm_ea01_record_t *record) {
	static const char send[] = "::ea::core::ipc_send";
	static const char receive[] = "::ea::core::ipc_receive", disconnect[] = "::ea::core::ipc_disconnect";
	ipm_cbor_reader_t reader = {request->arguments.data, request->arguments.len, 0};
	const ipm_cbor_span_t name = request->operation;
	const ipm_ea01_ref_t channel = ipc->policy.channel;
	uint64_t count;
	if (!current(ipc) ||
	    ipm_cbor_read_array(&reader, &count) != IpmCborOk) return false;

	if (sender && count == 2 && named(name, connect_name, sizeof(connect_name) - 1))
		return connect_channel(ipc, request->authority, &reader);
	if (!ipc->connected || !matches(&reader, channel, ipc->source.config.reference_epoch)) return false;
	if (sender && count == 4 && named(name, send, sizeof(send) - 1))
		return enqueue(ipc, request, &reader);
	if (count != 1 || ipm_cbor_finish(&reader) != IpmCborOk) return false;
	if (!sender && named(name, receive, sizeof(receive) - 1))
		return disclose(ipc, request, record);
	if (!sender || !named(name, disconnect, sizeof(disconnect) - 1)) return false;

	return (allows(ipc, request->authority, IpmIpcControl, channel) ||
		allows(ipc, request->authority, IpmIpcUnlink, channel)) &&
	       commit(ipc) && close_channel(ipc, channel);
}

static ipm_ea01_result_t issue(void *context, const ipm_ea01_submit_t *request) {
	ipm_ipc_t *ipc = context;
	if (!ipc->bound || request->version != 1 || request->delegated) return denied;
	const bool sender = same_ref(request->scope, ipc->source.config.scope);
	const ipm_ea01_ref_t authority = sender ? ipc->send_authority : ipc->receive_authority;
	if (authority.id && !same_ref(authority, request->authority)) return denied;
	ipm_ea01_scope_t *own = sender ? &ipc->source : &ipc->target;
	ipm_ea01_scope_t *peer = sender ? &ipc->target : &ipc->source;
	if (!same_ref(request->scope, own->config.scope) || !same_ref(request->principal, own->config.owner))
		return denied;

	ipm_ea01_record_t *record = ipm_ea01_pending(own, request);
	if (!record || !ipm_ea01_begin_observation(peer)) return denied;
	const bool success = operate(ipc, request, sender, record);
	ipm_ea01_finish_receive(peer);
	if (!success) return denied;
	if (!sender && ipc->awaiting)
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	return completed;
}

/* 接続と参照の開示は別の確定点。再送には保存された成否だけを返す。 */
static ipm_ea01_ref_t created_channel(void *context, const ipm_ea01_submit_t *request,
				      ipm_ea01_source_t source) {
	ipm_ipc_t *ipc = context;
	const ipm_ea01_ref_t hidden = {0};
	if (!named(request->operation, connect_name, sizeof(connect_name) - 1) ||
	    !same_ref(source.principal, ipc->source.config.owner) ||
	    !same_ref(source.reply_endpoint, ipc->source.config.recipient)) return hidden;

	ipm_ea01_end_handoff(&ipc->source);
	if (!ipm_ea01_begin_observation(&ipc->target)) return hidden;

	const ipm_ea01_ref_t channel = ipc->policy.channel;
	const bool disclose = ipc->connected && current(ipc) &&
		allows(ipc, request->authority, IpmIpcLink, ipc->source.config.recipient) &&
		allows(ipc, request->authority, IpmIpcLink, ipc->target.config.recipient) &&
		allows(ipc, request->authority, IpmIpcSend, channel) && commit(ipc);
	ipm_ea01_finish_receive(&ipc->target);
	return disclose ? channel : hidden;
}

/* 照会側の受付は確保済み。反対側が使用中なら待たずに次の照会へ回す。 */
static ipm_ea01_control_phase_t observe_stop(ipm_ipc_t *ipc, ipm_ea01_ref_t channel,
					    ipm_ea01_scope_t *side, ipm_ea01_scope_t *peer) {
	if (!same_ref(ipc->channel, channel) || !__atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE))
		return IpmEa01ControlBlocked;
	if (!ipm_ea01_begin_observation(peer)) return IpmEa01ControlDraining;

	/* 初回の停止で既に取消を依頼している。再照会でだけ受領票を取り直す。 */
	if (side->config.controls.records->phase == IpmEa01ControlDraining) settle(ipc);
	const ipm_ea01_control_phase_t phase = stopped(ipc, channel);
	ipm_ea01_finish_receive(peer);
	return phase;
}

static ipm_ea01_control_phase_t observe_sender(void *context, ipm_ea01_ref_t channel) {
	ipm_ipc_t *ipc = context;
	return observe_stop(ipc, channel, &ipc->source, &ipc->target);
}

static ipm_ea01_control_phase_t observe_receiver(void *context, ipm_ea01_ref_t channel) {
	ipm_ipc_t *ipc = context;
	return observe_stop(ipc, channel, &ipc->target, &ipc->source);
}

static bool bind_side(ipm_ipc_t *ipc, ipm_ea01_scope_t *side, ipm_ea01_scope_config_t config) {
	ipm_ea01_controls_t *controls = &config.controls;
	if (config.query || config.delegation || controls->count != 1 || !controls->records ||
	    controls->records->closed || !same_ref(controls->records->target, ipc->policy.channel)) return false;

	config.issue = issue;
	config.context = ipc;
	controls->close = close_channel;
	controls->observe = side == &ipc->source ? observe_sender : observe_receiver;
	controls->context = ipc;
	if (!ipm_ea01_bind(side, &config)) return false;
	side->ordered_stop = true;
	return true;
}

static bool valid_transport(const ipm_ipc_policy_t *policy) {
	if (policy->deliver) return !policy->handoff && !policy->timed_handoff && !policy->poll;
	if (!policy->poll) return false;
	if (policy->limit) return policy->timed_handoff && !policy->handoff;
	return policy->handoff && !policy->timed_handoff;
}

bool ipm_ipc_bind(ipm_ipc_t *ipc, const ipm_ipc_policy_t *policy,
		  const ipm_ea01_scope_config_t *source, const ipm_ea01_scope_config_t *target) {
	if (!ipc || ipc->bound || ipc->connected || ipc->closed || ipc->sent || ipc->bytes ||
	    ipc->received || ipc->pending.serial || ipc->awaiting || ipc->cancelling || ipc->receipt ||
	    !policy || !source || !target || !policy->check ||
	    !valid_transport(policy) || ipc->version || !policy->storage || !policy->capacity ||
	    !valid_ref(policy->channel) || !valid_ref(policy->buffer) || !policy->max_length ||
	    policy->max_length > IpmIpcMaxBytes || !policy->messages || !policy->bytes ||
	    !source->reference_epoch || source->reference_epoch != target->reference_epoch ||
	    same_ref(source->scope, target->scope) || same_ref(source->recipient, target->recipient)) return false;

	const ipm_region_t state = {ipc, sizeof(*ipc)};
	if (!separate_storage(state, source) || !separate_storage(state, target)) return false;
	ipc->policy = *policy;
	ipc->registered_time = ipm_time_capture(policy->limit);
	ipc->channel = policy->channel;
	ipc->buffer = policy->buffer;
	ipc->storage = policy->storage;
	ipc->capacity = policy->capacity;
	ipc->bound = bind_side(ipc, &ipc->source, *source) && bind_side(ipc, &ipc->target, *target) &&
		     ipm_ea01_independent(&ipc->source, &ipc->target) &&
		     separate_buffer(ipc, (ipm_cbor_span_t){policy->storage, policy->capacity});
	if (ipc->bound) {
		ipc->sender = endpoint(&ipc->source.config);
		ipc->receiver = endpoint(&ipc->target.config);
		ipc->source.created = created_channel;
	}
	return ipc->bound;
}
