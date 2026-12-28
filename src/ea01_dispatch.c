/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ea01_dispatch.h"
#include "ea01.h"
#include "delegation_internal.h"
#include "ea01_ref.h"
#include "ea01_result.h"
#include "query_internal.h"
#include "ea01_gate.h"
#include "clock_page.h"
#include "wire_write.h"
#include "region.h"

#include <string.h>

static size_t write_ref(uint8_t *reply, const ipm_ea01_ref_t ref) {
	reply[0] = 0x82;
	const size_t length = 1 + ipm_write_cbor_uint(reply + 1, ref.id);
	return length + ipm_write_cbor_uint(reply + length, ref.generation);
}

static size_t
reply_header(uint8_t *reply, const uint64_t sequence, const size_t end) {
	ipm_write_frame_header(reply, '0', IpmEa01Reply,
			       (uint32_t)(end - IpmFrameHeaderSize), sequence);
	return end;
}

static size_t no_result(uint8_t *reply, uint64_t sequence) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 1;
	reply[end++] = 0;
	reply[end++] = 0xf6;
	return reply_header(reply, sequence, end);
}

static bool may_observe(ipm_delegation_t *grant, const ipm_ea01_record_t *record,
			ipm_ea01_source_t source) {
	const bool issuer = record->creates_delegation &&
			    record->result.outcome == IpmEa01OutcomeSuccess;
	if (!issuer && !record->delegated) return true;
	if (!grant) return false;

	const ipm_delegation_request_t *request = &grant->request;
	if (issuer && request->issuer_serial != record->serial) return false;
	if (!same_ref(issuer ? request->issuer_endpoint : request->recipient, source.reply_endpoint) ||
	    !same_ref(issuer ? request->principal : request->agent, source.principal))
		return false;
	return ipm_delegation_permits(grant, IpmDelegateObserve);
}

/* 参照の返却枠は委任の使用回数とは独立。送出後の応答喪失でも戻さない。 */
static bool take_reference(ipm_delegation_t *grant, const ipm_ea01_record_t *record) {
	if (grant->reference_sent || record->result.outcome != IpmEa01OutcomeSuccess ||
	    !ipm_delegation_permits(grant, IpmDelegateDisclose))
		return false;

	grant->reference_sent = true;
	return true;
}

static size_t operation_reply(uint8_t *reply,
			      const uint64_t sequence,
			      const ipm_ea01_ref_t scope,
			      const ipm_ea01_record_t *record,
			      ipm_delegation_t *grant, const ipm_ea01_ref_t *value) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 0;
	reply[end++] = grant != NULL ? 4 : 1;
	if (grant != NULL) reply[end++] = 0x82;
	reply[end++] = 0x86;
	end += write_ref(reply + end, scope);
	end += ipm_write_cbor_uint(reply + end, record->serial);
	reply[end++] = (uint8_t)record->result.phase;
	reply[end++] = (uint8_t)record->result.outcome;
	reply[end++] = (uint8_t)record->result.reason;
	if (value && valid_ref(*value))
		end += write_ref(reply + end, *value);
	else
		reply[end++] = 0xf6;
	if (grant != NULL) {
		if (take_reference(grant, record))
			end += write_ref(reply + end, grant->ref);
		else
			reply[end++] = 0xf6;
	}
	return reply_header(reply, sequence, end);
}

/* 独立した照会権限で返すのは記録の段階と成否だけ。詳細理由と参照は渡さない。 */
static size_t minimal_status(uint8_t *reply, uint64_t sequence, ipm_ea01_ref_t scope,
			     const ipm_ea01_record_t *record) {
	ipm_ea01_record_t summary = {.serial = record->serial, .result = record->result};
	summary.result.reason = IpmEa01ReasonNone;
	return operation_reply(reply, sequence, scope, &summary, NULL, NULL);
}

static size_t
ack_reply(uint8_t *reply, const uint64_t sequence, const bool accepted) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 0;
	reply[end++] = 3;
	reply[end++] = accepted ? 0 : 1;
	return reply_header(reply, sequence, end);
}

struct reservations {
	ipm_region_t regions[11];
	size_t count;
};

/* 停止記録は通常の受付・開示・委任が書き込む領域から独立させる。 */
static bool reserved_storage(const ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config,
			     struct reservations *out) {
	const ipm_ea01_controls_t *controls = &config->controls;
	const ipm_query_t *query = config->query;
	const ipm_delegation_t *delegation = config->delegation;
	if (!config->count || config->envelope_capacity < config->count ||
	    config->count > SIZE_MAX / sizeof(*config->records) ||
	    controls->count > SIZE_MAX / sizeof(*controls->records) ||
	    (query && query->count > SIZE_MAX / sizeof(*query->grants))) return false;

	ipm_region_t *regions = out->regions;
	size_t n = 0;
	regions[n++] = (ipm_region_t){scope, sizeof(*scope)};
	regions[n++] = (ipm_region_t){config->records, config->count * sizeof(*config->records)};
	regions[n++] = (ipm_region_t){config->envelopes, config->envelope_capacity};
	if (controls->count)
		regions[n++] = (ipm_region_t){controls->records, controls->count * sizeof(*controls->records)};

	if (query) {
		regions[n++] = (ipm_region_t){query, sizeof(*query)};
		regions[n++] = (ipm_region_t){query->grants, query->count * sizeof(*query->grants)};
		if (query->limit) regions[n++] = (ipm_region_t){query->limit, sizeof(*query->limit)};
	}
	if (config->disclosure) regions[n++] = (ipm_region_t){config->disclosure, sizeof(*config->disclosure)};
	if (config->transport) regions[n++] = (ipm_region_t){config->transport, sizeof(*config->transport)};
	if (delegation) {
		regions[n++] = (ipm_region_t){delegation, sizeof(*delegation)};
		regions[n++] = (ipm_region_t){delegation->storage, delegation->capacity};
	}

	for (size_t i = 0; i < n; i++) {
		if (!ipm_disjoint(regions[i], regions, i)) return false;
	}
	out->count = n;
	return true;
}

/* 同じ停止範囲に登録する二つの受付は、相手の制御記録にも書き込めない。 */
bool ipm_ea01_independent(const ipm_ea01_scope_t *left, const ipm_ea01_scope_t *right) {
	struct reservations first, second;
	if (!left || !right || !reserved_storage(left, &left->config, &first) ||
	    !reserved_storage(right, &right->config, &second)) return false;

	for (size_t i = 0; i < first.count; i++) {
		if (!ipm_disjoint(first.regions[i], second.regions, second.count)) return false;
	}
	return true;
}

static bool valid_controls(const ipm_ea01_controls_t *controls) {
	if (controls->count == 0) return true;
	if (controls->records == NULL || controls->close == NULL ||
	    controls->observe == NULL)
		return false;
	for (size_t i = 0; i < controls->count; i++) {
		const ipm_ea01_control_record_t *record = &controls->records[i];
		if (!valid_ref(record->target) || !valid_ref(record->id) ||
		    !valid_ref(record->stopper) || !valid_ref(record->observer) ||
		    (unsigned)record->phase > IpmEa01ControlQuarantined ||
		    (!record->closed && record->phase != IpmEa01ControlBlocked))
			return false;
		for (size_t j = 0; j < i; j++) {
			if (same_ref(record->target, controls->records[j].target) ||
			    same_ref(record->id, controls->records[j].id))
				return false;
		}
	}
	return true;
}

bool ipm_ea01_bind(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config) {
	return ipm_ea01_bind_separate(scope, config, NULL, 0);
}

bool ipm_ea01_bind_separate(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config,
			    const ipm_region_t *regions, size_t count) {
	struct reservations storage;
	if ((count && !regions) || scope == NULL || config == NULL || !valid_ref(config->scope) ||
	    !valid_ref(config->owner) || !valid_ref(config->recipient) ||
	    ((config->disclosure || config->transport) && !config->query) ||
	    !reserved_storage(scope, config, &storage) ||
	    (config->query ? !ipm_query_bound(config) : !config->issue) || !valid_controls(&config->controls) ||
	    (config->reference_epoch && (config->delegation || config->controls.count != 1)) ||
	    (config->delegation && !ipm_delegation_bound(config)))
		return false;

	const ipm_region_t source = {config, sizeof(*config)};
	if (config != &scope->config && !ipm_disjoint(source, storage.regions, storage.count)) return false;

	for (size_t i = 0; i < count; ++i) {
		if (!ipm_disjoint(regions[i], storage.regions, storage.count) ||
		    !ipm_disjoint(regions[i], regions, i)) return false;
	}

	*scope = (ipm_ea01_scope_t){
		.config = *config,
		.ordered_stop = config->query != NULL,
		.envelope_stride = config->envelope_capacity / config->count};
	if (config->query) scope->query_closed = config->controls.records[0].closed;
	for (size_t i = 0; i < config->count; i++) config->records[i].serial = 0;
	return true;
}

static size_t control_reply(uint8_t *reply,
			    const uint64_t sequence,
			    const ipm_ea01_control_record_t *record, uint64_t epoch) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 0;
	reply[end++] = 2;
	reply[end++] = 0x82;
	end += write_ref(reply + end, wire_ref(record->id, epoch));
	reply[end++] = (uint8_t)record->phase;
	return reply_header(reply, sequence, end);
}

/* 停止先の確認が遅れても、未送出の値を再び開示しない。 */
static void close_queries(ipm_ea01_scope_t *scope) {
	const ipm_query_t *query = scope->config.query;
	if (!query || scope->query_closed) return;

	scope->query_closed = true;
	for (size_t i = 0; i < query->count; i++) {
		if (scope->config.records[i].serial) ipm_query_cancel(&query->grants[i]);
	}
}

static void close_target(ipm_ea01_scope_t *scope, ipm_ea01_control_record_t *record) {
	const ipm_ea01_controls_t *controls = &scope->config.controls;
	close_queries(scope);
	const bool closed = controls->close(controls->context, record->target);
	__atomic_store_n(&record->closed, closed, __ATOMIC_RELEASE);
}

/* 停止側は使用中の記録を書き換えず、受付担当が解放前に遮断を引き取る。 */
void ipm_ea01_finish_receive(ipm_ea01_scope_t *scope) {
	uint8_t flags = __atomic_load_n(&scope->receiving, __ATOMIC_ACQUIRE);
	ipm_ea01_control_record_t *record = scope->config.controls.records;

	/* 通常停止の処理中にも、媒体の対応変更が一度だけ追加され得る。 */
	do {
		if ((flags & IpmReceiveInvalidated) ||
		    ((flags & IpmReceiveStopping) && !scope->query_closed && !record->closed))
			close_target(scope, record);
	} while (!__atomic_compare_exchange_n(&scope->receiving, &flags, 0, false,
					      __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
}

/* 遅延した完了も受付枠で直列化する。遮断後でも発行済みの事実を記録する。 */
bool ipm_query_poll(ipm_ea01_scope_t *scope, size_t index) {
	if (!scope || !scope->config.transport || index >= scope->config.count) return false;
	if (!ipm_ea01_begin_observation(scope)) return false;

	const bool settled = ipm_query_settle(&scope->config, index);
	ipm_ea01_finish_receive(scope);
	return settled;
}

static bool apply_control(ipm_ea01_scope_t *scope, ipm_ea01_control_record_t *record, bool stop) {
	const ipm_ea01_controls_t *controls = &scope->config.controls;
	if (!record->closed && stop) close_target(scope, record);
	if (!record->closed) return false;
	if (record->phase == IpmEa01ControlStopped) return true;

	const ipm_ea01_control_phase_t observed = controls->observe(controls->context, record->target);
	if ((unsigned)observed <= IpmEa01ControlQuarantined &&
	    (observed > record->phase || observed == IpmEa01ControlStopped))
		record->phase = observed;
	return true;
}

bool ipm_ea01_disconnect(ipm_ea01_scope_t *scope) {
	if (!scope || scope->config.controls.count != 1 || !scope->config.controls.records)
		return false;
	uint8_t idle = 0;
	if (!__atomic_compare_exchange_n(&scope->receiving, &idle, IpmReceiveActive, false,
					   __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return false;

	ipm_ea01_control_record_t *record = scope->config.controls.records;
	const bool stopped = apply_control(scope, record, true) && record->phase == IpmEa01ControlStopped;
	ipm_ea01_finish_receive(scope);
	return stopped;
}

static size_t receive_control(ipm_ea01_scope_t *scope,
			      const ipm_ea01_ref_t sender,
			      const ipm_frame_header_t *header,
			      ipm_cbor_reader_t *reader, uint8_t *reply) {
	const ipm_ea01_controls_t *controls = &scope->config.controls;
	uint64_t fields;
	ipm_ea01_ref_t requested;
	if (ipm_cbor_read_array(reader, &fields) != IpmCborOk ||
	    !read_ref(reader, &requested))
		return no_result(reply, header->sequence);

	const uint64_t epoch = scope->config.reference_epoch;
	requested = local_ref(requested, epoch);
	const bool stop = header->kind == IpmEa01ControlStop;
	for (size_t i = 0; i < controls->count; i++) {
		ipm_ea01_control_record_t *record = &controls->records[i];
		if (!same_ref(requested, stop ? record->target : record->id) ||
		    !same_ref(sender, stop ? record->stopper : record->observer))
			continue;
		if (scope->ordered_stop) {
			const uint8_t flags = stop ? IpmReceiveActive | IpmReceiveStopping : IpmReceiveActive;
			if (__atomic_fetch_or(&scope->receiving, flags, __ATOMIC_ACQ_REL)) break;
			const bool confirmed = apply_control(scope, record, stop);
			const size_t length = confirmed ? control_reply(reply, header->sequence, record, epoch)
							: no_result(reply, header->sequence);
			ipm_ea01_finish_receive(scope);
			return length;
		}
		if (!apply_control(scope, record, stop)) break;
		return control_reply(reply, header->sequence, record, epoch);
	}
	return no_result(reply, header->sequence);
}

static bool terminal(const ipm_ea01_result_t result) {
	const ipm_ea01_phase_t phase = ipm_normalize_result(result).phase;
	return phase == IpmEa01NotIssued || phase == IpmEa01Completed;
}

static bool acknowledge(ipm_ea01_scope_t *scope, const uint64_t through) {
	if (through <= scope->retired_through) return true;
	for (size_t i = 0; i < scope->config.count; i++) {
		const ipm_ea01_record_t *record = &scope->config.records[i];
		if (!record->serial || record->serial > through) continue;
		/* 一部だけを回収しないよう、対象全件の確定結果と保存範囲を先に検査する。 */
		if (!terminal(record->result) || record->size > scope->envelope_stride ||
		    record->input_size > scope->envelope_stride - record->size) return false;

		/* 送出結果が不明な範囲は、完了または停止の証拠が得られるまで回収しない。 */
		if (scope->config.query && scope->config.query->grants[i].uncertain &&
		    scope->config.controls.records[0].phase != IpmEa01ControlStopped)
			return false;
	}
	scope->retired_through = through;
	for (size_t i = 0; i < scope->config.count; i++) {
		ipm_ea01_record_t *record = &scope->config.records[i];
		if (!record->serial || record->serial > through) continue;
		if (scope->config.query) scope->config.query->grants[i] = (ipm_query_grant_t){0};
		uint8_t *stored = scope->config.envelopes + i * scope->envelope_stride;
		memset(stored, 0, record->size + record->input_size);
		*record = (ipm_ea01_record_t){0};
	}
	return true;
}

static bool read_submit(ipm_cbor_reader_t *reader, ipm_ea01_submit_t *submit,
			ipm_ea01_source_t source, const ipm_delegation_t *grant) {
	uint64_t mode;
	uint64_t version;
	ipm_ea01_ref_t claimed, recipient;
	if (ipm_cbor_read_uint(reader, &mode) != IpmCborOk || mode != (grant ? 1u : 0u) ||
	    ipm_cbor_read_text(reader, &submit->operation) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &version) != IpmCborOk || version > UINT32_MAX ||
	    !read_ref(reader, &claimed) || !read_ref(reader, &submit->authority))
		return false;

	if (grant != NULL) {
		const ipm_cbor_span_t prefix = {reader->buf + 1, reader->offset - 1};
		ipm_ea01_ref_t ref;
		if (!read_ref(reader, &ref) || !same_ref(ref, grant->ref)) return false;
		const ipm_cbor_span_t suffix = {reader->buf + reader->offset, reader->len - reader->offset};
		if (!ipm_delegation_matches(grant, source, prefix, suffix)) return false;
	} else if (ipm_cbor_read_null(reader) != IpmCborOk) {
		return false;
	}

	/* 代理要求で権限を行使するのは、提出した代理人ではなく委任元。 */
	const ipm_ea01_ref_t subject = grant ? grant->request.principal : source.principal;
	if (!same_ref(claimed, subject)) return false;
	if (!read_ref(reader, &recipient) || !same_ref(recipient, source.reply_endpoint))
		return false;

	const size_t start = reader->offset;
	if (ipm_cbor_skip_value(reader) != IpmCborOk ||
	    ipm_cbor_finish(reader) != IpmCborOk)
		return false;
	submit->principal = subject;
	submit->delegated = grant != NULL;
	submit->version = (uint32_t)version;
	submit->arguments = (ipm_cbor_span_t){reader->buf + start, reader->offset - start};
	return true;
}

static const ipm_ea01_record_t *submit_once(const ipm_ea01_scope_t *scope,
					    ipm_cbor_reader_t *reader,
					    const ipm_ea01_source_t source,
					    const uint64_t serial, bool create, ipm_ea01_ref_t *value,
					    ipm_cbor_span_t input) {
	ipm_ea01_submit_t submit = {.serial = serial, .scope = scope->config.scope};
	ipm_delegation_t *grant = scope->config.delegation;
	const bool agent = grant && same_ref(scope->config.scope, grant->agent_scope);
	if (create && (!grant || agent)) return NULL;
	if (!create && !read_submit(reader, &submit, source, agent ? grant : NULL))
		return NULL;

	/* 未発行の世代では記録枠を消費しない。同一起動で失効した権限は
	   従来どおり認可処理に渡し、拒否結果を記録する。 */
	if (scope->config.reference_epoch) {
		submit.authority = local_ref(submit.authority, scope->config.reference_epoch);
		if (submit.authority.generation > scope->config.controls.records->target.generation) return NULL;
	}

	/* 入力の識別情報も同じ予約枠に収める。引数の位置は包絡の長さから求める。 */
	if (reader->len > scope->envelope_stride || input.len > scope->envelope_stride - reader->len)
		return NULL;
	size_t free_slot = scope->config.count;
	for (size_t i = 0; i < scope->config.count; i++) {
		const ipm_ea01_record_t *record = &scope->config.records[i];
		if (record->serial == serial) {
			const uint8_t *stored = scope->config.envelopes + i * scope->envelope_stride;
			if (record->creates_delegation == create && reader->len == record->size &&
			    input.len == record->input_size && !memcmp(stored, reader->buf, reader->len) &&
			    (!input.len || !memcmp(stored + reader->len, input.data, input.len)))
				return record;
			return NULL;
		}
		if (record->serial == 0 && free_slot == scope->config.count) free_slot = i;
	}
	if (scope->query_closed || free_slot == scope->config.count) return NULL;

	uint8_t *const stored = scope->config.envelopes + free_slot * scope->envelope_stride;
	memcpy(stored, reader->buf, reader->len);
	if (input.len) memcpy(stored + reader->len, input.data, input.len);
	ipm_ea01_record_t *record = &scope->config.records[free_slot];
	*record = (ipm_ea01_record_t){
		.serial = serial, .size = reader->len, .input_size = (uint16_t)input.len,
		.creates_delegation = create, .delegated = agent,
		.result = {IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone}};

	if (create) {
		ipm_cbor_reader_t saved = {stored, reader->len, reader->offset};
		if (ipm_delegation_create(grant, source, serial, saved))
			record->result = (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
		else
			record->result = (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
		return record;
	}

	submit.operation.data = stored + (submit.operation.data - reader->buf);
	submit.arguments.data = stored + (submit.arguments.data - reader->buf);
	if (scope->config.query)
		record->result = ipm_query_accept(&scope->config, free_slot, &submit);
	else if (agent)
		ipm_delegation_issue(grant, &submit, record);
	else {
		record->result = ipm_normalize_result(scope->config.issue(scope->config.context, &submit));
		/* 再送は保存済みの記録を返すため、この開示点を通らない。 */
		if (value && scope->created && record->result.outcome == IpmEa01OutcomeSuccess)
			*value = wire_ref(scope->created(scope->config.context, &submit, source),
					  scope->config.reference_epoch);
	}
	return record;
}

static size_t receive_operation(ipm_ea01_scope_t *scope, ipm_ea01_source_t source,
				ipm_frame_header_t header, ipm_cbor_reader_t reader,
				uint8_t *reply, size_t capacity, ipm_cbor_span_t input) {
	uint64_t field;
	ipm_ea01_ref_t requested_scope;
	uint64_t serial;
	if (ipm_cbor_read_array(&reader, &field) != IpmCborOk ||
	    !read_ref(&reader, &requested_scope) ||
	    !same_ref(requested_scope, wire_ref(scope->config.scope, scope->config.reference_epoch)) ||
	    ipm_cbor_read_uint(&reader, &serial) != IpmCborOk)
		return no_result(reply, header.sequence);
	if (header.kind == IpmEa01Ack)
		return ack_reply(reply, header.sequence, acknowledge(scope, serial));
	if (serial <= scope->retired_through) return no_result(reply, header.sequence);

	int want_payload = 1;
	const ipm_ea01_record_t *record = NULL;
	ipm_ea01_ref_t created_ref = {0};
	const bool create = header.kind == IpmEa01Delegate;
	if (create && capacity < IpmEa01DelegationReplyCapacity) return 0;
	if (header.kind == IpmEa01Submit || create) {
		record = submit_once(scope, &reader, source, serial, create,
				     capacity >= IpmEa01ReferenceReplyCapacity ? &created_ref : NULL, input);
	} else {
		if (ipm_cbor_read_bool(&reader, &want_payload) != IpmCborOk) return 0;
		for (size_t i = 0; i < scope->config.count; i++) {
			if (scope->config.records[i].serial == serial) {
				record = &scope->config.records[i];
				break;
			}
		}
	}
	if (record == NULL) return no_result(reply, header.sequence);

	ipm_delegation_t *grant = scope->config.delegation;
	if (header.kind == IpmEa01Status && grant && (record->delegated || record->creates_delegation)) {
		const ipm_delegation_status_t *status = record->delegated ? grant->agent_status : grant->issuer_status;
		if (status && !ipm_delegation_status_current(grant, status, requested_scope, source, serial))
			return no_result(reply, header.sequence);
		if (status) return minimal_status(reply, header.sequence, requested_scope, record);
	}
	if (!may_observe(grant, record, source)) return no_result(reply, header.sequence);

	if (scope->config.query) {
		const size_t index = (size_t)(record - scope->config.records);
		ipm_query_grant_t *value = &scope->config.query->grants[index];
		if (!ipm_query_current(&scope->config, value, serial, source))
			return no_result(reply, header.sequence);

		const bool resolving = want_payload && record->result.phase == IpmEa01InProgress;
		if (resolving) ipm_query_materialize(&scope->config, index);

		/* 開示の検査中に停止制御が同じ返信領域を使える。送出用の先頭は手元で作る。 */
		const bool disclosing = want_payload && record->result.outcome == IpmEa01OutcomeSuccess;
		if (disclosing) {
			uint8_t prefix[IpmEa01ReplyCapacity];
			const size_t length = operation_reply(prefix, header.sequence, requested_scope, record, NULL, NULL);
			if (ipm_query_send(scope, value, prefix, length)) return 0;
		}

		/* 結果の確定や送出判定の間に、状態を読む権限も変わり得る。 */
		if ((resolving || disclosing) && !ipm_query_current(&scope->config, value, serial, source))
			return no_result(reply, header.sequence);
		if (record->delegated && !may_observe(grant, record, source))
			return no_result(reply, header.sequence);

		/* 本文のない状態応答にも同じ時限を適用する。 */
		ipm_time_limit_t *limit = scope->config.query->limit;
		if (limit && !value->cancelled && !ipm_time_permits(limit)) ipm_query_cancel(value);
		if (limit && value->cancelled) return no_result(reply, header.sequence);
	}

	/* 本文を渡せなかった場合も、状態照会には詳細な理由や委任参照を含めない。 */
	if (header.kind == IpmEa01Status)
		return minimal_status(reply, header.sequence, requested_scope, record);
	return operation_reply(reply, header.sequence, requested_scope, record, create ? grant : NULL, &created_ref);
}

size_t ipm_ea01_receive(ipm_ea01_scope_t *scope,
		       ipm_ea01_source_t source,
		       const uint8_t *frame,
		       size_t size,
		       uint8_t *reply,
		       size_t capacity) {
	return ipm_ea01_receive_bound(scope, source, frame, size, reply, capacity, (ipm_cbor_span_t){0});
}

size_t ipm_ea01_receive_bound(ipm_ea01_scope_t *scope, ipm_ea01_source_t source,
			      const uint8_t *frame, size_t size, uint8_t *reply, size_t capacity,
			      ipm_cbor_span_t input) {
	if (scope == NULL || reply == NULL || capacity < IpmEa01ReplyCapacity)
		return 0;
	ipm_frame_header_t header;
	if (ipm_decode_frame(IpmFrameEa01Request, frame, size, &header) != IpmFrameOk)
		return 0;
	if (input.len && (!input.data || input.len > UINT16_MAX || header.kind != IpmEa01Submit ||
			  scope->config.query || scope->config.delegation)) return 0;
	/* 停止の予約は通常の受付枠から独立しているが、返信先は同じ保護端点に限る。 */
	if (!valid_ref(source.reply_endpoint) || !same_ref(source.reply_endpoint, scope->config.recipient))
		return no_result(reply, header.sequence);

	ipm_cbor_reader_t reader = {
		.buf = frame + IpmFrameHeaderSize, .len = header.payload_len};
	if (header.kind == IpmEa01ControlStop || header.kind == IpmEa01ControlStatus)
		return receive_control(scope, source.principal, &header, &reader, reply);
	if (!same_ref(source.principal, scope->config.owner))
		return no_result(reply, header.sequence);
	if (header.kind != IpmEa01Submit && header.kind != IpmEa01Status &&
	    header.kind != IpmEa01Ack && header.kind != IpmEa01Delegate)
		return no_result(reply, header.sequence);

	/* 発行・開示中の記録を再入した ACK で回収させない。停止制御は先に処理する。
	 * 委任元と代理先は同じ委任の受付枠を共有する。 */
	ipm_delegation_t *grant = scope->config.delegation;
	if (grant && __atomic_test_and_set(&grant->receiving, __ATOMIC_ACQUIRE))
		return no_result(reply, header.sequence);

	if (__atomic_fetch_or(&scope->receiving, IpmReceiveActive, __ATOMIC_ACQUIRE)) {
		if (grant) __atomic_clear(&grant->receiving, __ATOMIC_RELEASE);
		return no_result(reply, header.sequence);
	}

	const size_t length = receive_operation(scope, source, header, reader, reply, capacity, input);
	if (scope->ordered_stop) ipm_ea01_finish_receive(scope);
	else __atomic_store_n(&scope->receiving, 0, __ATOMIC_RELEASE);
	if (grant) __atomic_clear(&grant->receiving, __ATOMIC_RELEASE);
	return length;
}
