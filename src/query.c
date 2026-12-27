/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "query_internal.h"
#include "ea01_gate.h"
#include "query_disclosure.h"
#include "clock_page.h"
#include "boot_query.h"
#include "delegation_internal.h"
#include "ea01.h"
#include "ipm_endian.h"
#include "ea01_ref.h"
#include "wire_write.h"

#include <string.h>

bool ipm_query_bound(const ipm_ea01_scope_config_t *config) {
	const ipm_query_t *query = config->query;
	const ipm_delegation_t *delegation = config->delegation;
	const ipm_query_transport_t *transport = config->transport;
	if (transport && (!transport->epoch || !transport->poll)) return false;
	if (transport && !delegation && (query->deliver || !transport->handoff)) return false;
	if (config->disclosure && !disclosure_bound(config)) return false;
	if (delegation) {
		/* 委任の再検査と同期送出を分離しない。遅延を許すのは受領確認だけ。 */
		if (!query->deliver || (transport && (transport->handoff ||
		    transport->epoch != delegation->ref.generation))) return false;

		const ipm_logical_delegation_t *binding = delegation->logical;
		if (query->resolve || !binding || binding->query != query || !binding->operation || binding->operation->effect ||
		    binding->operation->modes != BootDelegated || binding->targets || query->snapshot ||
		    !same_ref(config->scope, delegation->agent_scope)) return false;
	} else if (!query->snapshot) return false;

	/* この構成では一つの停止対象がスコープ内の全開示を管理する。 */
	return !config->issue && config->controls.count == 1 &&
	       query->grants &&
	       query->count == config->count && query->byte_limit &&
	       query->byte_limit <= IpmQueryMaxBytes &&
	       query->chunk_limit && query->chunk_limit <= query->byte_limit &&
	       query->authorize && (query->deliver || transport);
}

void ipm_query_cancel(ipm_query_grant_t *grant) {
	grant->cancelled = true;
}

/* REPLY と OperationResult の二階層を含め、末尾まで検証してから先頭を許可する。 */
static bool validate_units(ipm_query_grant_t *grant, const ipm_query_t *query) {
	const ipm_query_value_t *value = &grant->value;
	if (!valid_ref(value->target) || !value->version || !value->size ||
	    value->size > query->byte_limit || value->size > IpmQueryMaxBytes)
		return false;

	ipm_cbor_reader_t reader = {value->bytes, value->size, 0};
	size_t count = 0;
	while (reader.offset < reader.len) {
		if (++count > query->chunk_limit || reader.buf[reader.offset] == 0xf6 ||
		    ipm_cbor_skip_nested(&reader, 2) != IpmCborOk)
			return false;
		if (count == 1) grant->end = reader.offset;
	}
	if (!value->budget.deliveries) return !value->budget.bytes;
	return count == 1 && value->budget.bytes >= value->size;
}

static void confirm_unit(ipm_query_grant_t *grant) {
	grant->confirmed = grant->end;
	grant->uncertain = false;
	if (grant->confirmed == grant->value.size) return;

	ipm_cbor_reader_t reader = {grant->value.bytes, grant->value.size, grant->confirmed};
	if (ipm_cbor_skip_nested(&reader, 2) != IpmCborOk) {
		ipm_query_cancel(grant);
		return;
	}
	grant->end = reader.offset;
}

static ipm_ea01_reason_t snapshot_value(const ipm_ea01_scope_config_t *config,
					const ipm_ea01_submit_t *request, ipm_query_value_t *value) {
	const ipm_delegation_t *delegation = config->delegation;
	if (!delegation) return config->query->snapshot(config->context, request, value);

	const ipm_logical_delegation_t *binding = delegation->logical;
	const ipm_ea01_control_record_t *control = config->controls.records;
	if (delegation->consumed || delegation->revoked || delegation->clock_failed || control->closed ||
	    !same_ref(control->target, request->authority) || !ipm_boot_delegable(binding, request))
		return IpmEa01ReasonDenied;

	ipm_effect_store_t snapshot;
	if (!ipm_boot_snapshot(binding->store, &snapshot)) return IpmEa01ReasonEvaluationLimit;
	value->target = control->target;
	value->version = snapshot.version;
	return ipm_boot_query_read(binding->rules, &snapshot.current, request, value);
}

/* 受理後は固定済みの値だけを返す。権限の再検査で本文を再生成しない。 */
static bool delegated_value(const ipm_ea01_scope_config_t *config, const ipm_query_grant_t *grant,
			    ipm_delegation_boundary_t boundary) {
	ipm_delegation_t *delegation = config->delegation;
	if (!delegation) return true;

	const ipm_logical_delegation_t *binding = delegation->logical;
	const ipm_ea01_control_record_t *control = config->controls.records;
	if (delegation->consumed != (boundary == IpmDelegatePayload) ||
	    !same_ref(control->target, grant->value.target) ||
	    !same_ref(grant->source.principal, delegation->request.agent) ||
	    !same_ref(grant->source.reply_endpoint, delegation->request.recipient)) return false;

	if (boundary == IpmDelegatePayload) {
		ipm_effect_store_t snapshot;
		if (!ipm_boot_snapshot(binding->store, &snapshot) || snapshot.version != grant->value.version ||
		    !ipm_boot_query_permits(binding->rules, &snapshot.current, &grant->request)) return false;
	}

	return ipm_delegation_permits(delegation, boundary) && !control->closed && !grant->cancelled &&
	       ipm_same_projection(binding->registry, &binding->rules->initial) &&
	       ipm_boot_query_current(binding->store, grant->value.version);
}

static bool valid_reservation(const ipm_query_value_t *value) {
	return valid_ref(value->target) && value->version && !value->size &&
	       value->budget.deliveries && value->budget.bytes;
}

ipm_ea01_result_t ipm_query_accept(const ipm_ea01_scope_config_t *config, size_t index,
				  const ipm_ea01_submit_t *submit) {
	const ipm_query_t *query = config->query;
	ipm_query_grant_t *grant = &query->grants[index];
	*grant = (ipm_query_grant_t){
		.scope = config->scope, .source = {config->owner, config->recipient}, .request = *submit};

	ipm_ea01_reason_t reason = config->disclosure && disclosure_operation(submit)
		? saved_value(config, grant) : snapshot_value(config, submit, &grant->value);
	if ((unsigned)reason > IpmEa01ReasonUnsupported) reason = IpmEa01ReasonEvaluationError;
	const bool pending = query->resolve && !grant->value.size;
	if (!reason && !(pending ? valid_reservation(&grant->value) : validate_units(grant, query)))
		reason = IpmEa01ReasonEvaluationError;
	/* 委任の認可中にも時刻が進むため、照会自身の期限は認可後に判定する。 */
	if (!reason && (!permitted(config, grant, IpmQueryAccept) || grant->cancelled ||
	                !delegated_value(config, grant, IpmDelegateUse) || !ipm_time_permits(query->limit)))
		reason = IpmEa01ReasonDenied;

	if (reason) {
		grant->value = (ipm_query_value_t){0};
		grant->end = 0;
		ipm_query_cancel(grant);
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason};
	}
	if (pending)
		return (ipm_ea01_result_t){IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone};

	/* 委任の受付枠を保持したまま、返却枠と受理記録を同時に確定する。 */
	if (config->delegation) config->delegation->consumed = true;
	if (grant->origin) config->disclosure->consumed = true;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* 返却枠はスコープの世代と通番で一意。結果の到着で宛先や予算を変更しない。 */
static bool matches_reservation(const ipm_query_value_t *slot, const ipm_query_value_t *value) {
	return same_ref(slot->target, value->target) && slot->version == value->version &&
	       slot->budget.deliveries == value->budget.deliveries && slot->budget.bytes == value->budget.bytes;
}

void ipm_query_materialize(const ipm_ea01_scope_config_t *config, size_t index) {
	const ipm_query_t *query = config->query;
	ipm_ea01_record_t *record = &config->records[index];
	ipm_query_grant_t *slot = &query->grants[index];
	if (!query->resolve || record->result.phase != IpmEa01InProgress) return;

	ipm_query_grant_t candidate = *slot;
	candidate.value = (ipm_query_value_t){0};
	ipm_query_resolution_t result = IpmQueryFailed;
	if (!slot->cancelled && !config->controls.records[0].closed)
		result = query->resolve(config->context, slot, &candidate.value);
	if (result == IpmQueryWaiting && !slot->cancelled) return;

	if (result == IpmQueryReady && matches_reservation(&slot->value, &candidate.value) &&
	    validate_units(&candidate, query) && query->authorize(config->context, &candidate, IpmQueryMaterialize) &&
	    !slot->cancelled && !config->controls.records[0].closed && ipm_time_permits(query->limit)) {
		*slot = candidate;
		record->result = (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
		return;
	}

	ipm_query_cancel(slot);
	record->result = (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
}

bool ipm_query_current(const ipm_ea01_scope_config_t *config, const ipm_query_grant_t *grant,
		       uint64_t serial, ipm_ea01_source_t source) {
	return grant->request.serial == serial && same_ref(grant->scope, config->scope) &&
	       same_ref(grant->source.principal, source.principal) &&
	       same_ref(grant->source.reply_endpoint, source.reply_endpoint) &&
	       permitted(config, grant, IpmQueryObserve);
}

static bool can_repeat(const ipm_query_grant_t *grant) {
	const ipm_query_budget_t limit = grant->value.budget;
	return grant->issued.deliveries < limit.deliveries &&
	       grant->issued.bytes <= limit.bytes && grant->value.size <= limit.bytes - grant->issued.bytes;
}

static ipm_query_transfer_t transfer(const ipm_query_transport_t *transport,
				     const ipm_query_grant_t *grant) {
	return (ipm_query_transfer_t){
		.epoch = transport->epoch, .scope = grant->scope, .source = grant->source,
		.serial = grant->request.serial, .target = grant->value.target,
		.version = grant->value.version, .ordinal = grant->issued.deliveries,
		.first = grant->value.budget.deliveries ? 0 : grant->confirmed, .end = grant->end};
}

static bool same_transfer(const ipm_query_transfer_t *a, const ipm_query_transfer_t *b) {
	return a->epoch == b->epoch && same_ref(a->scope, b->scope) && a->serial == b->serial &&
	       same_ref(a->source.principal, b->source.principal) &&
	       same_ref(a->source.reply_endpoint, b->source.reply_endpoint) &&
	       same_ref(a->target, b->target) && a->version == b->version &&
	       a->ordinal == b->ordinal && a->first == b->first && a->end == b->end;
}

static void record_delivery(ipm_query_grant_t *grant, ipm_query_delivery_t delivery) {
	if (delivery == IpmQueryDelivered) confirm_unit(grant);
	if (delivery == IpmQueryNotDelivered) {
		/* 消費済みの枠と確認位置は維持し、未送出の残りを取り消す。 */
		grant->uncertain = false;
		ipm_query_cancel(grant);
	}
}

bool ipm_query_settle(const ipm_ea01_scope_config_t *config, size_t index) {
	const ipm_query_transport_t *transport = config->transport;
	ipm_query_grant_t *grant = &config->query->grants[index];
	if (!config->records[index].serial || !grant->uncertain ||
	    config->records[index].serial != grant->request.serial) return false;

	/* 同期送出済みの委任は受領票だけを待つ。非同期転送では権限の変化も調べる。 */
	if (!grant->cancelled && transport->handoff && !permitted(config, grant, IpmQueryPending))
		ipm_query_cancel(grant);
	if (!grant->cancelled && !ipm_time_permits(config->query->limit)) ipm_query_cancel(grant);

	/* 取消後も受信済みの証拠を回収し、確定するまで送出枠を保持する。 */
	const ipm_query_transfer_t expected = transfer(transport, grant);
	ipm_query_transfer_t receipt = {0};
	const ipm_query_delivery_t result = transport->poll(config->context, expected.serial, &receipt);
	if (result != IpmQueryDelivered && result != IpmQueryNotDelivered) return false;
	if (!same_transfer(&expected, &receipt)) return false;

	record_delivery(grant, result);
	return true;
}

bool ipm_query_send(ipm_ea01_scope_t *scope, ipm_query_grant_t *grant,
		    const uint8_t *reply, size_t length) {
	const ipm_ea01_scope_config_t *config = &scope->config;
	const bool repeat = grant->value.budget.deliveries != 0;
	if (repeat && !can_repeat(grant)) return false;

	const size_t start = repeat ? 0 : grant->confirmed;
	if (grant->uncertain || start >= grant->end ||
	    grant->end > grant->value.size || grant->value.size > IpmQueryMaxBytes)
		return false;
	if (grant->cancelled || grant->spent || !length || length > IpmEa01ReplyCapacity)
		return false;

	/* 保護領域で null を固定済みの値に置き換え、端点への引き渡し直前に再検査する。 */
	uint8_t frame[IpmEa01ReplyCapacity + IpmQueryMaxBytes];
	const size_t size = grant->end - start;
	if (size > IpmQueryMaxBytes) return false;
	const size_t end = length - 1 + size;
	memcpy(frame, reply, length - 1);
	memcpy(frame + length - 1, grant->value.bytes + start, size);
	ipm_write_frame_header(frame, '0', IpmEa01Reply, (uint32_t)(end - IpmFrameHeaderSize),
			       ipm_read_le64(reply + 16));

	const ipm_query_t *query = config->query;
	if (!permitted(config, grant, IpmQueryDisclose) || grant->cancelled ||
	    !delegated_value(config, grant, IpmDelegatePayload) || !ipm_time_permits(query->limit)) {
		ipm_query_cancel(grant);
		return false;
	}

	/* 停止の受付と送出を順序付ける。確定後は送出結果を記録するまで枠を保持する。 */
	if (!ipm_ea01_begin_handoff(scope)) {
		ipm_query_cancel(grant);
		return false;
	}

	/* 端点へ渡す前に消費する。確認を失っても残量を戻さない。 */
	grant->issued.deliveries++;
	grant->issued.bytes += size;
	grant->spent = repeat ? !can_repeat(grant) : grant->end == grant->value.size;
	grant->uncertain = true;
	const ipm_cbor_span_t bytes = {frame, end};
	ipm_query_delivery_t delivery;
	if (config->transport && config->transport->handoff) {
		const ipm_query_transfer_t unit = transfer(config->transport, grant);
		delivery = config->transport->handoff(config->context, &unit, bytes);
	} else {
		delivery = query->deliver(config->context, grant->source, bytes);
	}
	record_delivery(grant, delivery);
	return delivery != IpmQueryNotDelivered;
}
