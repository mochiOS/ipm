/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "query_internal.h"
#include "clock_page.h"
#include "ea01.h"
#include "ipm_endian.h"
#include "ea01_ref.h"
#include "wire_write.h"

#include <string.h>

bool ipm_query_bound(const ipm_ea01_scope_config_t *config) {
	const ipm_query_t *query = config->query;
	/* この構成では一つの停止対象がスコープ内の全開示を管理する。 */
	return !config->issue && !config->delegation && config->controls.count == 1 &&
	       query->grants &&
	       query->count == config->count && query->byte_limit &&
	       query->byte_limit <= IpmQueryMaxBytes &&
	       query->chunk_limit && query->chunk_limit <= query->byte_limit &&
	       query->snapshot && query->authorize && query->deliver;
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

ipm_ea01_result_t ipm_query_accept(const ipm_ea01_scope_config_t *config, size_t index,
				  const ipm_ea01_submit_t *submit) {
	const ipm_query_t *query = config->query;
	ipm_query_grant_t *grant = &query->grants[index];
	*grant = (ipm_query_grant_t){
		.scope = config->scope, .source = {config->owner, config->recipient}, .request = *submit};

	ipm_ea01_reason_t reason = query->snapshot(config->context, submit, &grant->value);
	if ((unsigned)reason > IpmEa01ReasonUnsupported) reason = IpmEa01ReasonEvaluationError;
	if (!reason && !validate_units(grant, query)) reason = IpmEa01ReasonEvaluationError;
	if (!reason && (!query->authorize(config->context, grant, IpmQueryAccept) ||
	                grant->cancelled || !ipm_time_permits(query->limit)))
		reason = IpmEa01ReasonDenied;

	if (reason) {
		grant->value = (ipm_query_value_t){0};
		grant->end = 0;
		ipm_query_cancel(grant);
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason};
	}
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

bool ipm_query_current(const ipm_ea01_scope_config_t *config, const ipm_query_grant_t *grant,
		       uint64_t serial, ipm_ea01_source_t source) {
	return grant->request.serial == serial && same_ref(grant->scope, config->scope) &&
	       same_ref(grant->source.principal, source.principal) &&
	       same_ref(grant->source.reply_endpoint, source.reply_endpoint) &&
	       config->query->authorize(config->context, grant, IpmQueryObserve);
}

static bool can_repeat(const ipm_query_grant_t *grant) {
	const ipm_query_budget_t limit = grant->value.budget;
	return grant->issued.deliveries < limit.deliveries &&
	       grant->issued.bytes <= limit.bytes && grant->value.size <= limit.bytes - grant->issued.bytes;
}

bool ipm_query_send(const ipm_ea01_scope_config_t *config, ipm_query_grant_t *grant,
		    const uint8_t *reply, size_t length) {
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
	if (!query->authorize(config->context, grant, IpmQueryDisclose) || grant->cancelled ||
	    !ipm_time_permits(query->limit)) {
		ipm_query_cancel(grant);
		return false;
	}

	/* 端点へ渡す前に消費する。確認を失っても残量を戻さない。 */
	grant->issued.deliveries++;
	grant->issued.bytes += size;
	grant->spent = repeat ? !can_repeat(grant) : grant->end == grant->value.size;
	grant->uncertain = true;
	const ipm_cbor_span_t bytes = {frame, end};
	const ipm_query_delivery_t delivery = query->deliver(config->context, grant->source, bytes);
	if (delivery == IpmQueryDelivered) confirm_unit(grant);
	if (delivery == IpmQueryNotDelivered) {
		/* 消費済みの枠と確認位置は維持し、未送出の残りを取り消す。 */
		grant->uncertain = false;
		ipm_query_cancel(grant);
		return false;
	}
	return true;
}
