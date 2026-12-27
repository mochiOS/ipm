/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_STATUS_STREAM_H
#define IPM_STATUS_STREAM_H

#include "abi/frame.h"
#include "ea01.h"
#include "ea01_ref.h"
#include "ea01_stream.h"

/* 停止済みの照会だけを一連の転送中に再利用する。端点の再割当後は無効。 */
typedef struct {
	const ipm_ea01_scope_t *scope;
	ipm_ea01_ref_t scope_id;
	uint64_t reference_epoch;
	size_t index;
	ipm_ea01_ref_t id;
	ipm_ea01_ref_t target;
	ipm_ea01_source_t source;
	uint8_t request[IpmStreamBytes];
	uint8_t reply[IpmStreamBytes];
	size_t size, length;
} ipm_status_template_t;

static inline void remember_status(ipm_status_template_t *status, const ipm_ea01_scope_t *scope,
				   ipm_ea01_source_t source, const uint8_t *request, size_t size,
				   const uint8_t *reply, size_t length) {
	if (size <= IpmFrameHeaderSize || size > IpmStreamBytes || length < IpmFrameHeaderSize + 2 ||
	    length > IpmStreamBytes || reply[IpmFrameHeaderSize + 1] != 0 ||
	    !valid_ref(source.reply_endpoint) || !same_ref(scope->config.recipient, source.reply_endpoint))
		return;

	ipm_cbor_reader_t reader = {.buf = request + IpmFrameHeaderSize, .len = size - IpmFrameHeaderSize};
	uint64_t fields;
	ipm_ea01_ref_t id;
	if (ipm_cbor_read_array(&reader, &fields) != IpmCborOk || fields != 1 || !read_ref(&reader, &id))
		return;

	id = local_ref(id, scope->config.reference_epoch);
	const ipm_ea01_controls_t *controls = &scope->config.controls;
	for (size_t i = 0; i < controls->count; i++) {
		const ipm_ea01_control_record_t *record = &controls->records[i];
		if (!same_ref(record->id, id)) continue;
		if (!record->closed || record->phase != IpmEa01ControlStopped ||
		    !same_ref(record->observer, source.principal))
			return;

		status->scope = scope;
		status->scope_id = scope->config.scope;
		status->reference_epoch = scope->config.reference_epoch;
		status->index = i;
		status->id = id;
		status->target = record->target;
		status->source = source;
		status->size = size;
		status->length = length;
		for (size_t j = 0; j < size; j++) status->request[j] = request[j];
		for (size_t j = 0; j < length; j++) status->reply[j] = reply[j];
		return;
	}
}

static inline bool status_is_current(const ipm_status_template_t *status, ipm_ea01_source_t source) {
	if (!status->scope) return false;
	const ipm_ea01_scope_config_t *config = &status->scope->config;
	if (status->reference_epoch != config->reference_epoch ||
	    !same_ref(config->scope, status->scope_id) || !same_ref(config->recipient, source.reply_endpoint) ||
	    status->index >= config->controls.count)
		return false;

	/* 再登録前の停止記録を参照しない。現在の予約表から同じ枠を取り直す。 */
	const ipm_ea01_control_record_t *record = &config->controls.records[status->index];
	return record->closed && record->phase == IpmEa01ControlStopped &&
	       same_ref(status->source.principal, source.principal) &&
	       same_ref(status->source.reply_endpoint, source.reply_endpoint) &&
	       same_ref(record->observer, source.principal) && same_ref(record->target, status->target) &&
	       same_ref(record->id, status->id);
}

#endif
