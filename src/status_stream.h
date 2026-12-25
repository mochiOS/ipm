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

/* Remember only a validated ControlStatus for a terminal record. This is
 * private to one serialized receiver and expires at the end of the burst. */
typedef struct {
	const ipm_ea01_control_record_t *record;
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
	    !valid_ref(source.reply_endpoint))
		return;

	ipm_cbor_reader_t reader = {.buf = request + IpmFrameHeaderSize, .len = size - IpmFrameHeaderSize};
	uint64_t fields;
	ipm_ea01_ref_t id;
	if (ipm_cbor_read_array(&reader, &fields) != IpmCborOk || fields != 1 || !read_ref(&reader, &id))
		return;

	const ipm_ea01_controls_t *controls = &scope->config.controls;
	for (size_t i = 0; i < controls->count; i++) {
		const ipm_ea01_control_record_t *record = &controls->records[i];
		if (!same_ref(record->id, id)) continue;
		if (!record->closed || record->phase != IpmEa01ControlStopped ||
		    !same_ref(record->observer, source.principal))
			return;

		status->record = record;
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
	const ipm_ea01_control_record_t *record = status->record;
	return record && record->closed && record->phase == IpmEa01ControlStopped &&
	       same_ref(status->source.principal, source.principal) &&
	       same_ref(status->source.reply_endpoint, source.reply_endpoint) &&
	       same_ref(record->observer, source.principal) && same_ref(record->target, status->target) &&
	       same_ref(record->id, status->id);
}

#endif
