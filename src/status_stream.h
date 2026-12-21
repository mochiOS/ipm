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
		status->size = size;
		status->length = length;
		for (size_t j = 0; j < size; j++) status->request[j] = request[j];
		for (size_t j = 0; j < length; j++) status->reply[j] = reply[j];
		return;
	}
}

static inline bool matches_status(const ipm_status_template_t *status, ipm_ea01_source_t source,
				 const uint8_t *request, size_t size, uint64_t ticket) {
	const ipm_ea01_control_record_t *record = status->record;
	if (!record || !record->closed || record->phase != IpmEa01ControlStopped ||
	    !same_ref(record->observer, source.principal) || !valid_ref(source.reply_endpoint) ||
	    !same_ref(record->id, status->id) || size != status->size)
		return false;

	return ipm_stream_matches(request, size, status->request, status->size, ticket);
}

#endif
