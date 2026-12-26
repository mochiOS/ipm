/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_REF_H
#define IPM_EA01_REF_H

#include "ea01_dispatch.h"
#include "abi/frame.h"

static inline bool valid_ref(const ipm_ea01_ref_t ref) {
	return ref.id != 0 && ref.generation != 0;
}

static inline bool same_ref(const ipm_ea01_ref_t a, const ipm_ea01_ref_t b) {
	return a.id == b.id && a.generation == b.generation;
}

static inline bool read_ref(ipm_cbor_reader_t *reader, ipm_ea01_ref_t *out) {
	uint64_t count;
	return ipm_cbor_read_array(reader, &count) == IpmCborOk && count == 2 &&
	       ipm_cbor_read_uint(reader, &out->id) == IpmCborOk &&
	       ipm_cbor_read_uint(reader, &out->generation) == IpmCborOk &&
	       valid_ref(*out);
}

/* 振り分け専用。受信側で改めて要求全体と端点を照合する。 */
static inline bool request_reference(const uint8_t *frame, size_t size, ipm_frame_header_t *header,
				     ipm_ea01_ref_t *ref) {
	if (ipm_decode_frame(IpmFrameEa01Request, frame, size, header) != IpmFrameOk)
		return false;

	ipm_cbor_reader_t reader = {frame + IpmFrameHeaderSize, header->payload_len, 0};
	uint64_t fields;
	return ipm_cbor_read_array(&reader, &fields) == IpmCborOk && fields && read_ref(&reader, ref);
}

#endif
