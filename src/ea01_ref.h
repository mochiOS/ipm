/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_REF_H
#define IPM_EA01_REF_H

#include "ea01_dispatch.h"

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

#endif
