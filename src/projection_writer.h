/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROJECTION_WRITER_H
#define IPM_PROJECTION_WRITER_H

#include "ea01_ref.h"
#include "wire_write.h"

#include <string.h>

struct writer {
	uint8_t *data;
	size_t size;
	size_t capacity;
};

static inline bool append(struct writer *out, const uint8_t *data, size_t length) {
	if (length > out->capacity - out->size) return false;
	if (out->data) memcpy(out->data + out->size, data, length);
	out->size += length;
	return true;
}

static inline bool byte(struct writer *out, uint8_t value) {
	return append(out, &value, 1);
}

static inline bool number(struct writer *out, uint64_t value) {
	uint8_t encoded[9];
	const size_t size = ipm_write_cbor_uint(encoded, value);
	return append(out, encoded, size);
}

static inline bool reference(struct writer *out, ipm_ea01_ref_t ref) {
	return valid_ref(ref) && byte(out, 0x82) && number(out, ref.id) &&
	       number(out, ref.generation);
}

static inline bool gate_row(struct writer *out, ipm_ea01_ref_t gate, uint64_t epoch, uint8_t kind) {
	return epoch && kind <= 6 && byte(out, 0x83) && reference(out, gate) &&
	       number(out, epoch) && number(out, kind);
}

/* 再開する各ゲートを旧発行世代の停止証拠に結び付ける。 */
static inline bool resume_row(struct writer *out, ipm_ea01_ref_t gate, uint64_t epoch,
			      ipm_ea01_ref_t control, const uint8_t digest[32]) {
	return epoch && epoch < UINT64_MAX && byte(out, 0x85) && reference(out, gate) &&
	       number(out, epoch) && number(out, epoch + 1) && reference(out, control) &&
	       byte(out, 0x58) && byte(out, 32) && append(out, digest, 32);
}

#endif
