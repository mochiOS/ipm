/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_WIRE_WRITE_H
#define IPM_WIRE_WRITE_H

#include "abi/frame.h"

static inline size_t ipm_write_cbor_uint(uint8_t *out, const uint64_t value) {
	if (value < 24) {
		out[0] = (uint8_t)value;
		return 1;
	}

	size_t width;
	if (value <= UINT8_MAX) {
		out[0] = 24;
		width = 1;
	} else if (value <= UINT16_MAX) {
		out[0] = 25;
		width = 2;
	} else if (value <= UINT32_MAX) {
		out[0] = 26;
		width = 4;
	} else {
		out[0] = 27;
		width = 8;
	}
	for (size_t i = 0; i < width; i++)
		out[1 + i] = (uint8_t)(value >> (8 * (width - i - 1)));
	return width + 1;
}

static inline void ipm_write_frame_header(uint8_t *out,
				   const uint8_t protocol,
				   const uint16_t kind,
				   const uint32_t length,
				   const uint64_t sequence) {
	for (size_t i = 0; i < IpmFrameHeaderSize; i++) out[i] = 0;
	out[0] = 'E';
	out[1] = 'A';
	out[2] = protocol;
	out[3] = '1';
	out[4] = 1;
	out[8] = (uint8_t)kind;
	out[9] = (uint8_t)(kind >> 8);
	for (size_t i = 0; i < 4; i++) out[12 + i] = (uint8_t)(length >> (8 * i));
	for (size_t i = 0; i < 8; i++) out[16 + i] = (uint8_t)(sequence >> (8 * i));
}

#endif
