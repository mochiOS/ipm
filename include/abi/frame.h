/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_ABI_FRAME_H
#define IPM_ABI_FRAME_H

#include <stdint.h>
#include "static.h"

typedef struct ipm_frame_header ipm_frame_header_t;

struct ipm_frame_header {
	uint8_t magic[4];
	uint16_t major;
	uint16_t minor;
	uint16_t kind;
	uint16_t flags;
	uint32_t payload_len;
	uint64_t sequence;
};	// 24 Byte

StaticAssert(
	sizeof(ipm_frame_header_t) == 24,
	frame_header_size
);

#endif // IPM_ABI_FRAME_H
