/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_ABI_FRAME_H
#define IPM_ABI_FRAME_H

#include <stdint.h>
#include "static.h"

#define IpmFrameHeaderSize 24u

typedef struct ipm_frame_header ipm_frame_header_t;

struct ipm_frame_header {
	uint8_t magic[4];
	uint16_t major;
	uint16_t minor;
	uint16_t kind;
	uint16_t flags;
	uint32_t payload_len;
	uint64_t sequence;
};

typedef enum ipm_frame_error {
	IpmFrameOk = 0,
	IpmFrameInvalidArgument,
	IpmFrameTruncated,
	IpmFrameInvalidLength,
	IpmFrameInvalidMagic,
	IpmFrameInvalidVersion,
	IpmFrameInvalidFlags,
	IpmFrameInvalidSequence,
} ipm_frame_error_t;

ipm_frame_error_t ipm_decode_frame_header(const uint8_t *buf,
					  size_t len,
			    ipm_frame_header_t *out);

#endif // IPM_ABI_FRAME_H
