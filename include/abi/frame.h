/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_ABI_FRAME_H
#define IPM_ABI_FRAME_H

#include <stddef.h>
#include <stdint.h>

#define IpmFrameHeaderSize 24u
#define IpmFrameMaxPayload 1048576u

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
	IpmFrameWrongProtocol,
	IpmFrameInvalidKind,
	IpmFrameInvalidPayload,
} ipm_frame_error_t;

typedef enum ipm_frame_endpoint {
	IpmFrameEa01Request,
	IpmFrameEa01Reply,
	IpmFrameEap1Request,
	IpmFrameEap1Response,
} ipm_frame_endpoint_t;

ipm_frame_error_t ipm_decode_frame_header(const uint8_t *buf,
					  size_t len,
			    ipm_frame_header_t *out);

/* The caller selects the endpoint and supplies a stable copy of the frame. */
ipm_frame_error_t ipm_decode_frame(ipm_frame_endpoint_t endpoint,
				  const uint8_t *buf,
				  size_t len,
				  ipm_frame_header_t *out);

#endif // IPM_ABI_FRAME_H
