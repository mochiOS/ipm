/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "ipm_endian.h"

static ipm_frame_error_t verify_headers(const ipm_frame_header_t *out,
					size_t len);

ipm_frame_error_t ipm_decode_frame_header(const uint8_t *buf,
					  const size_t len,
					  ipm_frame_header_t *out) {
	if (buf == NULL || out == NULL) return IpmFrameInvalidArgument;
	if (len < IpmFrameHeaderSize) return IpmFrameTruncated;

	ipm_frame_header_t header = *out;

	for (size_t i = 0; i < 4; i++)
		header.magic[i] = buf[i];

	header.major = ipm_read_le16(buf + 4);
	header.minor = ipm_read_le16(buf + 6);
	header.kind = ipm_read_le16(buf + 8);
	header.flags = ipm_read_le16(buf + 10);
	header.payload_len = ipm_read_le32(buf + 12);
	header.sequence = ipm_read_le64(buf + 16);

	const ipm_frame_error_t result = verify_headers(&header, len);
	if (result != IpmFrameOk) return result;

	*out = header;

	return IpmFrameOk;
}

static ipm_frame_error_t verify_headers(const ipm_frame_header_t *out,
					const size_t len) {
	if (out->payload_len != len - IpmFrameHeaderSize)
		return IpmFrameInvalidLength;

	if (out->major != 1) return IpmFrameInvalidVersion;
	if (out->minor != 0) return IpmFrameInvalidVersion;
	if (out->flags != 0) return IpmFrameInvalidFlags;
	if (out->sequence == 0) return IpmFrameInvalidSequence;
	if (out->magic[0] != 'E' || out->magic[1] != 'A' ||
	    (out->magic[2] != '0' && out->magic[2] != 'P') ||
	    out->magic[3] != '1')
		return IpmFrameInvalidMagic; // EA01 / EAP1

	return IpmFrameOk;
}
