/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "framework/test.h"

#include <string.h>

static const uint8_t valid_frame[] = {
	'E',  'A',  'P', '1', 1,   0,	    // Major
	0,    0,			    // Minor
	4,    0,			    // Kind
	0,    0,			    // Flags
	5,    0,    0,	 0,		    // Payload length
	1,    0,    0,	 0,   0,   0, 0, 0, // Sequence
	0x82, 0x82, 1,	 1,   0xf6	    // Payload
};

static void test_valid_frame(void) {
	ipm_frame_header_t header = {0};

	Assert(ipm_decode_frame_header(valid_frame, sizeof(valid_frame),
				       &header) == IpmFrameOk);

	Assert(memcmp(header.magic, "EAP1", 4) == 0);
	Assert(header.major == 1);
	Assert(header.minor == 0);
	Assert(header.kind == 4);
	Assert(header.flags == 0);
	Assert(header.payload_len == 5);
	Assert(header.sequence == 1);
}

static void test_null_argument(void) {
	ipm_frame_header_t header;

	Assert(ipm_decode_frame_header(NULL, sizeof(valid_frame), &header) ==
	       IpmFrameInvalidArgument);

	Assert(ipm_decode_frame_header(valid_frame, sizeof(valid_frame),
				       NULL) == IpmFrameInvalidArgument);
}

static void test_truncated_frame(void) {
	ipm_frame_header_t header;

	for (size_t i = 0; i < IpmFrameHeaderSize; i++) {
		Assert(ipm_decode_frame_header(valid_frame, i, &header) ==
		       IpmFrameTruncated);
	}
}

static void test_invalid_header(void) {
	const struct {
		size_t offset;
		uint8_t value;
		ipm_frame_error_t expected;
	} cases[] = {
		{0,  'X', IpmFrameInvalidMagic	 },
		{4,  2,	  IpmFrameInvalidVersion },
		{6,  1,	  IpmFrameInvalidVersion },
		{10, 1,	  IpmFrameInvalidFlags	 },
		{12, 4,	  IpmFrameInvalidLength	 },
		{16, 0,	  IpmFrameInvalidSequence}
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint8_t buf[sizeof(valid_frame)];
		ipm_frame_header_t header;

		memcpy(buf, valid_frame, sizeof(buf));
		buf[cases[i].offset] = cases[i].value;

		Assert(ipm_decode_frame_header(buf, sizeof(buf), &header) ==
		       cases[i].expected);
	}
}

static void test_output_unchanged(void) {
	ipm_frame_header_t header;
	uint8_t original[sizeof(header)];
	uint8_t buf[sizeof(valid_frame)];

	memset(&header, 0xa5, sizeof(header));
	memcpy(original, &header, sizeof(header));

	memcpy(buf, valid_frame, sizeof(buf));
	buf[0] = 'X';

	Assert(ipm_decode_frame_header(buf, sizeof(buf), &header) ==
	       IpmFrameInvalidMagic);

	Assert(memcmp(&header, original, sizeof(header)) == 0);
}

int main(void) {
	RunTest(test_valid_frame);
	RunTest(test_null_argument);
	RunTest(test_truncated_frame);
	RunTest(test_invalid_header);
	RunTest(test_output_unchanged);

	return ipm_test_end();
}