/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "cbor.h"
#include "framework/test.h"

static void test_status_payload(void) {
	const uint8_t buf[] = {0x82, 0x82, 0x01, 0x01, 0xf6};

	ipm_cbor_reader_t reader = {
		.buf = buf, .len = sizeof(buf), .offset = 0};

	uint64_t count = 0;
	uint64_t id = 0;
	uint64_t generation = 0;

	Assert(ipm_cbor_read_array(&reader, &count) == IpmCborOk);
	Assert(count == 2);

	Assert(ipm_cbor_read_array(&reader, &count) == IpmCborOk);
	Assert(count == 2);

	Assert(ipm_cbor_read_uint(&reader, &id) == IpmCborOk);
	Assert(id == 1);

	Assert(ipm_cbor_read_uint(&reader, &generation) == IpmCborOk);
	Assert(generation == 1);

	Assert(ipm_cbor_read_null(&reader) == IpmCborOk);
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
}

static void test_invalid_uint(void) {
	const struct {
		uint8_t buf[3];
		size_t len;
		ipm_cbor_error_t expected;
	} cases[] = {
		{{0x18},	     1, IpmCborInvalidLen  },
		{{0x18, 0x17},	     2, IpmCborInvalidByte },
		{{0x19, 0x00, 0xff}, 3, IpmCborInvalidByte },
		{{0x1c},	     1, IpmCborInvalidByte },
		{{0x1f},	     1, IpmCborInvalidByte },
		{{0x82},	     1, IpmCborInvalidTypes}
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_cbor_reader_t reader = {
			.buf = cases[i].buf, .len = cases[i].len, .offset = 0};

		uint64_t value = 123;

		Assert(ipm_cbor_read_uint(&reader, &value) ==
		       cases[i].expected);

		Assert(reader.offset == 0);
		Assert(value == 123);
	}
}

int main(void) {
	RunTest(test_status_payload);
	RunTest(test_invalid_uint);
	return ipm_test_end();
}