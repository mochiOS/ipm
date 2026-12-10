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

int main(void) {
	RunTest(test_status_payload);
	return ipm_test_end();
}