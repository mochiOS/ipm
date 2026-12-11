/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ipm_endian.h"
#include "framework/test.h"

static void test_read_le16(void) {
	const uint8_t max[] = {0xff, 0xff};
	const uint8_t min[] = {0x00, 0x00};
	const uint8_t normal[] = {0x34, 0x12};

	Assert(ipm_read_le16(max) == UINT16_MAX);
	Assert(ipm_read_le16(min) == 0);
	Assert(ipm_read_le16(normal) == 0x1234);
}

static void test_read_le32(void) {
	const uint8_t max[] = {0xff, 0xff, 0xff, 0xff};
	const uint8_t min[4] = {0};
	const uint8_t normal[] = {0x78, 0x56, 0x34, 0x12};

	Assert(ipm_read_le32(max) == UINT32_MAX);
	Assert(ipm_read_le32(min) == 0);
	Assert(ipm_read_le32(normal) == 0x12345678);
}

static void test_read_le64(void) {
	const uint8_t max[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	const uint8_t min[8] = {0};
	const uint8_t normal[] = {0xef, 0xcd, 0xab, 0x90,
				  0x78, 0x56, 0x34, 0x12};

	Assert(ipm_read_le64(max) == UINT64_MAX);
	Assert(ipm_read_le64(min) == 0);
	Assert(ipm_read_le64(normal) == UINT64_C(0x1234567890ABCDEF));
}
static void test_read_be16(void) {
	const uint8_t max[] = {0xff, 0xff};
	const uint8_t min[2] = {0};
	const uint8_t normal[] = {0x12, 0x34};

	Assert(ipm_read_be16(max) == UINT16_MAX);
	Assert(ipm_read_be16(min) == 0);
	Assert(ipm_read_be16(normal) == 0x1234);
}

static void test_read_be32(void) {
	const uint8_t max[] = {0xff, 0xff, 0xff, 0xff};
	const uint8_t min[4] = {0};
	const uint8_t normal[] = {0x12, 0x34, 0x56, 0x78};

	Assert(ipm_read_be32(max) == UINT32_MAX);
	Assert(ipm_read_be32(min) == 0);
	Assert(ipm_read_be32(normal) == 0x12345678);
}

static void test_read_be64(void) {
	const uint8_t max[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	const uint8_t min[8] = {0};
	const uint8_t normal[] = {0x12, 0x34, 0x56, 0x78,
				  0x90, 0xab, 0xcd, 0xef};

	Assert(ipm_read_be64(max) == UINT64_MAX);
	Assert(ipm_read_be64(min) == 0);
	Assert(ipm_read_be64(normal) == UINT64_C(0x1234567890ABCDEF));
}

int main(void) {
	RunTest(test_read_le16);
	RunTest(test_read_le32);
	RunTest(test_read_le64);

	RunTest(test_read_be16);
	RunTest(test_read_be32);
	RunTest(test_read_be64);

	return ipm_test_end();
}
