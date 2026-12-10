/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "endian.h"
#include "framework/test.h"

static void test_read_le16(void) {
	const uint8_t buf[] = {0x34, 0x12};
	Assert(ipm_read_le16(buf) == 0x1234);
}

int main(void) {
	RunTest(test_read_le16);
	return ipm_test_end();
}