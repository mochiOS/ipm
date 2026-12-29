/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/byte_range.h"
#include "framework/test.h"

#include <string.h>

static void unaligned_ranges(void) {
	uint8_t source[80], dest[80], expected[80];
	for (size_t i = 0; i < sizeof(source); i++) source[i] = (uint8_t)(i * 73);

	for (size_t offsets = 0; offsets < 64; offsets++) {
		const uint8_t *in = source + offsets % 8;
		size_t start = offsets / 8;

		for (size_t size = 0; size <= 65; size++) {
			memset(expected, 0x55, sizeof(expected));
			memset(dest, 0x55, sizeof(dest));
			memcpy(expected + start, in, size);
			ipm_copy_bytes(dest + start, in, size);
			Assert(memcmp(expected, dest, sizeof(dest)) == 0);
			Assert(ipm_compare_bytes(in, dest + start, size) == 0);
		}
	}
}

static void first_difference(void) {
	uint8_t original[4096], copy[4096];
	memset(original, 0x80, sizeof(original));
	ipm_copy_bytes(copy, original, sizeof(original));
	Assert(ipm_compare_bytes(original, copy, sizeof(original)) == 0);

	/* 後ろに逆向きの差があっても、先頭の差を符号なしバイトとして返す。 */
	for (size_t i = 0; i < sizeof(copy); i++) {
		copy[i] = 0xff;
		if (i + 1 < sizeof(copy)) copy[i + 1] = 0;
		Assert(ipm_compare_bytes(original, copy, sizeof(copy)) == -127);
		Assert(ipm_compare_bytes(copy, original, sizeof(copy)) == 127);
		Assert(ipm_compare_bytes(original, copy, i) == 0);
		copy[i] = original[i];
	}
}

int main(void) {
	RunTest(unaligned_ranges);
	RunTest(first_difference);
	return ipm_test_end();
}
