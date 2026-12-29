/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ipm_boot_code.h"
#include "framework/test.h"

#include <string.h>

struct fixture {
	uint64_t count;
	uint64_t decisions;
	uint64_t last_index;
	bool mismatch;
	bool unordered;
};

static void put(uint8_t out[8], uint64_t value) {
	for (size_t i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (i * 8));
}

static uint64_t exchange(void *context, ipm_boot_code_operation_t operation, uint64_t domain,
			 uint64_t value, uint64_t epoch, uint8_t page[4096]) {
	struct fixture *test = context;
	Assert(epoch == 7);
	memset(page, 0, 4096);
	if (operation == IpmBootCodeInventory) {
		if (value != 0 || !test->count) return 0;
		put(page, 5);
		put(page + 8, test->count);
		return 16;
	}
	Assert(domain == 5);
	if (operation == IpmBootCodePage) {
		Assert(value < test->count);
		test->last_index = value;
		put(page, 0x10000 + (test->unordered ? 0 : value * 4096));
		return 8;
	}
	if (operation == IpmBootCodeDecide) {
		Assert(value == test->count);
		test->decisions++;
		return 0;
	}
	Assert(value >= 0x10000);
	memset(page, (int)((value - 0x10000) / 4096), 4096);
	if (operation == IpmBootCodeLoaded && test->mismatch && value == 0x11000) page[4095] ^= 1;
	return 4096;
}

static void verifies_every_page_before_publication(void) {
	struct fixture test = {.count = 3};
	uint8_t page[4096], original[4096];
	Assert(ipm_boot_code_review(7, page, original, exchange, &test));
	Assert(test.decisions == 1 && test.last_index == 2);

	test = (struct fixture){.count = 3, .mismatch = true};
	Assert(!ipm_boot_code_review(7, page, original, exchange, &test));
	Assert(test.decisions == 0 && test.last_index == 1);
}

static void rejects_incomplete_or_unordered_inventory(void) {
	struct fixture test = {.count = 0};
	uint8_t page[4096], original[4096];
	Assert(ipm_boot_code_review(7, page, original, exchange, &test));
	Assert(test.decisions == 0);

	test = (struct fixture){.count = 3, .unordered = true};
	Assert(!ipm_boot_code_review(7, page, original, exchange, &test));
	Assert(test.decisions == 0);
	Assert(!ipm_boot_code_review(0, page, original, exchange, &test));
	Assert(!ipm_boot_code_review(7, page, page, exchange, &test));
}

int main(void) {
	RunTest(verifies_every_page_before_publication);
	RunTest(rejects_incomplete_or_unordered_inventory);
	return ipm_test_end();
}
