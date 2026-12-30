/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/exec_review.h"
#include "framework/test.h"

#include <string.h>

struct fixture {
	uint8_t page[4096];
	uint64_t total, calls, change_batch;
	size_t change_byte;
};

static void put(uint8_t *out, uint64_t value) {
	for (size_t i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t read_batch(void *context, uint64_t cursor, uint64_t epoch, uint64_t serial) {
	struct fixture *test = context;
	uint8_t *page = test->page;
	Assert(epoch == 43 && serial && cursor < test->total);
	memset(page, 0, sizeof(test->page));
	put(page, test->total);
	put(page + 8, cursor);
	put(page + 16, epoch);
	put(page + 24, serial);

	const uint64_t left = test->total - cursor;
	const uint64_t count = left > IpmExecBatch ? IpmExecBatch : left;
	for (uint64_t i = 0; i < count; ++i) {
		uint8_t *row = page + IpmExecHeader + i * IpmExecRow;
		put(row, 0x400000 + (cursor + i) * 4096);
		put(row + 40, 0x800000 + (cursor + i) * 4096);
		memset(row + 8, (int)(cursor + i), 32);
		memcpy(row + 48, row + 8, 32);
	}

	if (++test->calls == test->change_batch) page[test->change_byte] ^= 1;
	return count;
}

static void every_batch_is_bound(void) {
	struct fixture test = {.total = 101};
	ipm_exec_review_t review = {.boot_epoch = 43};
	for (uint64_t batch = 1; batch <= 3; ++batch) {
		test.change_batch = batch;
		for (size_t i = 8; i < IpmExecHeader; ++i) {
			test.calls = 0;
			test.change_byte = i;
			const uint64_t previous = review.serial;
			Assert(!ipm_exec_review(&review, test.page, read_batch, &test));
			Assert(review.serial == previous + 1 && test.calls == batch);
		}
	}

	test.calls = test.change_batch = 0;
	Assert(ipm_exec_review(&review, test.page, read_batch, &test));
	Assert(review.serial == 73 && test.calls == 3);
}

static void incomplete_or_changed_pages(void) {
	ipm_exec_review_t review = {.boot_epoch = 43};
	const size_t changes[] = {0, IpmExecHeader, IpmExecHeader + 8, IpmExecHeader + 40, IpmExecHeader + 79};
	for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); ++i) {
		struct fixture test = {.total = 51, .change_batch = 2, .change_byte = changes[i]};
		Assert(!ipm_exec_review(&review, test.page, read_batch, &test));
		Assert(test.calls == 2);
	}
}

static void full_linux_batch_waits_for_the_last_page(void) {
	struct fixture test = {
		.total = 417,
		.change_batch = 9,
		.change_byte = IpmExecHeader + 48,
	};
	ipm_exec_review_t review = {.boot_epoch = 43};
	Assert(!ipm_exec_review(&review, test.page, read_batch, &test));
	Assert(test.calls == 9 && review.serial == 1);

	test.calls = test.change_batch = 0;
	Assert(ipm_exec_review(&review, test.page, read_batch, &test));
	Assert(test.calls == 9 && review.serial == 2);
}

static void bounds(void) {
	ipm_exec_review_t review = {0};
	struct fixture test = {.total = IpmExecLimit};
	Assert(!ipm_exec_review(&review, test.page, read_batch, &test));
	review = (ipm_exec_review_t){.boot_epoch = 43, .serial = UINT64_MAX};
	Assert(!ipm_exec_review(&review, test.page, read_batch, &test));
	Assert(!test.calls);
	review.serial = 0;
	Assert(ipm_exec_review(&review, test.page, read_batch, &test));
	Assert(test.calls == 41);
	test.total++;
	Assert(!ipm_exec_review(&review, test.page, read_batch, &test));
}

int main(void) {
	RunTest(every_batch_is_bound);
	RunTest(incomplete_or_changed_pages);
	RunTest(full_linux_batch_waits_for_the_last_page);
	RunTest(bounds);
	return ipm_test_end();
}
