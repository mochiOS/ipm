/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/code_rule.h"
#include "framework/test.h"

#include <string.h>

static uint8_t original[4096], candidate[4096];
static ipm_code_page_t page = {
	.guest_page = 0x1000000, .domain = 5, .original = original, .candidate = candidate};
static uint8_t rule[109] = "mBoot-CodeRule-1";

static void prepare_page(void) {
	memset(original, 0, sizeof(original));
	memset(candidate, 0, sizeof(candidate));
	memset(rule + 16, 0, sizeof(rule) - 16);
	memset(page.image, 1, 32);
	memset(page.profile, 2, 32);
	memcpy(rule + 16, page.image, 32);
	memcpy(rule + 48, page.profile, 32);
	rule[83] = 1;
	rule[88] = 5;
	rule[92] = 1;
	rule[96] = 12;
	rule[98] = 1;
	rule[100] = original[12] = 0x90;
	rule[101] = candidate[12] = 0xcc;
}

static void binds_target_and_entire_page(void) {
	prepare_page();
	Assert(ipm_code_matches(&page, rule, 102));

	for (size_t i = 0; i < 102; i++) {
		Assert(!ipm_code_matches(&page, rule, i));
		rule[i] ^= 1;
		Assert(!ipm_code_matches(&page, rule, 102));
		rule[i] ^= 1;
	}
	Assert(!ipm_code_matches(&page, rule, 103));
	for (size_t i = 0; i < sizeof(candidate); i++) {
		candidate[i] ^= 1;
		Assert(!ipm_code_matches(&page, rule, 102));
		candidate[i] ^= 1;
	}
}

static void checks_last_byte_and_overlap(void) {
	prepare_page();
	rule[92] = 2;
	rule[102] = 0xff;
	rule[103] = 0x0f;
	rule[104] = 1;
	rule[106] = original[4095] = 0x90;
	rule[107] = candidate[4095] = 0xcc;
	Assert(ipm_code_matches(&page, rule, 108));
	rule[104] = 2;
	Assert(!ipm_code_matches(&page, rule, 109));
	rule[104] = 1;
	candidate[4095] = original[4095];
	rule[102] = 12;
	rule[103] = 0;
	Assert(!ipm_code_matches(&page, rule, 108));
}

static uint8_t control[4096], fetched[4096];
static uint64_t replies[5], selectors[5];
static size_t calls;

static uint64_t fetch(uint64_t selector, uint32_t index, uint64_t epoch) {
	if (index != 404 || epoch != 23 || calls >= 5) return 0;
	selectors[calls] = selector;
	memset(control, 0x55, sizeof(control));
	if (selector != 3) memset(control, 0xaa, 16);
	return replies[calls++];
}

static void checks_code_fetch_sizes(void) {
	ipm_code_reader_t reader = {control, fetch, 23, false};
	for (size_t length = 0; length <= 4097; length++) {
		calls = 0;
		replies[0] = length;
		replies[1] = 0;
		size_t size = ipm_fetch_code_member(&reader, 404, fetched);
		Assert(size == (length >= 118 && length <= 4096 ? length - 16 : 0));
		Assert(selectors[0] == 4 && calls == (length == 16 ? 2 : 1));
		if (size) Assert(fetched[0] == 0x55 && fetched[size - 1] == 0x55);
	}

	calls = 0;
	replies[0] = 16;
	replies[1] = 4096;
	Assert(ipm_fetch_code_member(&reader, 404, fetched) == 4096);
	Assert(calls == 2 && selectors[1] == 3 && !reader.separate);
	Assert(control[15] == 0xaa && fetched[0] == 0x55 && fetched[4095] == 0x55);
}

static void remembers_legacy_reader_for_one_review(void) {
	ipm_code_reader_t reader = {control, fetch, 23, false};
	calls = 0;
	replies[0] = UINT64_MAX - 1;
	replies[1] = replies[3] = 16;
	replies[2] = replies[4] = 102;
	for (size_t i = 0; i < 2; i++) {
		Assert(ipm_fetch_code_member(&reader, 404, fetched) == 102);
		Assert(control[15] == 0xaa && fetched[0] == 0x55);
	}
	Assert(reader.separate && calls == 5 && selectors[0] == 4);
	Assert(selectors[1] == 0 && selectors[2] == 3 && selectors[3] == 0 && selectors[4] == 3);

	calls = 0;
	replies[0] = 15;
	Assert(!ipm_fetch_code_member(&reader, 404, fetched) && calls == 1);
	replies[1] = 16;
	replies[2] = 4097;
	Assert(!ipm_fetch_code_member(&reader, 404, fetched) && calls == 3);
}

static void limits_the_transfer_and_the_candidate_count(void) {
	uint8_t header[20] = "mBoot-CodeList-2";
	for (unsigned count = 0; count <= 448; count++) {
		header[16] = (uint8_t)count;
		header[17] = (uint8_t)(count >> 8);
		bool valid = count >= 2 && count < 448;
		header[15] = '2';
		Assert(ipm_code_list_limit(header) == (valid ? (448 - count) * 4096 : 0));
		header[15] = '3';
		Assert(ipm_code_list_limit(header) == (valid ? 447 * 4096 : 0));
		header[15] = '4';
		Assert(!ipm_code_list_limit(header));
	}
}

int main(void) {
	RunTest(limits_the_transfer_and_the_candidate_count);
	RunTest(checks_code_fetch_sizes);
	RunTest(remembers_legacy_reader_for_one_review);
	RunTest(binds_target_and_entire_page);
	RunTest(checks_last_byte_and_overlap);
	return ipm_test_end();
}
