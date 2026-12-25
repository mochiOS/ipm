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

int main(void) {
	RunTest(binds_target_and_entire_page);
	RunTest(checks_last_byte_and_overlap);
	return ipm_test_end();
}
