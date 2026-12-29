/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#define _POSIX_C_SOURCE 200809L

#include "../src/code_rule.h"
#include "../src/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { Changes = 26, Rounds = 10, Steps = 10000 };
static uint8_t source[4096], original[4096], candidate[4096];
static uint8_t rule[96 + Changes * 6] = "mBoot-CodeRule-1";
static ipm_code_page_t target = {
	.domain = 5, .guest_page = 0x1000000, .original = original, .candidate = candidate};

static void prepare(void) {
	memset(target.image, 1, 32);
	memset(target.profile, 2, 32);
	memcpy(rule + 16, target.image, 32);
	memcpy(rule + 48, target.profile, 32);
	rule[83] = 1;
	rule[88] = 5;
	rule[92] = Changes;

	/* 447ページの試験に近い区間数で、変更箇所をページ全体に分散させる。 */
	for (size_t i = 0; i < Changes; i++) {
		size_t at = 13 + 157 * i;
		uint8_t *edit = rule + 96 + 6 * i;
		edit[0] = (uint8_t)at;
		edit[1] = (uint8_t)(at >> 8);
		edit[2] = 1;
		edit[4] = source[at] = 0x90;
		edit[5] = candidate[at] = 0xcc;
	}
}

static uint64_t now(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts)) abort();
	return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

int main(void) {
	prepare();
	printf("compiler=%s bytes=%zu changes=%d steps=%d rounds=%d warmup=1\n",
	       __VERSION__, sizeof(source), Changes, Steps, Rounds);
	for (int round = 0; round <= Rounds; round++) {
		uint64_t start = now();
		for (int i = 0; i < Steps; i++) {
			memcpy(original, source, sizeof(source));
			if (!ipm_code_matches(&target, rule, sizeof(rule))) abort();
		}
		uint64_t elapsed = now() - start;
		if (round) printf("%d %llu ns/step\n", round, (unsigned long long)(elapsed / Steps));
	}
	return 0;
}
