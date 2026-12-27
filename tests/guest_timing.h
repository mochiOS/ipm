/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_GUEST_TIMING_H
#define IPM_GUEST_TIMING_H

#include "../src/platform.h"

/* 試験用の経過時間だけを測る。認可や期限の判断には使用しない。 */
static uint64_t timestamp(void) {
	uint32_t low, high;
	__asm__ volatile("lfence; rdtsc; lfence" : "=a"(low), "=d"(high) : : "memory");
	return ((uint64_t)high << 32) | low;
}

static void report_ticks(char *line, size_t size, uint64_t ticks) {
	for (size_t i = size - 3; ticks && i; i--) {
		line[i] = (char)('0' + ticks % 10);
		ticks /= 10;
	}
	call(Console, (uintptr_t)line, size - 1);
}

#endif
