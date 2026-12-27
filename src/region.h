/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_REGION_H
#define IPM_REGION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ipm_region {
	const void *start;
	size_t bytes;
} ipm_region_t;

/* 末尾を含む区間で検査する。UINT64_MAX も最後のファイル番号として使用できる。 */
static inline bool ipm_separate(uint64_t a, size_t length, uint64_t b, size_t other) {
	return a < b ? length <= b - a : other <= a - b;
}

static inline bool ipm_disjoint(ipm_region_t region, const ipm_region_t *others, size_t count) {
	const uintptr_t start = (uintptr_t)region.start;
	if (!region.bytes) return !start;
	if (!start || region.bytes - 1 > UINTPTR_MAX - start) return false;
	for (size_t i = 0; i < count; ++i) {
		if (!others[i].bytes) continue;
		if (!ipm_separate(start, region.bytes, (uintptr_t)others[i].start, others[i].bytes)) return false;
	}
	return true;
}

#endif
