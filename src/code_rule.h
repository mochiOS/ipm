/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_CODE_RULE_H
#define IPM_CODE_RULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ipm_code_page {
	uint8_t image[32];
	uint8_t profile[32];
	uint64_t guest_page;
	uint32_t domain;
	const uint8_t *original;
	const uint8_t *candidate;
} ipm_code_page_t;

/* mBoot が署名を確認した規則と、書込み停止済みの各 4 KiB を照合する。 */
bool ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size);

#endif
