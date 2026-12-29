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

/* 署名された一覧の版と件数から、長さ欄を含む転送可能なサイズを返す。 */
size_t ipm_code_list_limit(const uint8_t header[20]);

typedef struct ipm_code_reader {
	uint8_t *control;
	uint64_t (*fetch)(uint64_t selector, uint32_t index, uint64_t epoch);
	uint64_t epoch;
	bool separate;
} ipm_code_reader_t;

size_t ipm_fetch_code_member(ipm_code_reader_t *reader, uint32_t index, uint8_t rule[4096]);

/* mBoot が署名を確認した規則と、書込み停止済みの各 4 KiB を照合する。 */
bool ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size);

#endif
