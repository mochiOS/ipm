/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_CODE_SOURCE_H
#define IPM_CODE_SOURCE_H

#include "code_rule.h"
#include "platform.h"

static inline bool ipm_code_original(ipm_code_page_t *target, uint8_t original[4096]) {
	if (call3(ReadCodeImage, target->domain, target->guest_page, 1) != 4096) return false;
	memcpy(original, page, 4096);
	target->original = original;
	return true;
}

/* 申請元の自己申告を使わず、mBoot が保持する ELF と CPU 情報を取得する。 */
static inline bool ipm_code_source(ipm_code_page_t *target, uint8_t original[4096]) {
	if (call3(ReadCodeImage, target->domain, target->guest_page, 0) != 64) return false;
	memcpy(target->image, page, 32);
	memcpy(target->profile, page + 32, 32);
	return ipm_code_original(target, original);
}

/* 規則と候補ページは IPM が固定しておく。制御ページは呼出し中に上書きされる。 */
typedef enum ipm_code_result {
	IpmCodeInvalid,
	IpmCodeSignature,
	IpmCodeImage,
	IpmCodeProfile,
	IpmCodeContent,
	IpmCodeValid,
} ipm_code_result_t;

static inline ipm_code_result_t ipm_signed_code(const ipm_code_page_t *target, const uint8_t *rule, size_t size) {
	if (!target || !rule || size < 166 || size > sizeof(page)) return IpmCodeInvalid;
	memcpy(page, rule, size);
	if (call(VerifyCodeRule, size, 0) != size - 64) return IpmCodeSignature;
	if (memcmp(target->image, page + 16, 32)) return IpmCodeImage;
	if (memcmp(target->profile, page + 48, 32)) return IpmCodeProfile;
	return ipm_code_matches(target, page, size - 64) ? IpmCodeValid : IpmCodeContent;
}

#endif
