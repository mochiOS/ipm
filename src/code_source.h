/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_CODE_SOURCE_H
#define IPM_CODE_SOURCE_H

#include "code_rule.h"
#include "platform.h"
#include "ipm_boot_code.h"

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

/* 制御ページは単一の IPM だけが使用し、各呼出しが次の内容で上書きする。 */
static inline uint64_t ipm_boot_code_call(void *context, ipm_boot_code_operation_t operation,
					 uint64_t domain, uint64_t value, uint64_t epoch, uint8_t buffer[4096]) {
	(void)context;
	(void)buffer;
	switch (operation) {
	case IpmBootCodeInventory: return call3(ReadCodeImage, 0, value, 3);
	case IpmBootCodeRange: return call3(ReadCodeImage, domain, value, 4);
	case IpmBootCodeOriginal: return call3(ReadCodeImage, domain, value, 1);
	case IpmBootCodeLoaded: return call3(ReadCodeImage, domain, value, 2);
	case IpmBootCodeDecide: return call3(BootCodeDecide, domain, value, epoch);
	}
	return InvalidArgument;
}

/* mBoot が停止した Linux VM の全命令ページを、署名済み ELF の元ページと比較する。 */
static inline bool ipm_boot_code_pages(uint64_t epoch, ipm_boot_code_io_t io) {
	static uint8_t original[4096];
	return ipm_boot_code_review(epoch, page, original, io, NULL);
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
