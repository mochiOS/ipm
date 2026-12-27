/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_MODULES_H
#define IPM_BOOT_MODULES_H

#include <stddef.h>
#include <stdint.h>

typedef enum ipm_boot_result {
	IpmBootOk,
	IpmBootFormat,
	IpmBootDependency,
	IpmBootPolicy,
	IpmBootVersion,
	IpmBootLimit,
	IpmBootType,
	IpmBootRole,
	IpmBootBytecode,
	IpmBootAccess,
	IpmBootInitialState,
} ipm_boot_result_t;

struct ipm_certificates;
struct ipm_boot_rules;

/* mBoot が認証した起動モジュールを、検証済みの初期登録に対して評価する。 */
ipm_boot_result_t ipm_check_boot_modules(const uint8_t *image, size_t size,
					 const struct ipm_certificates *registry,
					 struct ipm_boot_rules *rules);

#endif
