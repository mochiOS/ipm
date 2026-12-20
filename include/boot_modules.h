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
} ipm_boot_result_t;

/* Only for the manifest-bound image authenticated by mBoot. */
ipm_boot_result_t ipm_check_boot_modules(const uint8_t *image, size_t size);

#endif
