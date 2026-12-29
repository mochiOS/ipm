/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_BOOT_CODE_H
#define IPM_BOOT_CODE_H

#include <stdbool.h>
#include <stdint.h>

typedef enum ipm_boot_code_operation {
	IpmBootCodeInventory,
	IpmBootCodeRange,
	IpmBootCodeOriginal,
	IpmBootCodeLoaded,
	IpmBootCodeDecide,
} ipm_boot_code_operation_t;

typedef uint64_t (*ipm_boot_code_io_t)(
	void *context, ipm_boot_code_operation_t operation, uint64_t domain,
	uint64_t value, uint64_t epoch, uint8_t page[4096]);

bool ipm_boot_code_review(uint64_t epoch, uint8_t page[4096], uint8_t original[4096],
			  ipm_boot_code_io_t io, void *context);

#endif
