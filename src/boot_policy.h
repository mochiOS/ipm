/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_POLICY_H
#define IPM_BOOT_POLICY_H

#include "cbor.h"

#include <stdbool.h>

typedef enum {
	IpmPolicyPass,
	IpmPolicyReject,
	IpmPolicyError,
	IpmPolicyLimit,
	IpmPolicyInvalid,
} ipm_policy_result_t;

enum { MaxBootCode = 16384 };

typedef struct ipm_instruction {
	uint8_t op, arg, source;
	uint64_t value;
} ipm_instruction_t;

typedef struct ipm_boot_code {
	ipm_instruction_t instructions[MaxBootCode];
	size_t count;
} ipm_boot_code_t;

/* Append one verified (View) function. A rejected function consumes no space. */
const ipm_instruction_t *ipm_boot_verify(ipm_cbor_reader_t *reader, ipm_boot_code_t *code);
ipm_policy_result_t ipm_boot_execute(const ipm_instruction_t *code, uint32_t fuel);

#endif
