/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EXEC_REVIEW_H
#define IPM_EXEC_REVIEW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { IpmExecHeader = 32, IpmExecRow = 80, IpmExecBatch = 50, IpmExecLimit = 2048 };

/* 起動番号は保護時計から受け取り、申請番号は拒否した場合も消費する。 */
typedef struct ipm_exec_review {
	uint64_t boot_epoch, serial;
} ipm_exec_review_t;

typedef uint64_t (*ipm_exec_read_fn)(void *, uint64_t cursor, uint64_t epoch, uint64_t serial);

bool ipm_exec_review(ipm_exec_review_t *review, const uint8_t page[4096],
		     ipm_exec_read_fn read_batch, void *context);

#endif
