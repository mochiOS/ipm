/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TRANSITION_H
#define IPM_TRANSITION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IpmTransitionCapacity 8u

typedef struct ipm_change {
	uint64_t before;
	uint64_t after;
} ipm_change_t;

typedef bool (*ipm_constraint_t)(const ipm_change_t *, size_t);

/* 対象と制約は資源の管理側が固定する。要求側は候補値だけを提案する。 */
typedef struct ipm_transition {
	uint64_t *fields[IpmTransitionCapacity];
	size_t count;
	ipm_constraint_t invariant;
	ipm_constraint_t constraint;
} ipm_transition_t;

/* IPM が直列化した区間で呼ぶ。検査中の外部発行や再入は許可しない。 */
bool ipm_transition_commit(const ipm_transition_t *resource, const ipm_change_t *changes,
			   size_t count, ipm_constraint_t operation);

#endif
