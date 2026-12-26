/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_REPAIR_H
#define IPM_REPAIR_H

#include "boot_policy.h"
#include "invariant.h"
#include "transition.h"

typedef struct ipm_repair_unit {
	ipm_policy_result_t (*evaluate)(const ipm_change_t *, size_t);
	bool closed_only;
} ipm_repair_unit_t;

/* IPM 内部の固定契約。通常利用の権限・実資源・ゲートは書込対象に含めない。
 * closed は全影響範囲の遮断と停止証拠、authorize は現在の権限・予算・期限を検査する。
 * 両方とも評価前と確定直前に呼ぶ。検査中に予算を消費しない。 */
typedef struct ipm_repair {
	ipm_transition_t resource;
	ipm_constraint_t operation;
	ipm_constraint_t authorize;
	bool (*closed)(void);
	const ipm_repair_unit_t *units;
	size_t count;
	ipm_certificates_t *certificates;
} ipm_repair_t;

/* 通常の確定と同じ直列化区間で呼ぶ。要求側から契約や規則を受け取らない。 */
bool ipm_repair_commit(const ipm_repair_t *contract, const ipm_change_t *changes, size_t count);

#endif
