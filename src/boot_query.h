/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_QUERY_H
#define IPM_BOOT_QUERY_H

#include "boot_policy.h"
#include "query.h"

const ipm_boot_query_t *ipm_boot_lookup(const ipm_boot_rules_t *rules, const ipm_ea01_submit_t *request);
bool ipm_boot_arguments(const ipm_boot_rules_t *rules, const ipm_boot_query_t *operation,
			const ipm_ea01_submit_t *request, ipm_boot_value_t *args);
ipm_policy_result_t ipm_boot_check_operation(const ipm_boot_rules_t *rules,
					    const ipm_boot_query_t *operation,
					    ipm_observation_t *view, const ipm_boot_value_t *args);

/* 起動時に固定する内部契約。停止証拠は全影響範囲と同じ遮断世代を対象とする。 */
typedef struct ipm_logical_repair {
	const ipm_boot_rules_t *rules;
	const ipm_boot_query_t *operation;
	uint64_t targets;
	bool (*closed)(uint64_t epoch);
	bool (*authorize)(const ipm_ea01_submit_t *request, uint64_t epoch);
} ipm_logical_repair_t;

typedef struct ipm_effect_store {
	ipm_certificates_t current;
	uint64_t retired, issued;
	uint64_t version;
	unsigned access;
	struct ipm_time_limit *limit;
	const ipm_logical_repair_t *repair;
	uint64_t repair_serial;
} ipm_effect_store_t;

/* 受信処理の私有領域にだけ保持する。版が異なる場合は最新状態で再評価する。 */
typedef struct ipm_effect_candidate {
	const ipm_effect_store_t *owner;
	uint64_t version, retired, issued;
	ipm_certificates_t state;
} ipm_effect_candidate_t;

bool ipm_boot_snapshot(ipm_effect_store_t *store, ipm_effect_store_t *snapshot);
void ipm_boot_quarantine(ipm_effect_store_t *store);
ipm_policy_result_t ipm_boot_repair(ipm_effect_store_t *store, uint64_t epoch,
				    const ipm_ea01_submit_t *request);
void ipm_boot_close_effect(ipm_effect_store_t *store);
bool ipm_boot_effect_stopped(const ipm_effect_store_t *store);

ipm_policy_result_t ipm_boot_prepare_effect(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
					   const ipm_ea01_submit_t *request, uint64_t targets,
					   ipm_effect_candidate_t *candidate);
ipm_policy_result_t ipm_boot_commit_effect(ipm_effect_store_t *store, ipm_effect_candidate_t *candidate);

ipm_policy_result_t ipm_boot_apply(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
				    const ipm_ea01_submit_t *request, uint64_t targets);

/* 呼出し元が固定した対象と版のもとで、認可済みの応答だけを構築する。 */
ipm_ea01_reason_t ipm_boot_query_read(const ipm_boot_rules_t *rules,
					const ipm_certificates_t *state,
					const ipm_ea01_submit_t *request, ipm_query_value_t *out);
bool ipm_boot_query_permits(const ipm_boot_rules_t *rules, const ipm_certificates_t *state,
			    const ipm_ea01_submit_t *request);

#endif
