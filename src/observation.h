/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_OBSERVATION_H
#define IPM_OBSERVATION_H

#include "invariant.h"
#include "ea01_dispatch.h"

/* 検査中の状態と残りの燃料は IPM 内だけで共有する。 */
struct ipm_observation {
	const ipm_certificates_t *candidate;
	const ipm_certificates_t *before;
	struct ipm_boot_change *change;
	uint32_t reads;
	uint32_t remaining;
	/* 最初の失敗だけを残す。別のビューでの判定でも取り消さない。 */
	ipm_lookup_status_t fault;
	const ipm_ea01_submit_t *request;
	/* 今回の要求で祖先まで認可済みの割り当て。遷移の評価中だけ有効。 */
	const struct ipm_memory_mapping *mapping;
	uint64_t memory_rights;
	/* 実資源台帳の参照は論理オブジェクトの依存集合と混ぜない。 */
	const struct ipm_memory_policy *resources;
	uint32_t resource_reads;
	/* 受理した操作に対し、失効済みの対象を除いた論理書き込み範囲。 */
	uint64_t logical_writes;
};

static inline ipm_lookup_status_t ipm_observation_fail(ipm_observation_t *view, ipm_lookup_status_t reason) {
	if (!view->fault) view->fault = reason;
	return view->fault;
}

/* 照合済みの位置を再利用する場合も、通常の探索と同じ燃料を消費する。 */
ipm_lookup_status_t ipm_charge_scan(ipm_observation_t *view);

/* 依存ビットの前提となる識別子の昇順と参照の有効性を確認する。 */
bool ipm_projection_ordered(const ipm_certificates_t *state);

/* 再開候補に限り、全件を検査しながら依存索引と評価コストを作り直す。 */
bool ipm_rebuild_certificates(const ipm_certificates_t *state, ipm_invariant_t rule,
			      ipm_certificates_t *out);

#endif
