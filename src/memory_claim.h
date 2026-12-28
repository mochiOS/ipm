/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MEMORY_CLAIM_H
#define IPM_MEMORY_CLAIM_H

#include "memory.h"

typedef struct ipm_physical_range {
	uint64_t start;
	uint64_t end;
} ipm_physical_range_t;

bool ipm_read_mapping(ipm_cbor_span_t args, ipm_memory_mapping_t *mapping);
bool ipm_registered_backings(const ipm_memory_policy_t *policy);
bool ipm_current_backings(const ipm_memory_policy_t *policy);
bool ipm_valid_backings(const ipm_memory_backing_t *entries, size_t count);

bool ipm_physical_range(const ipm_memory_policy_t *policy, ipm_memory_range_t claim,
			ipm_physical_range_t *range);

ipm_lookup_status_t ipm_memory_overlap(ipm_observation_t *view, ipm_memory_range_t left,
				       ipm_memory_range_t right, bool *overlap);

typedef struct ipm_memory_alias {
	uint64_t source, target;
	uint64_t source_offset, target_offset, length;
} ipm_memory_alias_t;

/* 検査済み固定台帳の位置は1始まり。0は端点を指定しない検索を表す。 */
bool ipm_memory_aliases(ipm_observation_t *view, uint64_t source, uint64_t target,
			uint64_t index, ipm_memory_alias_t *alias, uint64_t *count);

bool ipm_exclusive_range(const ipm_memory_policy_t *policy, const ipm_memory_object_t *region,
			 ipm_physical_range_t *selected);

bool ipm_memory_check_window(ipm_memory_policy_t *policy, const ipm_memory_object_t *region);

/* 要求とは別に信頼側が固定した情報移転の範囲。 */
typedef struct ipm_memory_transfer {
	ipm_ea01_ref_t sender;
	ipm_ea01_ref_t recipient;
	ipm_ea01_ref_t region;
	uint64_t version;
	ipm_memory_range_t extent;
	uint64_t rights;
} ipm_memory_transfer_t;

bool ipm_memory_share_arguments(const ipm_ea01_submit_t *submit, const ipm_memory_transfer_t *grant,
				uint64_t epoch);

typedef struct ipm_share_candidate {
	ipm_memory_transfer_t transfer;
	ipm_authority_version_t lineage[IpmMemoryMaxLineage];
	size_t count;
} ipm_share_candidate_t;

/* 停止後も受理した要求と消費の履歴を残す。 */
typedef struct ipm_share_slot {
	ipm_ea01_ref_t scope;
	/* 受信者が別途 MAP を申請できる窓。未設定なら共有記録だけを扱う。 */
	ipm_ea01_ref_t recipient_scope;
	ipm_memory_transfer_t grant;
	ipm_share_candidate_t claim;
	uint64_t serial;
	bool closed;
} ipm_share_slot_t;

typedef enum ipm_mapping_phase {
	IpmMappingUnused,
	IpmMappingLive,
	IpmMappingClosing,
	IpmMappingStopped,
} ipm_mapping_phase_t;

/* 受領確認で要求の応答を回収しても、割り当てと停止の対応を残す。 */
typedef struct ipm_mapping_release {
	/* 割り当ての参照を返す受付だけ、発行と開示を停止処理と直列化する。 */
	ipm_ea01_scope_t *receiver;
	ipm_ea01_ref_t mapping;
	ipm_ea01_ref_t scope;
	const ipm_ea01_control_record_t *control;
	ipm_ea01_control_phase_t (*observe)(void *, ipm_ea01_ref_t);
	ipm_mapping_phase_t phase;
	/* 確定した発行順の各行を区別し、解除済みの位置は再利用しない。 */
	bool (*release_row)(void *, size_t, uint64_t);
	unsigned released;
	/* 単一割り当てには発行表がないため、解除まで元の範囲と系統を保存する。 */
	ipm_memory_mapping_t single;
} ipm_mapping_release_t;

bool ipm_memory_is_map(const ipm_ea01_submit_t *submit);
bool ipm_memory_is_unmap(const ipm_ea01_submit_t *submit);

/* 強制停止では通常解除を待たない。閉鎖要求だけでは停止済みにしない。 */
static inline void ipm_mapping_closing(ipm_memory_policy_t *policy) {
	if (policy->release && policy->release->phase == IpmMappingLive)
		policy->release->phase = IpmMappingClosing;
}

bool ipm_memory_prepare_share(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit,
			      const ipm_memory_transfer_t *grant, ipm_share_candidate_t *candidate);

#endif
