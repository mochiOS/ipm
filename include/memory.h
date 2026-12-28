/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MEMORY_H
#define IPM_MEMORY_H

#include "ea01_dispatch.h"
#include "eap1_status.h"
#include "invariant.h"

#define IpmMemoryMaxLineage 8u
#define IpmMemoryPublicationCapacity 256u
#define IpmMemoryResumeCapacity (3u * IpmMemoryPublicationCapacity)

enum {
	IpmMemoryRead = 1u << 0,
	IpmMemoryWrite = 1u << 1,
	IpmMemoryExecute = 1u << 2,
	IpmMemoryCreate = 1u << 4,
	IpmMemoryUnlink = 1u << 7,
	IpmMemoryMap = 1u << 8,
	IpmMemoryDelegate = 1u << 9,
	IpmMemoryTransfer = 1u << 16,
};

typedef enum ipm_object_type {
	IpmPrincipal = 1,
	IpmAddressSpace,
	IpmMemoryRegion,
	IpmCapability,
	/* モジュールに公開する型番号と分離した、領域生成専用の管理原本。 */
	IpmMemoryRoot = 32,
} ipm_object_type_t;

typedef enum ipm_lifecycle {
	IpmActive = 1,
	IpmRetiring,
	IpmDestroyed,
} ipm_lifecycle_t;

typedef struct ipm_resource_ref {
	uint64_t id;
	uint64_t generation;
} ipm_resource_ref_t;

typedef struct ipm_memory_range {
	ipm_resource_ref_t resource;
	uint64_t start;
	uint64_t length;
} ipm_memory_range_t;

/* すべての登録を同じ実メモリ空間への相対位置で表す。 */
typedef struct ipm_memory_backing {
	ipm_resource_ref_t resource;
	uint64_t base;
	uint64_t size;
} ipm_memory_backing_t;

typedef struct ipm_memory_capability {
	ipm_ea01_ref_t holder;
	ipm_ea01_ref_t target;
	ipm_ea01_ref_t parent;
	ipm_memory_range_t range;
	uint64_t rights;

	/* Protected controls may only narrow the original grant. */
	uint64_t mask;
	bool narrowed;
	uint64_t start;
	uint64_t end;
	bool limited;
	bool closing;
	bool time_restricted;
	uint64_t remaining;

	/* 登録元が保持する不変の期限。NULL の場合だけ無期限。 */
	const ipm_eap1_deadline_t *deadline;
} ipm_memory_capability_t;

typedef struct ipm_memory_object {
	ipm_ea01_ref_t ref;
	uint64_t version;
	ipm_object_type_t type;
	ipm_lifecycle_t state;
	union {
		struct {
			ipm_ea01_ref_t principal;
			uint64_t gpa;
			uint64_t length;
		} space;
		struct {
			ipm_memory_range_t claim;
			ipm_ea01_ref_t reader;
			bool initialized;
		} region;
		struct {
			ipm_ea01_ref_t owner;
			ipm_memory_range_t extent;
		} root;
		ipm_memory_capability_t capability;
	} value;
} ipm_memory_object_t;

typedef struct ipm_authority_version {
	ipm_ea01_ref_t ref;
	uint64_t version;
} ipm_authority_version_t;

typedef struct ipm_memory_mapping {
	ipm_ea01_ref_t principal;
	ipm_ea01_ref_t space;
	ipm_ea01_ref_t region;
	uint64_t gpa;
	uint64_t offset;
	uint64_t length;
	uint64_t rights;

	ipm_memory_range_t extent;
	ipm_authority_version_t lineage[IpmMemoryMaxLineage];
	size_t count;
} ipm_memory_mapping_t;

typedef struct ipm_memory_gate {
	ipm_ea01_ref_t ref;
	uint8_t kind;
} ipm_memory_gate_t;

/* 停止済みの固定メモリ範囲に属する全ゲートで同じ停止記録を参照する。 */
typedef struct ipm_memory_stop {
	ipm_ea01_ref_t control;
	uint64_t epoch;
	uint8_t digest[32];
} ipm_memory_stop_t;

typedef struct ipm_memory_permit {
	ipm_ea01_ref_t operation;
	uint32_t step;
	uint64_t epoch;
	ipm_ea01_ref_t reservation;
	const ipm_memory_gate_t *gates;
	size_t count;
	const ipm_eap1_deadline_t *deadline;
	const ipm_memory_stop_t *stop;
} ipm_memory_permit_t;

/* 起動時に予約した同じ窓の行だけを、発行順に保持する。 */
enum { IpmMemoryMaxMappings = 3, IpmMemoryArgumentCapacity = 80 };
typedef struct ipm_memory_row {
	ipm_memory_mapping_t mapping;
	uint8_t arguments[IpmMemoryArgumentCapacity];
	size_t length;
	uint8_t digest[32];
} ipm_memory_row_t;

typedef struct ipm_memory_batch {
	ipm_memory_row_t rows[IpmMemoryMaxMappings];
	size_t count, limit;
	bool closed;
} ipm_memory_batch_t;

size_t ipm_memory_table(const ipm_memory_batch_t *batch, const ipm_memory_permit_t *permit,
			uint8_t *buffer, size_t capacity);

/* Issue one untimed permit under a common cutoff for all registered gates. */
bool ipm_memory_publication_fits(const ipm_memory_mapping_t *mapping,
				 const ipm_memory_permit_t *permit, size_t candidate_size);
size_t ipm_memory_projection(const ipm_memory_mapping_t *mapping,
			     const ipm_memory_permit_t *permit, const uint8_t digest[32],
			     uint8_t *buffer, size_t capacity);
size_t ipm_memory_plan(const ipm_memory_mapping_t *mapping,
		       const ipm_memory_permit_t *permit, uint8_t *buffer, size_t capacity);

/* 確定済みの消費と縮小は、発行計画や再検査用の証票より長く保持する。 */
typedef struct ipm_memory_limit {
	ipm_ea01_ref_t ref;
	uint64_t version, mask, remaining;
	uint64_t start, end;
	size_t index;
	bool limited, narrowed;
	/* 権限の版が変わらない遮断でも、応答が届くまで再発行を禁止する。 */
	bool closing;
	ipm_eap1_deadline_t window;
} ipm_memory_limit_t;

/* 固定台帳では変更を観測した時点で全体を停止する。停止前の対応も残す。 */
enum { IpmMemoryBackingCapacity = 32 };
typedef struct ipm_memory_registration {
	ipm_memory_backing_t initial[IpmMemoryBackingCapacity];
	ipm_memory_backing_t conflict[IpmMemoryBackingCapacity];
	size_t initial_count, conflict_count;
	bool changed, unknown;
} ipm_memory_registration_t;

/* 起動時に登録した一つの操作に対し、受理と遮断を直列化する。 */
typedef struct ipm_memory_policy {
	ipm_memory_object_t *objects;
	size_t count;
	ipm_ea01_result_t (*publish)(void *, const ipm_ea01_submit_t *,
				     const ipm_memory_mapping_t *, ipm_cbor_span_t);
	bool (*close)(void *, ipm_ea01_ref_t);
	void *context;
	const ipm_memory_backing_t *backings;
	size_t backing_count;
	ipm_certificates_t registry;

	/* 固定構成の登録原本。可変の残回数や遮断状態とは分けて保持する。 */
	const ipm_memory_object_t *registered;
	size_t registered_count;
	const struct ipm_boot_rules *rules;

	/* 発行結果が不明でも、同じ予約を別の計画で上書きしない。 */
	const ipm_memory_permit_t *permit;
	uint8_t plan[128];
	size_t plan_size;
	ipm_memory_batch_t *batch;

	/* 索引が壊れても、登録時に固定した対象に直接停止を要求する。 */
	ipm_ea01_ref_t fallback;
	bool quarantined;
	bool gate_closed;
	const struct ipm_frame_slot *allocation;
	ipm_memory_range_t fixed_claim;
	ipm_memory_limit_t limits[IpmInvariantCapacity];
	size_t limit_count;
	ipm_memory_registration_t *registration;
	/* 登録原本の順に、証票を破棄しても維持する寿命の下限。 */
	uint8_t lifecycle[IpmInvariantCapacity];
	uint8_t lifecycle_count;
	/* 共有専用の窓に限り、起動時に保護した記録枠を結び付ける。 */
	struct ipm_share_slot *share;
	/* 割り当てを停止資格で解除する場合に限り登録する。 */
	struct ipm_mapping_release *release;
	/* 旧世代の記録を保持したまま、新所有者の領域を別枠で確定する。 */
	struct ipm_ownership *ownership;
	struct ipm_creation *creation;
} ipm_memory_policy_t;

/* 保護された提供元が、発行と直列化して新しい台帳を通知する。 */
bool ipm_memory_observe_backings(ipm_memory_policy_t *policy, const ipm_memory_backing_t *entries,
				 size_t count);

/* 隔離済みの固定ゲートだけを再停止する。成功しても新規の発行は許さない。 */
bool ipm_memory_confirm_quarantine(ipm_memory_policy_t *policy);

bool ipm_memory_certify(ipm_memory_policy_t *policy);
bool ipm_memory_reauthorize(ipm_memory_policy_t *policy, const ipm_memory_mapping_t *previous,
			    ipm_ea01_ref_t authority);
ipm_ea01_result_t ipm_memory_issue(void *context, const ipm_ea01_submit_t *submit);

/* Called only from a reserved, authenticated control path. */
bool ipm_memory_restrict(ipm_memory_policy_t *policy, ipm_ea01_ref_t target, uint64_t keep);
bool ipm_memory_narrow(ipm_memory_policy_t *policy, ipm_ea01_ref_t target,
		       ipm_memory_range_t keep);
bool ipm_memory_shorten(ipm_memory_policy_t *policy, ipm_ea01_ref_t target,
			ipm_eap1_deadline_t keep);
bool ipm_memory_revoke(void *context, ipm_ea01_ref_t target);

#endif
