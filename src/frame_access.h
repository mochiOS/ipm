/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_FRAME_ACCESS_H
#define IPM_FRAME_ACCESS_H

#include "memory.h"
#include "code_rule.h"

enum { IpmFrameSlots = 32 };

typedef enum ipm_frame_mode {
	IpmCpuWrite = 1,
	IpmCpuExecute,
	IpmDmaWrite,
	IpmMediatedWrite,
	IpmFixedRegion,
} ipm_frame_mode_t;

typedef struct ipm_frame_plan {
	ipm_ea01_ref_t domain;
	uint64_t epoch;
	ipm_frame_mode_t mode;
	ipm_memory_range_t range;
} ipm_frame_plan_t;

typedef struct ipm_frame_ticket {
	uint64_t sequence;
	ipm_ea01_ref_t domain;
	uint64_t epoch;
} ipm_frame_ticket_t;

typedef struct ipm_frame_slot {
	ipm_frame_ticket_t ticket;
	ipm_frame_mode_t mode;
	uint64_t first;
	uint64_t last;
	bool closing;
	unsigned verifying;
	const ipm_memory_policy_t *owner;
	ipm_ea01_ref_t reader;
	/* 専用の読み取り枠では書き手を登録しない。 */
	ipm_ea01_ref_t writer;
	const volatile uint8_t *window;
} ipm_frame_slot_t;

/* 予約から停止確認まで同じ枠を保持する。別名の登録変更で実区間は変わらない。 */
typedef struct ipm_frame_table {
	uint64_t sequence;
	ipm_frame_slot_t slots[IpmFrameSlots];
	unsigned busy;
} ipm_frame_table_t;

typedef struct ipm_frame_stop {
	ipm_frame_ticket_t ticket;
	ipm_frame_mode_t mode;
	uint64_t first;
	uint64_t last;
	bool drained;
	bool invalidated;
	bool coherent;
} ipm_frame_stop_t;

/* 起動時に確保した領域は停止後も別の用途に転用しない。 */
bool ipm_frame_bind(ipm_frame_table_t *table, ipm_memory_policy_t *policy,
		    const ipm_memory_object_t *region, const volatile void *window, size_t size);
bool ipm_frame_share(ipm_frame_table_t *table, ipm_memory_policy_t *policy,
		    const ipm_memory_object_t *region, ipm_ea01_ref_t writer,
		     const volatile void *window, size_t size);
bool ipm_frame_zeroed(const ipm_frame_slot_t *slot);

/* 末尾の登録枠は初期化と実ページの確認が完了するまで台帳に数えない。 */
typedef struct ipm_creation {
	ipm_ea01_scope_t *scope;
	ipm_frame_table_t *frames;
	ipm_ea01_ref_t root;
	const volatile void *window;
	size_t size, capacity;
	bool (*initialize)(void *context, ipm_resource_ref_t resource);
} ipm_creation_t;

typedef ipm_ea01_reason_t (*ipm_creation_charge_t)(ipm_memory_policy_t *, size_t, ipm_memory_object_t *const *);
ipm_ea01_reason_t ipm_frame_create(ipm_memory_policy_t *policy, const ipm_memory_object_t *region,
				   ipm_creation_charge_t charge, size_t count, ipm_memory_object_t *const *charges);

typedef struct ipm_ownership {
	ipm_frame_table_t *frames;
	ipm_ea01_ref_t recipient;
	bool (*clear)(void *context, ipm_ea01_ref_t region);
	ipm_memory_object_t successor;
} ipm_ownership_t;

bool ipm_frame_transfer(ipm_memory_policy_t *policy, ipm_memory_object_t *region);

bool ipm_frame_reserve(ipm_frame_table_t *table, const ipm_memory_policy_t *policy,
		       const ipm_frame_plan_t *plans, size_t count, ipm_frame_ticket_t *tickets);
bool ipm_frame_close(ipm_frame_table_t *table, ipm_frame_ticket_t ticket);

/* mBoot の認証済み停止証拠だけを受け取る。申請元の自己申告は使わない。 */
bool ipm_frame_release(ipm_frame_table_t *table, const ipm_frame_stop_t *stop);

/* 署名済み規則と不変なスナップショットを、停止対象の物理ページに結び付ける。 */
typedef struct ipm_frame_code {
	ipm_code_page_t page;
	ipm_frame_ticket_t ticket;
	uint64_t frame;
	const uint8_t *rule;
	size_t size;
} ipm_frame_code_t;

/* 認可済みの同一主体の申請だけを渡す。停止の証拠は mBoot から別に受け取る。 */
bool ipm_frame_switch(ipm_frame_table_t *table, const ipm_memory_policy_t *policy,
		      const ipm_frame_plan_t *plans, const ipm_frame_stop_t *stops,
		      const ipm_frame_code_t *code, size_t count, ipm_frame_ticket_t *tickets);

#endif
