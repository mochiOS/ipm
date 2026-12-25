/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_STORAGE_H
#define IPM_STORAGE_H

#include "ea01_dispatch.h"

enum { IpmStorageBlock = 512, IpmStorageLimit = 4096 };

typedef struct ipm_write_ticket {
	ipm_ea01_ref_t scope, file, medium, buffer, adapter;
	uint64_t extent_start, extent_blocks;
	uint64_t serial, version, input_version;
	uint64_t first_block, blocks;
} ipm_write_ticket_t;

typedef enum ipm_storage_phase {
	IpmStorageReady,
	IpmStorageWriting,
	IpmStorageRecorded,
	IpmStorageQuarantined,
} ipm_storage_phase_t;

typedef enum ipm_storage_boundary {
	IpmStorageWrite,
	IpmStoragePublish,
	IpmStorageSeal,
} ipm_storage_boundary_t;

/* 一つの排他的な連続領域を一つの受信処理が管理する。登録後は対応を変更しない。
 * 入力は IPM 所有の固定版。アダプターへ渡すのは保護領域に保存した写しだけ。 */
typedef struct ipm_storage {
	ipm_ea01_scope_t *scope;
	ipm_ea01_ref_t file, medium, adapter, buffer;
	uint64_t first_block, blocks, version, input_version;
	ipm_cbor_span_t input;
	bool (*authorize)(void *, ipm_storage_boundary_t, const ipm_ea01_submit_t *,
			  const ipm_write_ticket_t *);
	bool (*handoff)(void *, const ipm_write_ticket_t *, const uint8_t *, size_t);
	void *context;
	struct ipm_time_limit *limit;

	bool closed;
	uint64_t sealed;
	ipm_storage_phase_t phase;
	ipm_write_ticket_t ticket;
	ipm_ea01_submit_t request;
	uint8_t snapshot[IpmStorageLimit];
} ipm_storage_t;

ipm_ea01_result_t ipm_storage_issue(void *context, const ipm_ea01_submit_t *submit);

/* 報告元は保護された通信路から取得する。通知単独では内容の版を変更しない。 */
bool ipm_storage_observe(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			 const ipm_write_ticket_t *ticket, uint64_t written, bool durable);
bool ipm_storage_publish(ipm_storage_t *storage);
bool ipm_storage_visible(const ipm_storage_t *storage, ipm_ea01_ref_t file, uint64_t version);
bool ipm_storage_close(void *context, ipm_ea01_ref_t file);
ipm_ea01_control_phase_t ipm_storage_stop_status(void *context, ipm_ea01_ref_t file);

#endif
