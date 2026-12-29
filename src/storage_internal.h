/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_STORAGE_INTERNAL_H
#define IPM_STORAGE_INTERNAL_H

#include "storage.h"
#include "ea01_gate.h"
#include "clock_page.h"

static inline bool ipm_storage_same_limit(const ipm_storage_t *storage) {
	return ipm_time_matches(&storage->request_time, storage->limit);
}

/* 読み取りと書き込みで共用する写しだけを消す。受付記録と照合値は残す。 */
static inline void ipm_storage_clear_snapshot(ipm_storage_t *storage, size_t size) {
	volatile uint8_t *bytes = storage->snapshot;
	for (size_t i = 0; i < size; ++i) bytes[i] = 0;
}

/* 個別の受付枠を確保した後、媒体全体の遮断も確認する。 */
static inline bool ipm_storage_begin_handoff(const ipm_storage_t *storage) {
	return ipm_ea01_begin_handoff(storage->scope) &&
	       !__atomic_load_n(&storage->registry->changed, __ATOMIC_ACQUIRE);
}

/* ファイルの受付枠で認可と入力固定を終えた後にだけ呼ぶ。 */
typedef enum ipm_data_fetch { IpmFetchDenied, IpmFetchFailed, IpmFetchComplete } ipm_data_fetch_t;
ipm_data_fetch_t ipm_data_read_file(ipm_storage_t *file, const ipm_storage_ticket_t *ticket);
bool ipm_data_confirm_publication(ipm_storage_t *file);
bool ipm_data_begin_write(ipm_storage_t *storage, const ipm_storage_ticket_t *ticket);
bool ipm_storage_registered(const ipm_storage_t *storage);
bool ipm_storage_boot_scope(const ipm_storage_t *storage, uint64_t epoch);
bool ipm_storage_open(const ipm_storage_t *storage);
bool ipm_storage_current(const ipm_storage_t *storage, const ipm_storage_ticket_t *ticket);
ipm_ea01_result_t ipm_storage_read(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				    ipm_cbor_reader_t *reader, ipm_storage_ticket_t ticket);

#endif
