/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DIRECTORY_H
#define IPM_DIRECTORY_H

#include "ea01_dispatch.h"

enum { IpmEntryNameMax = 255 };

typedef struct ipm_directory_entry {
	ipm_ea01_ref_t file, owner;
	uint8_t name[IpmEntryNameMax];
	size_t length;
	bool linked;
} ipm_directory_entry_t;

typedef enum ipm_directory_action {
	IpmFileCreate,
	IpmFileUnlink,
} ipm_directory_action_t;

/* 親の作成権限と指定した所有者、または対象世代の削除権限と所有・管理権限を検査する。 */
typedef bool (*ipm_directory_authorize_fn)(void *, const ipm_ea01_submit_t *, ipm_directory_action_t,
					  ipm_ea01_ref_t, const ipm_directory_entry_t *);

typedef struct ipm_directory_policy {
	ipm_ea01_ref_t directory;
	uint64_t first_file;
	ipm_directory_authorize_fn authorize;
	bool (*can_unlink)(void *, ipm_ea01_ref_t);
	void *context;
	struct ipm_time_limit *limit;
} ipm_directory_policy_t;

typedef struct ipm_directory {
	ipm_directory_policy_t policy;
	ipm_ea01_scope_t scope;
	ipm_directory_entry_t *entries;
	size_t count, capacity;
	uint64_t version;
	bool closed;
} ipm_directory_t;

/* 一つの親に一つの受付を割り当てる。ファイル番号の範囲は登録元が排他的に予約する。
 * 名前を外してもファイルと割当は消去しない。起動中は使用済みの番号を再利用しない。 */
bool ipm_directory_bind(ipm_directory_t *directory, const ipm_directory_policy_t *policy,
			ipm_directory_entry_t *entries, size_t capacity, const ipm_ea01_scope_config_t *receiver);

#endif
