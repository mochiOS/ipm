/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DIRECTORY_H
#define IPM_DIRECTORY_H

#include "clock_page.h"
#include "ea01_dispatch.h"

struct ipm_directory;

enum { IpmEntryNameMax = 255 };

typedef struct ipm_directory_entry {
	ipm_ea01_ref_t file, owner;
	uint8_t name[IpmEntryNameMax];
	size_t length;
	/* 予約中は媒体の旧内容を公開しない。名前を外しても予約を解放しない。 */
	const struct ipm_storage *reservation;
	bool linked, bound;
} ipm_directory_entry_t;

typedef enum ipm_directory_action {
	IpmFileCreate,
	IpmFileUnlink,
} ipm_directory_action_t;

/* 親の作成権限と指定した所有者、または対象世代の削除権限と所有・管理権限を検査する。 */
typedef bool (*ipm_directory_authorize_fn)(void *, const ipm_ea01_submit_t *, ipm_directory_action_t,
					  ipm_ea01_ref_t, const ipm_directory_entry_t *);

/* ストレージへの要求には IPM 内の予約や要求元のポインタを含めない。 */
typedef struct ipm_directory_change {
	ipm_ea01_ref_t scope, parent, file, owner;
	uint64_t serial, version;
	ipm_directory_action_t action;
	size_t length;
	uint8_t name[IpmEntryNameMax];
} ipm_directory_change_t;

typedef enum ipm_directory_status {
	IpmDirectoryUnknown,
	IpmDirectoryCommitted,
	IpmDirectoryUnchanged,
} ipm_directory_status_t;

/* 検証済み起動設定から固定する一つの名前。未指定の操作には権限を割り当てない。 */
typedef struct ipm_directory_rule {
	ipm_ea01_ref_t system, parent, file;
	ipm_ea01_ref_t create, unlink, bind, write, read;
	bool reserved_tail;
	uint8_t name[IpmEntryNameMax];
	size_t length;
} ipm_directory_rule_t;

struct ipm_storage_registry;
bool ipm_directory_reserved(const struct ipm_storage_registry *, const ipm_directory_rule_t *, uint64_t);
bool ipm_directory_matches_rule(const struct ipm_directory *, const ipm_directory_rule_t *, uint64_t);
bool ipm_directory_valid_rights(const ipm_directory_rule_t *);
bool ipm_directory_decode_rule(ipm_directory_rule_t *, const uint8_t *, size_t);
bool ipm_directory_permits(const ipm_directory_rule_t *, const ipm_ea01_submit_t *,
			   ipm_directory_action_t, ipm_ea01_ref_t, const ipm_directory_entry_t *);

typedef struct ipm_directory_policy {
	ipm_ea01_ref_t directory;
	uint64_t first_file;
	const ipm_directory_rule_t *rule;
	ipm_directory_authorize_fn authorize;
	ipm_directory_status_t (*handoff)(void *, const ipm_directory_change_t *);
	bool (*can_unlink)(void *, ipm_ea01_ref_t);
	bool (*disclose)(void *, const ipm_ea01_submit_t *, ipm_ea01_source_t, ipm_ea01_ref_t);
	void *context;
	struct ipm_time_limit *limit;
} ipm_directory_policy_t;

typedef struct ipm_directory {
	const struct ipm_directory_slot *slot;
	ipm_ea01_scope_t scope;
	ipm_time_binding_t request_time;
	size_t count;
	uint64_t version;
	bool closed;
} ipm_directory_t;

/* 登録時の予約。停止や名前の削除では番号も受付台帳も再利用しない。 */
typedef struct ipm_directory_slot {
	ipm_directory_t *directory;
	ipm_directory_policy_t policy;
	ipm_directory_rule_t rule;
	ipm_ea01_ref_t scope, owner, recipient;
	uint64_t reference_epoch;
	ipm_ea01_ref_t control, stopper, observer;
	size_t capacity;
	ipm_directory_entry_t *entries;
	ipm_ea01_record_t *records;
	size_t count;
	uint8_t *envelopes;
	size_t bytes;
	ipm_ea01_control_record_t *stop;
} ipm_directory_slot_t;

typedef struct ipm_directory_catalog {
	ipm_directory_slot_t *slots;
	size_t count, capacity;
} ipm_directory_catalog_t;

/* 同一管理領域の親を一つの表に登録する。表と各受付の領域は IPM が保持する。 */
bool ipm_directory_bind(ipm_directory_catalog_t *catalog, ipm_directory_t *directory,
			const ipm_directory_policy_t *policy, ipm_directory_entry_t *entries,
			size_t capacity, const ipm_ea01_scope_config_t *receiver);

size_t ipm_directory_receive(const ipm_directory_catalog_t *catalog, ipm_ea01_source_t source,
			     const uint8_t *frame, size_t size, uint8_t *reply, size_t capacity);

#endif
