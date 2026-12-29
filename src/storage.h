/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_STORAGE_H
#define IPM_STORAGE_H

#include "ea01_dispatch.h"
#include "eap1_status.h"
#include "memory.h"

enum { IpmStorageBlock = 512, IpmStorageLimit = 4096 };

/* 信頼された登録元が同じ空間へ解決した区画。base と blocks の単位は 512 バイト。 */
typedef struct ipm_storage_backing {
	ipm_resource_ref_t space, resource;
	uint64_t base, blocks;
} ipm_storage_backing_t;

typedef struct ipm_storage_ticket {
	/* 発行と完了報告の範囲は区画先頭からの相対位置ではなく、共通空間上の位置。 */
	ipm_storage_backing_t backing;
	ipm_ea01_ref_t scope, file, medium, buffer, adapter;
	uint64_t extent_start, extent_blocks;
	uint64_t serial, version, input_version;
	uint64_t first_block, blocks;
	/* 読み取りでは、ブロック範囲内で渡せる正確なバイト範囲と受取先も固定する。 */
	ipm_ea01_ref_t recipient;
	uint64_t offset, length;
} ipm_storage_ticket_t;

typedef enum ipm_storage_phase {
	IpmStorageReady,
	IpmStorageWriting,
	IpmStorageRecorded,
	IpmStorageQuarantined,
	IpmStorageReading,
	IpmStorageDelivering,
	IpmStorageUnconfirmed,
} ipm_storage_phase_t;

typedef enum ipm_storage_boundary {
	IpmStorageWrite,
	IpmStoragePublish,
	IpmStorageSeal,
	/* 初期化の各発行と最終公開で、ファイルの WRITE と媒体への LINK を両方検査する。 */
	IpmStorageBind,
	IpmStorageBindPublish,
	IpmStorageRead,
	IpmStorageDisclose,
} ipm_storage_boundary_t;

/* 封印時も対象の内容版と正準範囲を渡す。転送範囲とバッファは使用しない。 */
typedef bool (*ipm_storage_authorize_fn)(void *, ipm_storage_boundary_t, const ipm_ea01_submit_t *,
					 const ipm_storage_ticket_t *);
typedef bool (*ipm_storage_handoff_fn)(void *, const ipm_storage_ticket_t *, const uint8_t *, size_t);

typedef enum ipm_storage_delivery {
	IpmStorageUncertain,
	IpmStorageDelivered,
	IpmStorageNotDelivered,
} ipm_storage_delivery_t;

typedef struct ipm_storage_digest {
	uint8_t bytes[32];
} ipm_storage_digest_t;

/* 読み取り可能な領域には、登録元が保護したブロック順の SHA-256 表を必須とする。
 * 既存版の初期値は信頼済みの記録から与える。読み出した媒体を初期値にはしない。
 * Data 接続時は専用 VM だけを使い、単独の媒体でのみ fetch から全ブロックを取得する。
 * deliver は照合済みの要求バイトだけを同期的に渡す。
 * 戻った後はバッファを保持しない。未送出は一切渡らなかった場合に限る。 */
typedef struct ipm_storage_reader {
	size_t (*fetch)(void *, const ipm_storage_ticket_t *, uint8_t *, size_t);
	ipm_storage_delivery_t (*deliver)(void *, const ipm_storage_ticket_t *, ipm_cbor_span_t);
	bool (*measure)(const uint8_t *, size_t, uint8_t *);
	ipm_storage_digest_t *digests;
	size_t count;
} ipm_storage_reader_t;

typedef struct ipm_storage_extent {
	struct ipm_storage *storage;
	const struct ipm_directory *directory;
	ipm_storage_backing_t backing;
	ipm_ea01_scope_t *receiver;
	ipm_ea01_ref_t scope, owner, recipient, file, medium, adapter;
	uint64_t first_block, blocks;
	ipm_storage_authorize_fn authorize;
	ipm_storage_handoff_fn handoff;
	ipm_storage_reader_t reader;
	void *context;
} ipm_storage_extent_t;

/* 区画内の位置は区画先頭からの相対値。識別子が同じでも再割当てを区別する。 */
typedef struct ipm_storage_mapping {
	ipm_storage_backing_t backing;
	ipm_ea01_ref_t file, medium;
	uint64_t first_block, blocks;
} ipm_storage_mapping_t;

/* 信頼された登録元が同じ時点に観測した名前と媒体上の位置。名前は呼出し中だけ参照する。 */
typedef struct ipm_storage_binding {
	ipm_storage_mapping_t mapping;
	ipm_ea01_ref_t parent, owner;
	ipm_cbor_span_t name;
	uint64_t links;
} ipm_storage_binding_t;

typedef struct ipm_storage_registry {
	const ipm_storage_extent_t *entries;
	size_t count;
	struct ipm_data_volume *volume;

	bool changed, conflict_ready, unknown;
	size_t conflict_slot;
	ipm_storage_mapping_t conflict;
} ipm_storage_registry_t;

/* 一つの排他的な連続領域を一つの受信処理が管理する。登録後は対応を変更しない。
 * 入力は IPM 所有の固定版。アダプターへ渡すのは保護領域に保存した写しだけ。 */
typedef struct ipm_storage {
	ipm_ea01_scope_t *scope;
	/* 新規ファイルは版 0 で範囲だけを予約する。既存媒体は登録時点で版を持つ。 */
	const struct ipm_directory *directory;
	ipm_storage_backing_t backing;
	ipm_ea01_ref_t file, medium, adapter, buffer;
	uint64_t first_block, blocks, version, input_version;
	uint64_t initialized_blocks;
	/* 起動時に照合が必要な既存版の末尾。先頭から連続して確認した分だけ減らす。 */
	uint64_t unverified_blocks;
	ipm_cbor_span_t input;
	ipm_storage_authorize_fn authorize;
	ipm_storage_handoff_fn handoff;
	ipm_storage_reader_t reader;
	const ipm_storage_registry_t *registry;
	size_t slot;
	void *context;
	struct ipm_time_limit *limit;
	/* 一つの要求が複数の媒体操作にまたがっても、受理時の期限を維持する。 */
	const struct ipm_time_limit *request_limit;
	ipm_eap1_deadline_t request_deadline;

	bool closed;
	/* 同じファイルの前回の同期通知を次の書き込みに流用しない。 */
	uint64_t data_serial, synced_serial;
	uint64_t sealed;
	ipm_storage_phase_t phase;
	ipm_storage_ticket_t ticket;
	ipm_ea01_submit_t request;
	/* 非整列の最大長読み取りは 9 ブロックにまたがる。 */
	uint8_t snapshot[IpmStorageLimit + IpmStorageBlock];
} ipm_storage_t;

/* 起動時に同一管理領域の全件を登録する。呼び出し元は各行の storage だけを設定し、
 * 受付開始から停止後まで表を保持する。再登録、部分登録、共有範囲は認めない。 */
bool ipm_storage_register(ipm_storage_registry_t *registry, ipm_storage_extent_t *entries, size_t count);

/* 起動時専用。空の親に対応する行の名前・所有者・ファイル参照を IPM 内で準備する。
 * 内容版・封印と全ブロックの照合値は信頼された登録元が与える。媒体の自己申告は使わない。 */
bool ipm_storage_register_initial(ipm_storage_registry_t *registry, ipm_storage_extent_t *entries,
				  size_t count, struct ipm_directory *parent);

/* 登録後は受付中でも対応変更を通知できる。対応不明は NULL で通知する。 */
bool ipm_storage_observe_file(ipm_storage_registry_t *registry, size_t slot,
			      const ipm_storage_binding_t *observed);
bool ipm_storage_observe_mapping(ipm_storage_registry_t *registry, size_t slot,
				 const ipm_storage_mapping_t *observed);
bool ipm_storage_observe_backing(ipm_storage_registry_t *registry, size_t slot,
				 const ipm_storage_backing_t *observed);

ipm_ea01_result_t ipm_storage_issue(void *context, const ipm_ea01_submit_t *submit);

/* 送出後の確認を失った場合だけ、保護経路が確定した受取先と元の記録を照合する。 */
bool ipm_storage_confirm_read(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			      const ipm_storage_ticket_t *ticket, ipm_storage_delivery_t result);

/* 報告元は保護された通信路から取得する。通知単独では内容の版を変更しない。 */
bool ipm_storage_observe(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			 const ipm_storage_ticket_t *ticket, uint64_t written, bool durable);
/* 初期化の途中では、直前の永続化報告を受けて次の部分だけを発行する。 */
bool ipm_storage_initialize_next(ipm_storage_t *storage);
bool ipm_storage_publish(ipm_storage_t *storage);
bool ipm_storage_visible(const ipm_storage_t *storage, ipm_ea01_ref_t file, uint64_t version);
bool ipm_storage_close(void *context, ipm_ea01_ref_t file);
ipm_ea01_control_phase_t ipm_storage_stop_status(void *context, ipm_ea01_ref_t file);

#endif
