/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DATA_VOLUME_H
#define IPM_DATA_VOLUME_H

#include "device.h"

enum { IpmDataFrameSize = 56, IpmDataMetadataBytes = 40, IpmDataMetadataLimit = 95 };
enum { IpmDataRead = 1, IpmDataWrite = 2, IpmDataFlush = 4 };

typedef struct ipm_data_request {
	uint64_t serial, lba;
	uint32_t sectors, operation;
} ipm_data_request_t;

typedef uint64_t (*ipm_data_call_t)(uint64_t, uint64_t, uint64_t, uint64_t);

/* 同じ書き込みに含まれる他の項目は更新できる。範囲は媒体先頭からのバイト位置。 */
typedef struct ipm_data_metadata {
	uint32_t offset, size;
	uint8_t digest[32];
} ipm_data_metadata_t;

bool ipm_data_decode_metadata(ipm_data_metadata_t *ranges, size_t count, const uint8_t *bytes, size_t size);

/* 専用領域は末尾の一ページ。通常の読み書きと管理情報の範囲には含めない。 */
enum { IpmDirectorySectors = 8 };

/* IPM が起動時に固定する。先頭位置は専用媒体内の LBA。 */
typedef struct ipm_data_policy {
	ipm_resource_ref_t client, adapter, group;
	uint64_t first, sectors, boot_epoch;
	uint32_t rights;
	const struct ipm_directory_rule *directory_rule;
	/* 専用媒体の先頭を原点とする共通空間。ファイル表と対で登録する。 */
	ipm_resource_ref_t space;
	struct ipm_storage_registry *files;
	/* IPM が停止まで保持する、開始位置順の変更禁止範囲。 */
	const ipm_data_metadata_t *metadata;
	size_t metadata_count;
	uint8_t *page;
	ipm_data_call_t call;
} ipm_data_policy_t;

/* 下位表は上位のビットが立っている間だけ有効。同期時は最上段だけを消す。 */
enum { IpmDataWords = (IpmDataSectors + 63) / 64, IpmDataGroups = (IpmDataWords + 63) / 64 };
typedef struct ipm_data_writes {
	uint64_t groups;
	uint64_t words[IpmDataGroups];
	uint64_t sectors[IpmDataWords];
} ipm_data_writes_t;

typedef struct ipm_data_volume {
	ipm_data_policy_t policy;
	const ipm_device_table_t *devices;
	const ipm_device_lease_t *lease;
	ipm_device_lease_t original;
	uint64_t last_time, issued, exchange;
	/* 同期キューのため、成功した書き込みと同期済みの末尾を別々に保持できる。 */
	uint64_t last_write, flushed_write;
	ipm_data_request_t pending;
	/* ファイル経由では書き込みと直後の同期まで同じ受付枠を使う。 */
	struct ipm_storage *writer;
	bool busy, metadata_pending, directory_write;
	/* 停止時に pending が残り、正当な失敗報告もなければ結果は不明。 */
	bool stopped, reported_failure;
	ipm_data_writes_t unflushed;
	uint64_t reserved[IpmDataWords];
} ipm_data_volume_t;

/* 媒体先頭から 64 セクター単位で未同期箇所を返す。最下位ビットが先頭。 */
uint64_t ipm_data_unflushed_word(const ipm_data_volume_t *volume, size_t word);
bool ipm_data_open(ipm_data_volume_t *volume, const ipm_data_policy_t *policy,
		   ipm_device_table_t *devices, const ipm_device_lease_t *lease, uint64_t now);
bool ipm_data_issue(ipm_data_volume_t *volume, ipm_resource_ref_t client,
		    ipm_data_request_t request, uint64_t now);
bool ipm_data_complete(ipm_data_volume_t *volume, ipm_resource_ref_t adapter,
		       ipm_data_request_t report, bool success, uint64_t now);
/* 呼出し元の識別子と世代は mBoot が確定する。要求本文からは取得しない。 */
bool ipm_data_dispatch(ipm_data_volume_t *volume, const uint8_t *frame, size_t size);
enum { DataSubmit = 0x45410120, DataDecide = 0x45410121, DataFileWrite = 0x45410135, DataFileRead = 0x45410137,
       DataFileRejected = 0x45410138, DataMeasureWrite = 0x45410139,
       DataDefer = 0x4541013a, DataMetadataRead = 0x4541013b, DataResume = 0x4541013c };

/* 最初の System 要求を保留し、照合後に同じ要求を新しい通番で受け取る。 */
bool ipm_data_verify_metadata(ipm_data_volume_t *volume);

/* 制御ページは最初に入力の写しを置き、以降は専用 VM の報告にだけ使う。 */
bool ipm_data_attach_extent(ipm_data_volume_t *, struct ipm_storage_registry *);
bool ipm_data_extent_synced(const struct ipm_storage *file);
bool ipm_data_confirm_extent(struct ipm_storage *);
bool ipm_data_transfer_file(struct ipm_storage *file);
/* IPM の私有領域にある旧版と確定候補だけを受け取る。媒体位置は指定できない。 */
bool ipm_data_replace_directory(ipm_data_volume_t *volume, const uint8_t *before, const uint8_t *after);
void ipm_data_reject_read(ipm_data_volume_t *volume);
void ipm_data_stop(ipm_data_volume_t *volume);

#endif
