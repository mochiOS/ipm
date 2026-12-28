/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DIRECTORY_MEDIA_H
#define IPM_DIRECTORY_MEDIA_H

#include "data_volume.h"
#include "directory.h"
#include "storage.h"

/* 一つの署名済みの親と一つの名前だけを保持する。旧版と候補は IPM の私有領域。 */
typedef struct ipm_directory_media {
	ipm_directory_t directory;
	ipm_directory_entry_t entry;
	ipm_data_volume_t *volume;
	uint8_t before[IpmStorageLimit], after[IpmStorageLimit];
} ipm_directory_media_t;

bool ipm_directory_bind_media(ipm_directory_catalog_t *, ipm_directory_media_t *,
			      ipm_data_volume_t *, const ipm_ea01_scope_config_t *);

/* System 専用の受付。制御ページは転送ごとに上書きされるため、要求は私有領域に退避する。 */
enum { IpmDirectoryFrame = 512, IpmDirectoryReceipts = 16, IpmDirectoryContent = 256 };
typedef struct ipm_directory_extent {
	ipm_storage_t file;
	ipm_storage_registry_t registry;
	ipm_storage_extent_t extent;
	ipm_ea01_scope_t scope;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[8];
	uint8_t envelopes[8 * IpmDirectoryFrame];
	ipm_storage_digest_t digests[IpmDirectorySectors];
	bool (*measure)(const uint8_t *, size_t, uint8_t *);
	uint8_t input[IpmStorageBlock], output[IpmDirectoryContent];
	uint64_t write_serial;
	bool writing, reading, delivered, consumed;
} ipm_directory_extent_t;

typedef struct ipm_directory_port {
	ipm_directory_extent_t body;
	ipm_directory_media_t media;
	ipm_directory_catalog_t catalog;
	ipm_directory_slot_t slot;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[IpmDirectoryReceipts];
	uint8_t envelopes[IpmDirectoryReceipts * IpmDirectoryFrame];
} ipm_directory_port_t;

size_t ipm_directory_bind_extent(ipm_directory_port_t *, ipm_ea01_source_t, const uint8_t *, size_t, uint8_t *);
bool ipm_directory_open(ipm_directory_port_t *, ipm_data_volume_t *);
size_t ipm_directory_submit(ipm_directory_port_t *, uint8_t *, size_t);

#endif
