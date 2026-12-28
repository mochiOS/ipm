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

#endif
