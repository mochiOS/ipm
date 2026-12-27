/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DATA_VOLUME_H
#define IPM_DATA_VOLUME_H

#include "device.h"

enum { IpmDataFrameSize = 56 };
enum { IpmDataRead = 1, IpmDataWrite = 2, IpmDataFlush = 4 };

typedef struct ipm_data_request {
	uint64_t serial, lba;
	uint32_t sectors, operation;
} ipm_data_request_t;

/* IPM が起動時に固定する。先頭位置は専用媒体内の LBA。 */
typedef struct ipm_data_policy {
	ipm_resource_ref_t client, adapter, group;
	uint64_t first, sectors, boot_epoch;
	uint32_t rights;
} ipm_data_policy_t;

typedef struct ipm_data_volume {
	ipm_data_policy_t policy;
	const ipm_device_lease_t *lease;
	ipm_device_lease_t original;
	uint64_t last_time, issued, exchange;
	/* 同期キューのため、成功した書き込みと同期済みの末尾を別々に保持できる。 */
	uint64_t last_write, flushed_write;
	ipm_data_request_t pending;
	/* 停止時に pending が残り、正当な失敗報告もなければ結果は不明。 */
	bool stopped, reported_failure;
} ipm_data_volume_t;

bool ipm_data_open(ipm_data_volume_t *volume, const ipm_data_policy_t *policy,
		   const ipm_device_lease_t *lease, uint64_t now);
bool ipm_data_issue(ipm_data_volume_t *volume, ipm_resource_ref_t client,
		    ipm_data_request_t request, uint64_t now);
bool ipm_data_complete(ipm_data_volume_t *volume, ipm_resource_ref_t adapter,
		       ipm_data_request_t report, bool success, uint64_t now);
/* 呼出し元の識別子と世代は mBoot が確定する。要求本文からは取得しない。 */
bool ipm_data_dispatch(ipm_data_volume_t *volume, const uint8_t *frame, size_t size);
void ipm_data_stop(ipm_data_volume_t *volume);

#endif
