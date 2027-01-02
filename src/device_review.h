/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DEVICE_REVIEW_H
#define IPM_DEVICE_REVIEW_H

#include "device.h"
#include "frame_access.h"

/* mBoot は表示だけの場合も、入力を含む場合と同じ長さを転送する。 */
enum { IpmDeviceReviewBody = 256, IpmDeviceReviewBytes = IpmDeviceReviewBody + 8 };

static inline size_t ipm_review_bytes(const ipm_device_lease_t *display, const ipm_device_lease_t *input) {
	const size_t first = display ? ipm_window_bytes(display->contract.window_version) : IpmDeviceWindowBytes;
	const size_t second = input ? ipm_window_bytes(input->contract.window_version) : IpmDeviceWindowBytes;
	return IpmDeviceReviewBytes + 2 * (first + second - 2 * IpmDeviceWindowBytes);
}

/* 初回公開時の機器と固定枠。更新要求から再構成しない。 */
typedef struct ipm_device_share {
	const ipm_memory_policy_t *memory;
	const ipm_frame_slot_t *slot;
	ipm_frame_ticket_t ticket;
	ipm_resource_ref_t resource;
	ipm_device_lease_t lease;
	uint64_t base;
} ipm_device_share_t;

bool ipm_device_record_share(ipm_device_share_t *share, const ipm_memory_policy_t *memory,
			     const ipm_device_lease_t *lease, size_t bytes);

typedef struct ipm_device_review {
	/* 保護時計ページから設定し、受信した申請からは採用しない。 */
	uint64_t boot_epoch;
	uint64_t serial;
	uint64_t elapsed_ms;
	ipm_device_share_t display, input, second_input;
} ipm_device_review_t;

bool ipm_device_review(ipm_device_review_t *last, const uint8_t *page, size_t size,
		       const ipm_device_lease_t *display, const ipm_device_lease_t *input,
		       size_t display_bytes);

bool ipm_input_review_pair(ipm_device_review_t *last, const uint8_t *page, size_t size,
			   const ipm_device_lease_t *first, const ipm_device_lease_t *second);

/* 申請は専用 DMA プール内の相対位置だけを指定する。物理アドレスを受け取らない。 */
enum { IpmScanout = 1, IpmRenderTarget = 2 };
typedef struct ipm_display_buffer {
	uint64_t offset, bytes, expires;
	uint32_t purpose;
} ipm_display_buffer_t;

/* 強制側が停止中に確認した専用ページと IOMMU の実測値。ドライバーから受信しない。 */
typedef struct ipm_display_isolation {
	uint64_t boot_epoch, serial, sequence;
	uint16_t requester;
	uint64_t offset, bytes, expires;
	uint32_t purpose, permissions;
	bool exclusive, remapped, interrupts_isolated;
} ipm_display_isolation_t;

bool ipm_display_buffer_check(const ipm_device_review_t *review, const ipm_device_lease_t *lease,
                              ipm_ea01_ref_t caller, const ipm_display_buffer_t *request,
                              const ipm_display_isolation_t *isolation, uint64_t now);

#endif
