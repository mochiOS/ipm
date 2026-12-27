/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DEVICE_REVIEW_H
#define IPM_DEVICE_REVIEW_H

#include "device.h"

/* mBoot は表示だけの場合も、入力を含む場合と同じ長さを転送する。 */
enum { IpmDeviceReviewBytes = 256 };

typedef struct ipm_device_review {
	uint64_t serial;
	uint64_t elapsed_ms;
} ipm_device_review_t;

bool ipm_device_review(ipm_device_review_t *last, const uint8_t *page, size_t size,
		       const ipm_device_lease_t *display, const ipm_device_lease_t *input,
		       size_t display_bytes);

#endif
