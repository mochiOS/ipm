/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DISPLAY_H
#define IPM_DISPLAY_H

#include "device.h"
#include "frame_access.h"

/* 起動時に固定した画素領域。制御用ページと GPU の DMA 領域は含めない。 */
typedef struct ipm_display_surface {
	ipm_ea01_ref_t producer;
	ipm_memory_object_t pixels;
	uint32_t width, height, stride;
	uint64_t sequence;
	bool issued;
} ipm_display_surface_t;

/* mBoot が停止中の両 VM から確定した公開先。DMA の割り当ては含めない。 */
typedef struct ipm_display_mapping {
	ipm_ea01_ref_t producer, reader;
	uint64_t writer_rights, reader_rights;
} ipm_display_mapping_t;

enum { IpmDisplayPlanBytes = 24 };

bool ipm_display_check_plan(const uint8_t *plan, size_t length,
			    const ipm_device_lease_t *display, size_t bytes);

bool ipm_display_publish(ipm_display_surface_t *surface, ipm_frame_table_t *frames,
			 ipm_memory_policy_t *memory, const ipm_device_lease_t *lease,
			 const ipm_display_mapping_t *mapping, const volatile void *window,
			 size_t bytes, uint64_t now);

#endif
