/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_INPUT_H
#define IPM_INPUT_H

#include "device.h"
#include "frame_access.h"

enum { IpmInputBytes = 4096, IpmInputPlanBytes = 24 };

/* 読み取り位置は System 内に置き、入力 VM には書き戻さない。 */
typedef struct ipm_input_channel {
	ipm_ea01_ref_t system;
	ipm_memory_object_t reports;
	uint64_t sequence;
	bool issued;
} ipm_input_channel_t;

typedef struct ipm_input_mapping {
	ipm_ea01_ref_t driver, system;
	uint64_t driver_rights, system_rights;
} ipm_input_mapping_t;

bool ipm_input_check_plan(const uint8_t *events, size_t length, const ipm_device_lease_t *input);

bool ipm_input_check_plans(const uint8_t *plans, size_t length,
			   const ipm_device_lease_t *display, const ipm_device_lease_t *input,
			   size_t display_bytes);

bool ipm_input_publish(ipm_input_channel_t *channel, ipm_frame_table_t *frames,
		       ipm_memory_policy_t *memory, const ipm_device_lease_t *lease,
		       const ipm_input_mapping_t *mapping, const volatile void *window,
		       size_t bytes, uint64_t now);

#endif
