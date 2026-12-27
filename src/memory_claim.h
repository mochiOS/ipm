/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MEMORY_CLAIM_H
#define IPM_MEMORY_CLAIM_H

#include "memory.h"

typedef struct ipm_physical_range {
	uint64_t start;
	uint64_t end;
} ipm_physical_range_t;

bool ipm_physical_range(const ipm_memory_policy_t *policy, ipm_memory_range_t claim,
			ipm_physical_range_t *range);

ipm_lookup_status_t ipm_memory_overlap(ipm_observation_t *view, ipm_memory_range_t left,
				       ipm_memory_range_t right, bool *overlap);

bool ipm_exclusive_range(const ipm_memory_policy_t *policy, const ipm_memory_object_t *region,
			 ipm_physical_range_t *selected);

bool ipm_memory_exclusive(const ipm_memory_policy_t *policy, const ipm_memory_object_t *region);

#endif
