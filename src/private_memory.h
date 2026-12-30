/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PRIVATE_MEMORY_H
#define IPM_PRIVATE_MEMORY_H

#include "ipm_endian.h"
#include "memory_claim.h"

/* No map, transfer or delegation capability is issued for this registration. */
typedef struct {
	ipm_memory_backing_t backing[3];
	bool registered;
} ipm_private_memory_t;

static bool ipm_private_memory_check(ipm_private_memory_t *memory, const uint8_t *layout) {
	static const unsigned owners[] = {1, 4, 5};
	ipm_memory_backing_t entries[3];
	for (size_t i = 0; i < 3; i++) {
		const uint8_t *slot = layout + 24 * i;
		const uint64_t generation = ipm_read_le64(slot);
		const uint64_t base = ipm_read_le64(slot + 8);
		const uint64_t size = ipm_read_le64(slot + 16);
		if (generation != 1 || !base || ((base | size) & 4095)) return false;
		if (memory->registered &&
		    (base != memory->backing[i].base || size != memory->backing[i].size)) return false;
		entries[i] = (ipm_memory_backing_t){{owners[i], generation}, base, size};
	}
	if (!ipm_valid_backings(entries, 3) || entries[2].size != 40 * 1024 * 1024) return false;
	const ipm_memory_policy_t policy = {.backings = entries, .backing_count = 3};
	ipm_physical_range_t ranges[3];
	for (size_t i = 0; i < 3; i++) {
		const ipm_memory_range_t claim = {entries[i].resource, 0, entries[i].size};
		if (!ipm_physical_range(&policy, claim, &ranges[i])) return false;
		for (size_t j = 0; j < i; j++)
			if (ranges[i].start < ranges[j].end && ranges[j].start < ranges[i].end) return false;
	}
	for (size_t i = 0; i < 3; i++) memory->backing[i] = entries[i];
	memory->registered = true;
	return true;
}

#endif
