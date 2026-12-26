/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory_claim.h"
#include "frame_access.h"
#include "ea01_ref.h"

static const ipm_memory_backing_t *resolve(const ipm_memory_policy_t *policy,
					    ipm_resource_ref_t resource) {
	if (policy->backings == NULL || resource.id == 0 || resource.generation == 0)
		return NULL;

	const ipm_memory_backing_t *found = NULL;
	for (size_t i = 0; i < policy->backing_count; i++) {
		const ipm_memory_backing_t *entry = &policy->backings[i];
		if (entry->resource.id != resource.id) continue;
		if (found != NULL || entry->resource.generation != resource.generation)
			return NULL;
		found = entry;
	}
	return found;
}

bool ipm_physical_range(const ipm_memory_policy_t *policy, ipm_memory_range_t claim,
			ipm_physical_range_t *range) {
	if (!policy || !range) return false;
	const ipm_memory_backing_t *entry = resolve(policy, claim.resource);
	if (entry == NULL || entry->base > UINT64_MAX - entry->size ||
	    claim.length == 0 || claim.length > entry->size ||
	    claim.start > entry->size - claim.length)
		return false;

	range->start = entry->base + claim.start;
	range->end = range->start + claim.length;
	return true;
}

bool ipm_exclusive_range(const ipm_memory_policy_t *policy, const ipm_memory_object_t *region,
			 ipm_physical_range_t *selected) {
	if (!region || region->type != IpmMemoryRegion ||
	    !ipm_physical_range(policy, region->value.region.claim, selected) ||
	    (policy->count && !policy->objects))
		return false;

	/* 停止の確認を待つ割当も、登録が残っている限り競合対象に含める。 */
	for (size_t i = 0; i < policy->count; i++) {
		const ipm_memory_object_t *other = &policy->objects[i];
		if (other == region || other->type != IpmMemoryRegion) continue;

		ipm_physical_range_t range;
		if (!ipm_physical_range(policy, other->value.region.claim, &range)) return false;
		if (selected->start < range.end && range.start < selected->end) return false;
	}
	return true;
}

bool ipm_memory_exclusive(const ipm_memory_policy_t *policy, const ipm_memory_object_t *region) {
	ipm_physical_range_t selected;
	if (!ipm_exclusive_range(policy, region, &selected)) return false;

	/* 固定枠は起動時の登録後に変更も解放もしない。 */
	const ipm_frame_slot_t *slot = policy->allocation;
	const ipm_memory_range_t fixed = policy->fixed_claim;
	const ipm_memory_range_t claim = region->value.region.claim;
	if (fixed.resource.id != claim.resource.id || fixed.resource.generation != claim.resource.generation ||
	    fixed.start != claim.start || fixed.length != claim.length)
		return false;

	if (!slot || slot->owner != policy || slot->mode != IpmFixedRegion ||
	    !same_ref(slot->reader, region->value.region.reader) ||
	    !same_ref(slot->ticket.domain, region->ref) || slot->ticket.epoch != region->version ||
	    ((selected.start | selected.end) & 4095u) ||
	    slot->first != selected.start >> 12 || slot->last != (selected.end - 1) >> 12)
		return false;

	/* 初回登録後に内容が変わっていれば以前の確認を使わない。 */
	return ipm_frame_zeroed(slot);
}
