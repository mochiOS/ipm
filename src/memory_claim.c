/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory_claim.h"
#include "observation.h"
#include "frame_access.h"
#include "ea01_ref.h"

bool ipm_valid_backings(const ipm_memory_backing_t *entries, size_t count) {
	if ((!entries && count) || count > IpmMemoryBackingCapacity) return false;
	uint64_t previous = 0;
	for (size_t i = 0; i < count; i++) {
		const ipm_memory_backing_t *entry = &entries[i];
		if (entry->resource.id <= previous || !entry->resource.generation || !entry->size ||
		    entry->base > UINT64_MAX - entry->size) return false;
		previous = entry->resource.id;
	}
	return true;
}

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

static bool physical_range(const ipm_memory_backing_t *entry, ipm_memory_range_t claim,
			   ipm_physical_range_t *range) {
	if (entry == NULL || entry->base > UINT64_MAX - entry->size ||
	    claim.length == 0 || claim.length > entry->size ||
	    claim.start > entry->size - claim.length)
		return false;

	range->start = entry->base + claim.start;
	range->end = range->start + claim.length;
	return true;
}

bool ipm_physical_range(const ipm_memory_policy_t *policy, ipm_memory_range_t claim,
			ipm_physical_range_t *range) {
	return policy && range && physical_range(resolve(policy, claim.resource), claim, range);
}

/* 終端は含めない。別の登録でも同じ物理位置を指すことがある。 */
static bool intersects(ipm_physical_range_t left, ipm_physical_range_t right) {
	return left.start < right.end && right.start < left.end;
}

static bool observe_range(ipm_observation_t *view, ipm_memory_range_t claim, ipm_physical_range_t *range) {
	const ipm_memory_policy_t *policy = view->resources;
	const ipm_memory_backing_t *entry = resolve(policy, claim.resource);
	if (!entry) {
		ipm_observation_fail(view, IpmLookupInvalid);
		return false;
	}

	view->resource_reads |= UINT32_C(1) << (entry - policy->backings);
	if (physical_range(entry, claim, range)) return true;

	ipm_observation_fail(view, IpmLookupOutOfRange);
	return false;
}

ipm_lookup_status_t ipm_memory_overlap(ipm_observation_t *view, ipm_memory_range_t left,
				       ipm_memory_range_t right, bool *overlap) {
	if (!view) return IpmLookupInvalid;
	if (view->fault) return view->fault;
	if (!overlap || !view->resources) return ipm_observation_fail(view, IpmLookupInvalid);

	/* 台帳の走査を二回、各範囲の検査と比較を固定費として先に課金する。 */
	const size_t count = view->resources->backing_count;
	if (count > IpmMemoryBackingCapacity) return ipm_observation_fail(view, IpmLookupLimitExceeded);
	const uint32_t cost = 32u + 8u * (uint32_t)count;
	if (view->remaining < cost) return ipm_observation_fail(view, IpmLookupLimitExceeded);
	view->remaining -= cost;

	ipm_physical_range_t a, b;
	if (!observe_range(view, left, &a) || !observe_range(view, right, &b)) return view->fault;
	*overlap = intersects(a, b);
	return IpmLookupOk;
}

/* 登録の識別子順に一組につき一件だけ返す。実アドレスは台帳の外へ出さない。 */
static bool common_bytes(const ipm_memory_backing_t *a, const ipm_memory_backing_t *b,
			 ipm_memory_alias_t *alias) {
	const uint64_t start = a->base > b->base ? a->base : b->base;
	const uint64_t end_a = a->base + a->size;
	const uint64_t end_b = b->base + b->size;
	const uint64_t end = end_a < end_b ? end_a : end_b;
	if (end <= start) return false;

	alias->source_offset = start - a->base;
	alias->target_offset = start - b->base;
	alias->length = end - start;
	return true;
}

bool ipm_memory_aliases(ipm_observation_t *view, uint64_t source, uint64_t target,
			uint64_t index, ipm_memory_alias_t *alias, uint64_t *count) {
	if (!view || view->fault || !view->resources || !count) return false;
	const ipm_memory_policy_t *policy = view->resources;
	const size_t n = policy->backing_count;
	if (n > IpmMemoryBackingCapacity || (n && !policy->backings) || source > n || target > n) {
		ipm_observation_fail(view, IpmLookupInvalid);
		return false;
	}

	/* 絞り込みと途中終了にかかわらず、全組の比較と出力の費用を先払いする。 */
	const uint32_t cost = 96u + 24u * (uint32_t)(n * n);
	if (view->remaining < cost) {
		ipm_observation_fail(view, IpmLookupLimitExceeded);
		return false;
	}
	view->remaining -= cost;
	*count = 0;
	const size_t end = source ? source : n;
	for (size_t i = source ? source - 1 : 0; i < end; i++) {
		if (target && target <= i + 1) break;
		for (size_t j = target ? target - 1 : i + 1; j < (target ? target : n); j++) {
			ipm_memory_alias_t pair = {.source = i + 1, .target = j + 1};
			if (!common_bytes(&policy->backings[i], &policy->backings[j], &pair)) continue;
			if ((*count)++ != index || !alias) continue;
			*alias = pair;
			return true;
		}
	}
	if (!alias) return true;
	ipm_observation_fail(view, IpmLookupOutOfRange);
	return false;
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
		if (intersects(*selected, range)) return false;
	}
	return true;
}

bool ipm_memory_check_window(ipm_memory_policy_t *policy, const ipm_memory_object_t *region) {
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
	    slot->writer.id || slot->writer.generation || !same_ref(slot->reader, region->value.region.reader) ||
	    !same_ref(slot->ticket.domain, region->ref) || slot->ticket.epoch != region->version ||
	    ((selected.start | selected.end) & 4095u) ||
	    slot->first != selected.start >> 12 || slot->last != (selected.end - 1) >> 12)
		return false;

	if (region->value.region.initialized && ipm_frame_zeroed(slot)) return true;

	/* 確認済みの固定枠に変更を観測した。再びゼロを読んでも停止と再初期化の証拠にはならない。 */
	policy->quarantined = true;
	ipm_memory_confirm_quarantine(policy);
	return false;
}
