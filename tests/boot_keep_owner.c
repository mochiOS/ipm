/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_registered_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_MemoryRegion_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Rules_mapping_constraint(const ea_context_t *ctx)
{
	ea_ipm_MemoryRegionRef_t region;
	if (ea_ipm_MemoryRegion_ref_at(ea_context_before(ctx), 0u, &region) != Ok)
		return Error;

	ea_ipm_MemoryRegionRef_t next;
	if (ea_ipm_MemoryRegion_ref_at(ea_context_after(ctx), 0u, &next) != Ok)
		return Error;

	/* 同じ領域の割り当てと解除だけを許可する。 */
	if (!ea_ipm_MemoryRegionRef_equal(region, next))
		return Reject;
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 65536u) != Reject)
		return Reject;
	return Pass;
}
