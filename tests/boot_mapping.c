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

	/* 読み取りとマップは同時に許可され、書き込みと再委任は許されない。 */
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 257u) != Pass)
		return Reject;
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 2u) != Reject)
		return Reject;
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 512u) != Reject)
		return Reject;
	return ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 1u);
}
