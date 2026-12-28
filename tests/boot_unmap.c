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

	/* MAP を共通に要求し、割り当ての READ と解除の UNLINK を混在させない。 */
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 256u) != Pass)
		return Reject;
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 1u) == Pass) {
		if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 128u) != Reject)
			return Reject;
		return Pass;
	}
	return ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 128u);
}
