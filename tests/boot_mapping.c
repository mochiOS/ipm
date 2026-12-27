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

	ea_ipm_MemoryResourceRef_t backing;
	ea_ipm_MemoryResource_t record;
	uint64_t count = 0u;
	if (ea_ipm_MemoryResource_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	if (ea_ipm_MemoryResource_ref_at(ea_context_before(ctx), 0u, &backing) != Ok)
		return Error;
	if (ea_ipm_MemoryResource_read(ea_context_after(ctx), backing, &record) != Ok)
		return Error;
	if (record.extent < 4096u)
		return Reject;

	/* 1バイトの重複と、境界で接するだけの範囲を区別する。 */
	bool overlap = false;
	if (ea_ipm_MemoryResource_overlap(ea_context_before(ctx), backing, 0u, 2u, backing, 1u, 1u, &overlap) != Ok)
		return Error;
	if (!overlap)
		return Reject;
	if (ea_ipm_MemoryResource_overlap(ea_context_after(ctx), backing, 0u, 1u, backing, 1u, 1u, &overlap) != Ok)
		return Error;
	if (overlap)
		return Reject;

	/* 読み取りとマップは同時に許可され、書き込みと再委任は許されない。 */
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 257u) != Pass)
		return Reject;
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 2u) != Reject)
		return Reject;
	if (ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 512u) != Reject)
		return Reject;
	return ea_authority_check(ctx, ea_ipm_MemoryRegion_ref_erase(region), 1u);
}
