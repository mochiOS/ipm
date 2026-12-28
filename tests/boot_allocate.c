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
	if (count > 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Rules_mapping_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_MemoryRegion_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count != 0u)
		return Reject;
	if (ea_ipm_MemoryRegion_count(ea_context_after(ctx), &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;

	ea_ipm_MemoryResourceRef_t backing;
	ea_ipm_MemoryResource_t record;
	if (ea_ipm_MemoryResource_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	if (ea_ipm_MemoryResource_ref_at(ea_context_before(ctx), 0u, &backing) != Ok)
		return Error;
	if (ea_ipm_MemoryResource_read(ea_context_after(ctx), backing, &record) != Ok)
		return Error;
	if (record.extent != 12288u)
		return Reject;
	return Pass;
}
