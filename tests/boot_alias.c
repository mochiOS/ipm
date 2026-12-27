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
	uint64_t count = 0u;
	if (ea_ipm_MemoryResource_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count != 2u)
		return Error;

	ea_ipm_MemoryResourceRef_t window;
	ea_ipm_MemoryResourceRef_t alias;
	if (ea_ipm_MemoryResource_ref_at(ea_context_before(ctx), 0u, &window) != Ok)
		return Error;
	if (ea_ipm_MemoryResource_ref_at(ea_context_after(ctx), 1u, &alias) != Ok)
		return Error;

	ea_ipm_MemoryResource_t record;
	if (ea_ipm_MemoryResource_read(ea_context_before(ctx), alias, &record) != Ok)
		return Error;
	if (record.extent != 4096u)
		return Error;

	/* 先頭ページと別名の重なりを両方向から確認する。 */
	bool forward = false;
	bool reverse = false;
	if (ea_ipm_MemoryResource_overlap(ea_context_before(ctx), window, 0u, 4096u,
					 alias, 0u, record.extent, &forward) != Ok)
		return Error;
	if (ea_ipm_MemoryResource_overlap(ea_context_after(ctx), alias, 0u, record.extent,
					 window, 0u, 4096u, &reverse) != Ok)
		return Error;
	if (forward != reverse)
		return Error;
	if (forward)
		return Reject;
	return Pass;
}
