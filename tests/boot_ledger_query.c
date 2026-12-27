/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Queries_valid_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_MemoryRegion_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_count_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (!request->enabled)
		return Reject;

	uint64_t count = 0u;
	if (ea_ipm_ResourceAlias_count(ea_context_before(ctx), NULL, NULL, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_extent_constraint(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	ea_ipm_MemoryResourceRef_t other;
	ea_ipm_MemoryResource_t record;
	if (ea_ipm_MemoryResource_ref_at(ea_context_before(ctx), 1u, &other) != Ok)
		return Error;
	if (ea_ipm_MemoryResource_read(ea_context_before(ctx), other, &record) != Ok)
		return Error;
	if (record.extent != 4096u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_count_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	uint64_t count = 0u;
	if (ea_ipm_MemoryResource_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count < request->minimum)
		return Reject;
	*value = count;
	return Pass;
}
