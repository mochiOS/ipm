/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Queries_valid_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(state, &count) != Ok)
		return Error;
	if (count == 0u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_count_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (!request->enabled)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_count_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count < request->minimum)
		return Reject;
	uint64_t result = 0u;
	uint64_t *const output = &result;
	*output = count;
	*value = *output;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_limit_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (!request->enabled)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_limit_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	*value = request->minimum;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_report_authorize(
	const ea_context_t *ctx, const ea_ipm_Report_t *request)
{
	if (!request->enabled)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_report_query(
	const ea_context_t *ctx, const ea_ipm_Report_t *request, ea_ipm_Report_t *out)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(ea_context_before(ctx), &count) != Ok)
		return Error;

	out->tags[0] = request->tags[1];
	out->tags[1] = request->tags[0];
	out->stats.delta = request->stats.delta;
	out->stats.high = count > request->stats.amount;
	out->stats.amount = count;
	out->enabled = request->enabled;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_within_constraint(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count < 2u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_zero_constraint(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->minimum == 0u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_zone_constraint(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->minimum == 22u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Queries_within_capacity_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(ea_context_after(ctx), &count) != Ok)
		return Error;
	if (count > 2u)
		return Reject;
	return Pass;
}
