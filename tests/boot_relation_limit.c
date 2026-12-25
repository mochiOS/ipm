/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_add_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->value > 20u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_add_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	const ea_ipm_Logical_t item = {request->value};
	ea_ipm_LogicalRef_t created;
	if (ea_ipm_Logical_create(transition, &item, &created) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_tie_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_tie_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_Edge9Ref_t edge;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->value, &target) != Ok)
		return Error;

	const ea_ipm_Edge9_t attrs = {1u};
	if (ea_ipm_Edge9_link(transition, source, target, &attrs, &edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_get_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_get_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_ipm_Summary_t *out)
{
	uint64_t count = 0u;
	if (ea_ipm_Edge9_count(ea_context_before(ctx), NULL, NULL, &count) != Ok)
		return Error;
	out->count = count;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_limit_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Edge9_count(state, NULL, NULL, &count) != Ok)
		return Error;
	if (count > 1u)
		return Reject;
	return Pass;
}
