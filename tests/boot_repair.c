/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_set_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_set_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	const ea_ipm_Logical_t item = {request->value};
	if (ea_ipm_Logical_update(transition, ref, &item) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_bound_constraint(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->value > 15u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_preserve_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(ea_context_after(ctx), &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_after(ctx), 0u, &ref) != Ok)
		return Error;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(ea_context_after(ctx), ref, &item) != Ok)
		return Error;
	if (item.state == 9u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_first_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(state, 0u, &ref) != Ok)
		return Error;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(state, ref, &item) != Ok)
		return Error;
	if (item.state == 8u)
		return Error;
	if (item.state != 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_second_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(state, 1u, &ref) != Ok)
		return Error;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(state, ref, &item) != Ok)
		return Error;
	if (item.state == 8u)
		return Error;
	if (item.state != 1u)
		return Reject;
	return Pass;
}
