/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_edit_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_edit_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t first;
	ea_ipm_LogicalRef_t second;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 0u, &first) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 1u, &second) != Ok)
		return Error;

	const ea_ipm_Logical_t x = {request->x};
	const ea_ipm_Logical_t y = {request->y};
	if (ea_ipm_Logical_update(transition, first, &x) != Ok)
		return Error;
	if (ea_ipm_Logical_update(transition, second, &y) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_equal_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;
	if (count != 2u)
		return Reject;

	ea_ipm_LogicalRef_t first;
	ea_ipm_LogicalRef_t second;
	if (ea_ipm_Logical_ref_at(state, 0u, &first) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(state, 1u, &second) != Ok)
		return Error;

	ea_ipm_Logical_t x = {0u};
	ea_ipm_Logical_t y = {0u};
	if (ea_ipm_Logical_read(state, first, &x) != Ok)
		return Error;
	if (ea_ipm_Logical_read(state, second, &y) != Ok)
		return Error;

	if (x.state != y.state)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_conserve_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(ea_context_after(ctx), &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;
	if (count != 2u)
		return Reject;

	ea_ipm_LogicalRef_t first;
	ea_ipm_LogicalRef_t second;
	if (ea_ipm_Logical_ref_at(ea_context_after(ctx), 0u, &first) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(ea_context_after(ctx), 1u, &second) != Ok)
		return Error;

	ea_ipm_Logical_t x = {0u};
	ea_ipm_Logical_t y = {0u};
	if (ea_ipm_Logical_read(ea_context_after(ctx), first, &x) != Ok)
		return Error;
	if (ea_ipm_Logical_read(ea_context_after(ctx), second, &y) != Ok)
		return Error;

	if (x.state > 100u || y.state != 100u - x.state)
		return Reject;
	return Pass;
}
