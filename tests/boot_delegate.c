/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_add_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (ea_context_mode(ctx) != EA_AUTH_DELEGATED || request->value > 5u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_add_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	if (ea_context_mode(ctx) != EA_AUTH_DELEGATED)
		return Reject;

	const ea_ipm_Logical_t item = {request->value};
	ea_ipm_LogicalRef_t created;
	if (ea_ipm_Logical_create(transition, &item, &created) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_delegated_constraint(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (ea_context_mode(ctx) != EA_AUTH_DELEGATED)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_owner_constraint(const ea_context_t *ctx)
{
	uint64_t before = 0u;
	uint64_t after = 0u;
	if (ea_ipm_Logical_count(ea_context_before(ctx), &before) != Ok)
		return Error;
	if (ea_ipm_Logical_count(ea_context_after(ctx), &after) != Ok)
		return Error;
	if (before != after && ea_context_mode(ctx) != EA_AUTH_DELEGATED)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_single_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count > 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_mode_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_mode_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	*value = 0u;
	if (ea_context_mode(ctx) == EA_AUTH_DELEGATED)
		*value = 1u;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_see_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (ea_context_mode(ctx) != EA_AUTH_DELEGATED || request->value != 5u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_see_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	ea_ipm_LogicalRef_t ref;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 0u, &ref) != Ok)
		return Error;
	if (ea_ipm_Logical_read(ea_context_before(ctx), ref, &item) != Ok)
		return Error;
	*value = item.state;
	return Pass;
}
