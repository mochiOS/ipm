/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_maintenance_Ops_restore_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_maintenance_Ops_restore_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 0u, &ref) != Ok)
		return Error;

	const ea_ipm_Logical_t item = {request->value};
	if (ea_ipm_Logical_update(transition, ref, &item) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_maintenance_Ops_single_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count > 1u)
		return Reject;
	return Pass;
}
