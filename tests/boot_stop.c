/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_add_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_add_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	const ea_ipm_Logical_t item = {request->value};
	ea_ipm_LogicalRef_t created;
	if (ea_ipm_Logical_create(transition, &item, &created) != Ok)
		return Error;

	/* 変更案を作成した後に集合を走査する。長い走査では実行上限に達する。 */
	uint64_t count = 0u;
	uint64_t step = 0u;
	while (step < request->index) {
		if (ea_ipm_Logical_count(ea_context_before(ctx), &count) != Ok)
			return Error;
		step = step + 1u;
	}
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_limit_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count > 1u)
		return Reject;
	return Pass;
}
