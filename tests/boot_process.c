/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_registered_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Principal_count(state, &count) != Ok)
		return Error;
	if (count < 2u || count > 3u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Rules_launch_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Principal_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count < 2u || count > 3u)
		return Reject;
	if (ea_ipm_Principal_count(ea_context_after(ctx), &count) != Ok)
		return Error;
	if (count != 3u)
		return Reject;
	return Pass;
}
