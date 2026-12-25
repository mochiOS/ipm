/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_reserve_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(state, &count) != Ok)
		return Error;
	if (count < 2u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Rules_keep_parent_constraint(const ea_context_t *ctx)
{
	ea_ipm_CapabilityRef_t selected;
	if (ea_ipm_Capability_ref_at(ea_context_before(ctx), 1u, &selected) != Ok)
		return Error;

	bool present = false;
	if (ea_ipm_Capability_exists(ea_context_after(ctx), selected, &present) != Ok)
		return Error;
	if (!present)
		return Reject;

	ea_ipm_Capability_t before = { 0u, false };
	ea_ipm_Capability_t after = { 0u, false };
	if (ea_ipm_Capability_read(ea_context_before(ctx), selected, &before) != Ok)
		return Error;
	if (ea_ipm_Capability_read(ea_context_after(ctx), selected, &after) != Ok)
		return Error;

	/* 親の最後の1回を消費する遷移だけを拒否する。 */
	if (!before.exhausted && after.exhausted)
		return Reject;
	return Pass;
}
