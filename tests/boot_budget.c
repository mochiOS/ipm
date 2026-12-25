/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_reserve_invariant(const ea_state_t *state)
{
	ea_ipm_CapabilityRef_t selected;
	if (ea_ipm_Capability_ref_at(state, 1u, &selected) != Ok)
		return Error;

	ea_ipm_Capability_t parent = { 0u, false };
	if (ea_ipm_Capability_read(state, selected, &parent) != Ok)
		return Error;
	if (parent.exhausted)
		return Reject;
	return Pass;
}
