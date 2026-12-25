/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_initial_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Principal_count(state, &count) != Ok)
		return Error;
	if (count != 2u)
		return Reject;
	if (ea_ipm_Capability_count(state, &count) != Ok)
		return Error;
	if (count != 2u)
		return Reject;

	ea_ipm_CapabilityRef_t selected;
	if (ea_ipm_Capability_ref_at(state, 1u, &selected) != Ok)
		return Error;
	bool exists = false;
	if (ea_ipm_Capability_exists(state, selected, &exists) != Ok)
		return Error;

	ea_ipm_Capability_t item = { 0u };
	if (ea_ipm_Capability_read(state, selected, &item) != Ok)
		return Error;
	if (!exists || item.state != 1u)
		return Reject;
	return Pass;
}
