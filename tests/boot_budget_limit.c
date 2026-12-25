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
	if (!parent.exhausted)
		return Pass;

	/* 最終使用の候補だけで、評価の命令数上限を超える。 */
	uint32_t step = 0u;
	while (step < 1000000u)
		step = step + 1u;
	return Pass;
}
