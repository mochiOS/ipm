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

	/* 初期状態では通り、候補の検査中だけ範囲外の参照を試みる。 */
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(state, &count) != Ok)
		return Error;
	ea_ipm_CapabilityRef_t invalid;
	if (ea_ipm_Capability_ref_at(state, count, &invalid) != Ok)
		return Pass;
	return Pass;
}
