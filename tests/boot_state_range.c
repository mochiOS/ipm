/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_initial_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Capability_count(state, &count) != Ok)
		return Error;

	/* 件数と同じ位置は範囲外。規則が成功を返そうとしても評価は失敗する。 */
	ea_ipm_CapabilityRef_t selected;
	if (ea_ipm_Capability_ref_at(state, count, &selected) != Ok)
		return Pass;
	return Pass;
}
