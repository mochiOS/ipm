/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_contract_Rules_limits_invariant(const ea_state_t *state)
{
	uint64_t counters = 0u;
	uint64_t items = 0u;
	if (ea_contract_Counter_count(state, &counters) != Ok)
		return Error;
	if (ea_contract_Item_count(state, &items) != Ok)
		return Error;
	if (counters > 1u || items > 1u)
		return Reject;
	return Pass;
}
