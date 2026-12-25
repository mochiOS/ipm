/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_contract_Rules_initial_invariant(const ea_state_t *state)
{
	ea_contract_Mode_t mode = ea_contract_Mode_Ready;
	if (mode == ea_contract_Mode_Stopped)
		return Reject;
	return Pass;
}
