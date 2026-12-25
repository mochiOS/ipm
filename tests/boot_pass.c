/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_boot_Rules_secondary_invariant(const ea_state_t *state)
{
	return Pass;
}

ea_policy_result_t ea_boot_Rules_initial_invariant(const ea_state_t *state)
{
	uint32_t value = 7u;
	if (value * 3u != 21u) return Reject;
	return ea_boot_Rules_secondary_invariant(state);
}
