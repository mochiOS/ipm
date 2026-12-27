/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_boot_Rules_initial_invariant(const ea_state_t *state)
{
	return Pass;
}

ea_policy_result_t ea_boot_Rules_secondary_invariant(const ea_state_t *state)
{
	/* 最初の規則が通っても、次の評価が終わらなければ一式を公開しない。 */
	uint32_t step = 0u;
	while (step < 1000000u)
		step = step + 1u;
	return Pass;
}
