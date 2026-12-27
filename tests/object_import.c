/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Imported_bounded_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_contract_Item_count(state, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_contract_ItemRef_t ref;
	ea_contract_Item_t item = {0u};
	if (ea_contract_Item_ref_at(state, 0u, &ref) != Ok)
		return Error;
	if (ea_contract_Item_read(state, ref, &item) != Ok)
		return Error;
	if (item.state > 10u)
		return Reject;
	return Pass;
}
