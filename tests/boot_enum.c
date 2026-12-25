/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Options_valid_invariant(const ea_state_t *state)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Options_select_authorize(
	const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->choice == ea_ipm_Choice_Stop)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Options_select_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_ipm_Choice_t *out)
{
	*out = request->choice;
	return Pass;
}
