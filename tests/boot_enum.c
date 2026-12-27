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

ea_policy_result_t ea_ipm_Options_reverse_authorize(
	const ea_context_t *ctx, const ea_ipm_Report_t *request)
{
	const ea_request_key_t key = ea_context_request_key(ctx);
	if (key.serial != 7u)
		return Reject;

	const ea_object_ref_t subject = ea_context_subject(ctx);
	ea_ipm_PrincipalRef_t ref;
	if (ea_ipm_Principal_ref_check(ea_context_before(ctx), subject, &ref) != Ok)
		return Error;

	ea_ipm_Principal_t principal = {0u};
	if (ea_ipm_Principal_read(ea_context_before(ctx), ref, &principal) != Ok)
		return Error;
	if (principal.state != 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Options_reverse_query(
	const ea_context_t *ctx, const ea_ipm_Report_t *request, ea_ipm_Report_t *out)
{
	out->grid[0][1].enabled = request->grid[0][0].enabled;
	out->grid[0][0].choice = request->grid[0][1].choice;
	out->grid[0][1].choice = request->grid[0][0].choice;
	out->grid[0][0].enabled = request->grid[0][1].enabled;
	return Pass;
}
