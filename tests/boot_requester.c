/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_registered_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Principal_count(state, &count) != Ok)
		return Error;
	if (count != 2u)
		return Reject;
	return Pass;
}

/* 通番 1 で拒否、2 で評価上限を再現する。以降は有効な主体だけを許可する。 */
ea_policy_result_t ea_ipm_Rules_requester_constraint(const ea_context_t *ctx)
{
	const ea_request_key_t key = ea_context_request_key(ctx);
	if (key.serial == 1u)
		return Reject;
	if (key.serial == 2u)
		return PolicyLimitExceeded;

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
