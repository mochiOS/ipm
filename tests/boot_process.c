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
	if (count < 2u || count > 3u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Rules_launch_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Principal_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count < 2u || count > 3u)
		return Reject;
	uint64_t after = 0u;
	if (ea_ipm_Principal_count(ea_context_after(ctx), &after) != Ok)
		return Error;
	if (after == 3u)
		return Pass;
	if (count != 3u || after != 2u)
		return Reject;

	/* 登録順の最後に追加した子が終了を要求された場合だけ、二主体に戻せる。 */
	ea_ipm_PrincipalRef_t child;
	ea_ipm_Principal_t principal = {0u};
	if (ea_ipm_Principal_ref_at(ea_context_before(ctx), 2u, &child) != Ok)
		return Error;
	if (ea_ipm_Principal_read(ea_context_before(ctx), child, &principal) != Ok)
		return Error;
	if (principal.state != 2u)
		return Reject;
	return Pass;
}
