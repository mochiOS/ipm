/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Rules_registered_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_MemoryRegion_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Rules_mapping_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_ResourceAlias_count(ea_context_before(ctx), NULL, NULL, &count) != Ok)
		return Reject;
	if (count != 1u)
		return Reject;

	/* 最後の有効な位置の次を指定する。規則の戻り値で範囲外を取り消せない。 */
	ea_ipm_ResourceAliasRef_t edge;
	ea_ipm_MemoryResourceRef_t source;
	ea_ipm_MemoryResourceRef_t target;
	ea_ipm_ResourceAlias_t span;
	if (ea_ipm_ResourceAlias_ref_at(ea_context_before(ctx), NULL, NULL, count,
				      &edge, &source, &target, &span) != Ok)
		return Pass;
	return Pass;
}
