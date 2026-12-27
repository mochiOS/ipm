/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ledger_Rules_layout_invariant(const ea_state_t *state)
{
	ea_ipm_MemoryResourceRef_t source;
	ea_ipm_MemoryResourceRef_t target;
	ea_ipm_ResourceAliasRef_t edge;
	ea_ipm_ResourceAlias_t span;
	if (ea_ipm_ResourceAlias_ref_at(state, NULL, NULL, 0u, &edge, &source, &target, &span) != Ok)
		return Error;

	ea_ipm_MemoryResource_t record;
	if (ea_ipm_MemoryResource_read(state, target, &record) != Ok)
		return Error;

	/* 二つ目の登録が先頭ページにかからず、全体が別名であることを確認する。 */
	if (span.source_offset < 4096u)
		return Reject;
	if (span.target_offset != 0u)
		return Reject;
	if (record.extent != span.length)
		return Reject;
	return Pass;
}
