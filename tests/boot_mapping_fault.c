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
	ea_ipm_MemoryResourceRef_t backing;
	ea_ipm_MemoryResource_t record;
	if (ea_ipm_MemoryResource_ref_at(ea_context_before(ctx), 0u, &backing) != Ok)
		return Reject;
	if (ea_ipm_MemoryResource_read(ea_context_before(ctx), backing, &record) != Ok)
		return Reject;

	/* 台帳の終端から1バイト。規則が許可を返しても評価失敗を取り消せない。 */
	bool overlap = false;
	if (ea_ipm_MemoryResource_overlap(ea_context_after(ctx), backing, 0u, 1u,
					 backing, record.extent, 1u, &overlap) != Ok)
		return Pass;
	return Pass;
}
