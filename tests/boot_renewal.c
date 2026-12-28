/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

/* 試験の再登録は初代のサービス一件だけ。受信権限とは別の権限を要求する。 */
ea_policy_result_t ea_renewal_Rules_renewal_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;

	ea_renewal_FieldRef_t ref;
	ea_renewal_Field_t field = {0u};
	if (ea_renewal_Field_count(state, &count) != Ok)
		return Error;
	if (count != 4u)
		return Reject;

	/* サービス番号 */
	if (ea_renewal_Field_ref_at(state, 0u, &ref) != Ok)
		return Error;
	if (ea_renewal_Field_read(state, ref, &field) != Ok)
		return Error;
	if (field.state != 20u)
		return Reject;

	/* 解除した世代 */
	if (ea_renewal_Field_ref_at(state, 1u, &ref) != Ok)
		return Error;
	if (ea_renewal_Field_read(state, ref, &field) != Ok)
		return Error;
	if (field.state != 1u)
		return Reject;

	/* 申請者 */
	if (ea_renewal_Field_ref_at(state, 2u, &ref) != Ok)
		return Error;
	if (ea_renewal_Field_read(state, ref, &field) != Ok)
		return Error;
	if (field.state != 1u)
		return Reject;

	/* 再登録権限 */
	if (ea_renewal_Field_ref_at(state, 3u, &ref) != Ok)
		return Error;
	if (ea_renewal_Field_read(state, ref, &field) != Ok)
		return Error;
	if (field.state != 22u)
		return Reject;
	return Pass;
}
