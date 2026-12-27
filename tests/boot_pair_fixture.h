/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_PAIR_FIXTURE_H
#define IPM_BOOT_PAIR_FIXTURE_H

#include "../src/boot_link.h"
#include "../src/boot_query.h"

static ipm_policy_result_t edit_pair(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
				     uint8_t x, uint8_t y) {
	static const uint8_t name[] = "::ipm::Ops::edit";
	const uint8_t args[] = {0x82, 0x18, x, 0x18, y};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1,
		.arguments = {args, sizeof(args)}};
	return ipm_boot_apply(rules, store, &request, logical_bit(32) | logical_bit(33));
}

/* 同じ操作で両方の値を指定し、一致と総量保存を個別に破る。 */
static bool pair_preserved(const ipm_boot_rules_t *rules) {
	const ipm_fact_t pair[] = {
		{.ref = {32, 1}, .kind = IpmLogical, .state = 50},
		{.ref = {33, 1}, .kind = IpmLogical, .state = 50}};
	ipm_certificates_t base = {0};
	if (!ipm_certify(&base, pair, 2, rules->initial.rule) ||
	    ipm_boot_check_candidate(rules, &base, &base) != IpmPolicyPass) return false;

	ipm_effect_store_t store = {.current = base, .issued = 3};
	if (edit_pair(rules, &store, 40, 60) != IpmPolicyReject ||
	    store.version || store.issued != 3 || !ipm_same_projection(&base, &store.current)) return false;
	if (edit_pair(rules, &store, 51, 51) != IpmPolicyReject ||
	    store.version || store.issued != 3 || !ipm_same_projection(&base, &store.current)) return false;

	/* 両条件を保つ同値の要求で、操作そのものが拒否されていないことを確認する。 */
	return edit_pair(rules, &store, 50, 50) == IpmPolicyPass &&
	       store.version == 1 && store.issued == 3 && ipm_same_projection(&base, &store.current);
}

#endif
