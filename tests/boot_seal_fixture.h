/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_SEAL_FIXTURE_H
#define IPM_BOOT_SEAL_FIXTURE_H

#include "../src/boot_link.h"
#include "../src/boot_query.h"

static const char maintenance_operation[] = "::maintenance::Ops::restore";

static ipm_policy_result_t set_seal(const ipm_boot_rules_t *program, ipm_effect_store_t *store,
				    const char *name, uint8_t value) {
	size_t length = 0;
	while (name[length]) length++;
	uint8_t args[] = {0x81, value};
	const ipm_ea01_submit_t request = {
		.operation = {(const uint8_t *)name, length}, .version = 1,
		.arguments = {args, sizeof(args)}};
	return ipm_boot_apply(program, store, &request, logical_bit(32));
}

/* 実際の初期状態を変更せず、同じ不変条件で文書を検査する。 */
static bool seal_preserved(const ipm_boot_rules_t *program, const char *name) {
	const ipm_fact_t document = {.ref = {32, 1}, .kind = IpmLogical, .state = 0};
	ipm_certificates_t open = {0};
	if (!ipm_certify(&open, &document, 1, program->initial.rule) ||
	    ipm_boot_recheck(program, &open) != IpmPolicyPass) return false;

	ipm_effect_store_t store = {.current = open, .issued = 1};
	if (set_seal(program, &store, name, 1) != IpmPolicyPass ||
	    store.version != 1 || store.current.facts[0].state != 1) return false;

	if (ipm_boot_recheck(program, &store.current) != IpmPolicyPass ||
	    ipm_boot_check_candidate(program, &store.current, &open) != IpmPolicyReject ||
	    set_seal(program, &store, name, 0) != IpmPolicyReject) return false;

	const ipm_fact_t *fact = &store.current.facts[0];
	return store.version == 1 && store.current.count == 1 && fact->state == 1 &&
	       fact->ref.id == 32 && fact->ref.generation == 1 && store.issued == 1;
}

#endif
