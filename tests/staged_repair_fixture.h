/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 通常サービスの状態と分けて、署名済みの二つの不変条件を実行する。 */
static unsigned failed_units(const ipm_boot_rules_t *rules, const ipm_certificates_t *state) {
	unsigned rejected = 0;
	for (size_t i = 0; i < rules->count; i++) {
		const ipm_policy_result_t result = ipm_boot_evaluate(rules->rules[i], InitialFuel, state);
		if (result == IpmPolicyReject) rejected++;
		else if (result != IpmPolicyPass) finish(80);
	}
	return rejected;
}

static void test_staged_repair(const ipm_boot_rules_t *rules) {
	ipm_fact_t facts[] = {
		{.ref = {32, 1}, .kind = IpmLogical},
		{.ref = {33, 1}, .kind = IpmLogical}};
	ipm_certificates_t before = {0}, next = {0}, rebuilt = rules->initial;
	if (!ipm_certify(&before, facts, 2, rules->initial.rule) || failed_units(rules, &before) != 2)
		finish(81);

	/* 最初の条件が偽でも、後続の評価障害や資源制約違反を見落とさない。 */
	facts[1].state = 8;
	if (!ipm_certify(&next, facts, 2, rules->initial.rule) ||
	    ipm_boot_check_repair(rules, &before, &next) != IpmPolicyError)
		finish(83);

	facts[1].state = 0;
	facts[0].state = 9;
	if (!ipm_certify(&next, facts, 2, rules->initial.rule) ||
	    ipm_boot_check_repair(rules, &before, &next) != IpmPolicyReject)
		finish(85);

	/* 一件目の修復は許可しても、残る偽の条件には再開用の証票を付けない。 */
	facts[0].state = 1;
	if (!ipm_certify(&next, facts, 2, rules->initial.rule) || failed_units(rules, &next) != 1 ||
	    ipm_boot_check_repair(rules, &before, &next) != IpmPolicyPass ||
	    ipm_boot_check_resume(rules, &next, &next) != IpmPolicyReject ||
	    ipm_boot_rebuild_repaired(rules, &next, &rebuilt) != IpmPolicyReject || rebuilt.rule || rebuilt.count)
		finish(82);

	/* 二件目を直した後にだけ、全件の証票を再構築できる。 */
	ipm_certificates_t repaired = {0};
	facts[1].state = 1;
	if (!ipm_certify(&repaired, facts, 2, rules->initial.rule) || failed_units(rules, &repaired) ||
	    ipm_boot_check_repair(rules, &next, &repaired) != IpmPolicyPass ||
	    ipm_boot_rebuild_repaired(rules, &repaired, &rebuilt) != IpmPolicyPass ||
	    !ipm_same_projection(&repaired, &rebuilt))
		finish(84);

	static const char message[] = "EA REPAIR: two failures, one failure, then full recertification\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
