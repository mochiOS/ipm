/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/repair.h"
#include "framework/test.h"

static unsigned checks;
static unsigned close_limit;
static bool allowed;
static unsigned authorizations;
static unsigned evaluations;
static bool withdraw;
static ipm_policy_result_t injected;

static bool closed(void) {
	return checks++ < close_limit;
}

static bool authorized(const ipm_change_t *changes, size_t count) {
	authorizations++;
	return allowed && changes && count == 2;
}

static bool binary(const ipm_change_t *changes, size_t count) {
	return count == 2 && changes[0].after <= 1 && changes[1].after <= 1;
}

static bool monotone(const ipm_change_t *changes, size_t count) {
	return count == 2 && changes[0].after >= changes[0].before &&
	       changes[1].after >= changes[1].before;
}

static bool one_step(const ipm_change_t *changes, size_t count) {
	return count == 2 && ((changes[0].after != changes[0].before) !=
			      (changes[1].after != changes[1].before));
}

static ipm_policy_result_t first(const ipm_change_t *changes, size_t count) {
	evaluations++;
	if (withdraw) allowed = false;
	if (count != 2) return IpmPolicyError;
	return changes[0].after ? IpmPolicyPass : IpmPolicyReject;
}

static ipm_policy_result_t second(const ipm_change_t *changes, size_t count) {
	if (count != 2) return IpmPolicyError;
	return changes[1].after ? IpmPolicyPass : injected;
}

static void staged_repair(void) {
	uint64_t x = 0, y = 0;
	ipm_certificates_t cache = {.count = 2, .dependencies = {1, 2}};
	ipm_repair_unit_t rules[] = {{first, true}, {second, true}};
	const ipm_repair_t contract = {
		.resource = {.fields = {&x, &y}, .count = 2,
			     .invariant = binary, .constraint = monotone},
		.operation = one_step, .authorize = authorized, .closed = closed,
		.units = rules, .count = 2, .certificates = &cache,
	};
	const ipm_change_t step[] = {{0, 1}, {0, 0}};
	const ipm_change_t both[] = {{0, 1}, {0, 1}};
	const ipm_change_t undo[] = {{1, 0}, {0, 0}};
	const ipm_change_t finish[] = {{1, 1}, {0, 1}};

	injected = IpmPolicyReject;
	close_limit = 100;
	allowed = false;
	Assert(!ipm_repair_commit(&contract, step, 2));
	Assert(authorizations == 1 && !evaluations);

	/* 評価中の認可取消でも、部分反映や旧証票の破棄はしない。 */
	allowed = withdraw = true;
	authorizations = 0;
	Assert(!ipm_repair_commit(&contract, step, 2));
	Assert(authorizations == 2 && evaluations == 1);
	Assert(!x && !y && cache.count == 2);
	withdraw = false;
	allowed = true;
	Assert(!ipm_repair_commit(&contract, both, 2));
	rules[1].closed_only = false;
	Assert(!ipm_repair_commit(&contract, step, 2));
	rules[1].closed_only = true;

	for (injected = IpmPolicyError; injected <= IpmPolicyInvalid; injected++)
		Assert(!ipm_repair_commit(&contract, step, 2));
	injected = IpmPolicyReject;
	checks = 0;
	close_limit = 1;
	Assert(!ipm_repair_commit(&contract, step, 2));
	Assert(!ipm_repair_commit(&contract, step, 2));
	Assert(x == 0 && y == 0 && cache.count == 2);

	close_limit = 100;
	Assert(ipm_repair_commit(&contract, step, 2));
	Assert(x == 1 && y == 0 && !cache.count && !cache.dependencies[1]);
	Assert(!ipm_repair_commit(&contract, step, 2));
	Assert(!ipm_repair_commit(&contract, undo, 2));
	Assert(ipm_repair_commit(&contract, finish, 2));
	Assert(x == 1 && y == 1 && !cache.count);
}

int main(void) {
	RunTest(staged_repair);
	return ipm_test_end();
}
