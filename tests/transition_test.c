/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/transition.h"
#include "framework/test.h"

static bool valid_seal(const ipm_change_t *changes, size_t count) {
	return count == 1 && changes[0].after <= 1;
}

static bool permanent_seal(const ipm_change_t *changes, size_t count) {
	return count == 1 && changes[0].after >= changes[0].before;
}

static bool edit(const ipm_change_t *changes, size_t count) {
	return count == 1 && changes[0].after != changes[0].before;
}

static bool maintenance(const ipm_change_t *changes, size_t count) {
	return count == 1 && changes[0].after == 0;
}

static void sealed_state_cannot_reopen(void) {
	uint64_t sealed = 0;
	const ipm_transition_t document = {
		.fields = {&sealed}, .count = 1,
		.invariant = valid_seal, .constraint = permanent_seal};
	const ipm_change_t seal = {0, 1};
	const ipm_change_t reopen = {1, 0};

	Assert(!ipm_transition_commit(&document, &seal, 1, maintenance));
	Assert(sealed == 0);
	Assert(ipm_transition_commit(&document, &seal, 1, edit));
	Assert(valid_seal(&reopen, 1));
	Assert(!ipm_transition_commit(&document, &reopen, 1, edit));
	Assert(!ipm_transition_commit(&document, &reopen, 1, maintenance));
	Assert(!ipm_transition_commit(&document, &seal, 1, edit));
	Assert(sealed == 1);
}

static bool equal_values(const ipm_change_t *changes, size_t count) {
	return count == 2 && changes[0].after == changes[1].after;
}

static bool conserved_sum(const ipm_change_t *changes, size_t count) {
	return count == 2 && changes[0].after <= 100 &&
	       changes[1].after == 100 - changes[0].after;
}

static bool update_pair(const ipm_change_t *changes, size_t count) {
	return count == 2 && changes[0].after <= 100 && changes[1].after <= 100;
}

static void validates_all_constraints_before_writing(void) {
	uint64_t x = 50, y = 50;
	const ipm_transition_t pair = {
		.fields = {&x, &y}, .count = 2,
		.invariant = equal_values, .constraint = conserved_sum};
	const ipm_change_t unequal[] = {{50, 40}, {50, 60}};
	const ipm_change_t excess[] = {{50, 51}, {50, 51}};
	const ipm_change_t stale[] = {{50, 50}, {49, 50}};

	Assert(!ipm_transition_commit(&pair, unequal, 2, update_pair));
	Assert(!ipm_transition_commit(&pair, excess, 2, update_pair));
	Assert(!ipm_transition_commit(&pair, stale, 2, update_pair));
	Assert(x == 50 && y == 50);
}

static void rejects_missing_rules_and_aliased_fields(void) {
	uint64_t value = 49;
	ipm_transition_t resource = {
		.fields = {&value, &value}, .count = 2,
		.invariant = equal_values, .constraint = conserved_sum};
	const ipm_change_t updates[] = {{49, 50}, {49, 50}};

	Assert(!ipm_transition_commit(&resource, updates, 2, update_pair));
	Assert(!ipm_transition_commit(&resource, updates, 1, edit));
	resource.count = IpmTransitionCapacity + 1;
	Assert(!ipm_transition_commit(&resource, updates, resource.count, edit));

	resource.count = 1;
	resource.constraint = NULL;
	Assert(!ipm_transition_commit(&resource, updates, 1, edit));
	Assert(value == 49);
}

int main(void) {
	RunTest(sealed_state_cannot_reopen);
	RunTest(validates_all_constraints_before_writing);
	RunTest(rejects_missing_rules_and_aliased_fields);
	return ipm_test_end();
}
