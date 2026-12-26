/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "transition.h"
#include "repair.h"

static bool unique_field(const ipm_transition_t *resource, size_t index) {
	if (resource->fields[index] == NULL) return false;
	for (size_t i = 0; i < index; i++) {
		if (resource->fields[i] == resource->fields[index]) return false;
	}
	return true;
}

static bool prepare(const ipm_transition_t *resource, const ipm_change_t *changes,
		    size_t count, ipm_change_t *candidate) {
	if (resource == NULL || changes == NULL || count == 0 ||
	    count > IpmTransitionCapacity || count != resource->count ||
	    resource->constraint == NULL)
		return false;

	for (size_t i = 0; i < count; i++) {
		if (!unique_field(resource, i)) return false;
		candidate[i] = changes[i];
		if (*resource->fields[i] != candidate[i].before) return false;
	}

	return true;
}

static void apply(const ipm_transition_t *resource, const ipm_change_t *candidate) {
	for (size_t i = 0; i < resource->count; i++)
		*resource->fields[i] = candidate[i].after;
}

bool ipm_transition_commit(const ipm_transition_t *resource, const ipm_change_t *changes,
			   size_t count, ipm_constraint_t operation) {
	ipm_change_t candidate[IpmTransitionCapacity];
	if (!prepare(resource, changes, count, candidate) ||
	    resource->invariant == NULL || operation == NULL)
		return false;

	/* 新状態が単独で妥当でも、旧状態からの変更が許されるとは限らない。 */
	if (!resource->invariant(candidate, count) || !resource->constraint(candidate, count) ||
	    !operation(candidate, count))
		return false;

	apply(resource, candidate);
	return true;
}

/* 通常の不変条件は常に必須。閉鎖範囲だけに属する追加規則のみ偽を許す。 */
static bool check_repair_units(const ipm_repair_t *contract, const ipm_change_t *candidate) {
	for (size_t i = 0; i < contract->count; i++) {
		const ipm_repair_unit_t *unit = &contract->units[i];
		if (!unit->evaluate) return false;

		const ipm_policy_result_t result = unit->evaluate(candidate, contract->resource.count);
		if (result == IpmPolicyPass) continue;
		if (result != IpmPolicyReject || !unit->closed_only) return false;
	}
	return true;
}

bool ipm_repair_commit(const ipm_repair_t *contract, const ipm_change_t *changes, size_t count) {
	if (!contract || !contract->certificates || !contract->closed || !contract->authorize ||
	    !contract->operation || !contract->units || !contract->count ||
	    contract->count > IpmInvariantCapacity)
		return false;

	ipm_change_t candidate[IpmTransitionCapacity];
	const ipm_transition_t *resource = &contract->resource;
	if (!contract->closed() || !prepare(resource, changes, count, candidate) ||
	    !resource->invariant || !contract->authorize(candidate, count))
		return false;

	if (!resource->invariant(candidate, count) ||
	    !resource->constraint(candidate, count) || !contract->operation(candidate, count) ||
	    !check_repair_units(contract, candidate))
		return false;

	/* 認可と閉鎖を確定直前に確認する。再開のための証票は別途作り直す。 */
	if (!contract->authorize(candidate, count) || !contract->closed()) return false;
	ipm_invalidate(contract->certificates);
	apply(resource, candidate);
	return true;
}
