/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "observation.h"
#include "ea01_ref.h"

#if IpmInvariantCapacity > 32
#error "The dependency mask must cover every fact"
#endif

static const ipm_fact_t *observe_at(ipm_observation_t *view, size_t index) {
	view->reads |= UINT32_C(1) << index;
	return &view->candidate->facts[index];
}

/* 参照照合は要素と識別子・世代、列挙は要素と型・位置の比較を課金する。
 * 索引や途中終了の有無によらず、同じ集合を走査したときの上限を使う。 */
static bool charge_scan(ipm_observation_t *view) {
	uint32_t cost = 1u + 3u * (uint32_t)view->candidate->count;
	if (view->fault || view->remaining < cost) {
		view->fault = true;
		return false;
	}
	view->remaining -= cost;
	return true;
}

const ipm_fact_t *ipm_observe(ipm_observation_t *view, ipm_ea01_ref_t ref) {
	if (!valid_ref(ref) || !charge_scan(view)) {
		view->fault = true;
		return NULL;
	}
	for (size_t i = 0; i < view->candidate->count; i++) {
		if (same_ref(view->candidate->facts[i].ref, ref)) return observe_at(view, i);
	}
	return NULL;
}

static ipm_lookup_status_t begin_scan(ipm_observation_t *view, uint64_t kind, const void *out) {
	if (!out || !kind) {
		view->fault = true;
		return IpmLookupInvalid;
	}
	return charge_scan(view) ? IpmLookupOk : IpmLookupLimitExceeded;
}

ipm_lookup_status_t ipm_count(ipm_observation_t *view, uint64_t kind, uint64_t *count) {
	if (count) *count = 0;
	ipm_lookup_status_t status = begin_scan(view, kind, count);
	if (status != IpmLookupOk) return status;

	for (size_t i = 0; i < view->candidate->count; i++) {
		if (view->candidate->facts[i].kind == kind) (*count)++;
	}
	return IpmLookupOk;
}

static ipm_lookup_status_t lookup(ipm_observation_t *view, uint64_t kind, uint64_t position,
				  const ipm_fact_t **out) {
	ipm_lookup_status_t status = begin_scan(view, kind, out);
	if (status != IpmLookupOk) return status;

	for (size_t i = 0; i < view->candidate->count; i++) {
		if (view->candidate->facts[i].kind != kind) continue;
		if (position-- != 0) continue;
		*out = observe_at(view, i);
		return IpmLookupOk;
	}
	return IpmLookupOutOfRange;
}

ipm_lookup_status_t ipm_ref_at(ipm_observation_t *view, uint64_t kind, uint64_t position,
			      ipm_ea01_ref_t *ref) {
	if (!ref) {
		view->fault = true;
		return IpmLookupInvalid;
	}

	const ipm_fact_t *fact = NULL;
	ipm_lookup_status_t status = lookup(view, kind, position, &fact);
	*ref = fact ? fact->ref : (ipm_ea01_ref_t){0};
	return status;
}

const ipm_fact_t *ipm_enumerate(ipm_observation_t *view, uint64_t kind, size_t position) {
	const ipm_fact_t *fact = NULL;
	lookup(view, kind, position, &fact);
	return fact;
}

static bool insert(ipm_certificates_t *candidate, const ipm_fact_t *fact) {
	if (!valid_ref(fact->ref) || fact->kind == 0) return false;

	size_t at = candidate->count;
	while (at > 0 && candidate->facts[at - 1].ref.id > fact->ref.id) {
		candidate->facts[at] = candidate->facts[at - 1];
		at--;
	}
	if (at > 0 && candidate->facts[at - 1].ref.id == fact->ref.id) return false;
	candidate->facts[at] = *fact;
	candidate->count++;
	return true;
}

static bool same_values(const ipm_fact_t *a, const ipm_fact_t *b) {
	if (a->state != b->state || a->exhausted != b->exhausted) return false;
	for (size_t i = 0; i < 3; i++) {
		if (!same_ref(a->links[i], b->links[i])) return false;
	}
	return true;
}

/* 不在の観測と列挙位置も対象集合に依存する。集合変更時は全件を再評価する。 */
static uint32_t changed(const ipm_certificates_t *current, const ipm_certificates_t *next) {
	if (current->rule != next->rule || current->count != next->count) return UINT32_MAX;

	uint32_t mask = 0;
	for (size_t i = 0; i < next->count; i++) {
		const ipm_fact_t *a = &current->facts[i];
		const ipm_fact_t *b = &next->facts[i];
		if (!same_ref(a->ref, b->ref) || a->kind != b->kind) return UINT32_MAX;
		if (!same_values(a, b)) mask |= UINT32_C(1) << i;
	}
	return mask;
}

static bool check_unit(ipm_certificates_t *next, size_t index, uint32_t *fuel) {
	if (!*fuel) return false;
	ipm_observation_t view = {.candidate = next, .remaining = *fuel - 1};
	const ipm_fact_t *subject = observe_at(&view, index);
	if (!next->rule(&view, subject) || view.fault) return false;
	next->dependencies[index] = view.reads;
	next->cost[index] = *fuel - view.remaining;
	*fuel = view.remaining;
	return true;
}

bool ipm_certify(ipm_certificates_t *current, const ipm_fact_t *facts, size_t count,
		 ipm_invariant_t rule) {
	return ipm_certify_bounded(current, facts, count, rule, 1000000u);
}

bool ipm_certify_bounded(ipm_certificates_t *current, const ipm_fact_t *facts, size_t count,
			 ipm_invariant_t rule, uint32_t fuel) {
	if (current == NULL || rule == NULL || (facts == NULL && count != 0) ||
	    count > IpmInvariantCapacity)
		return false;

	ipm_certificates_t next = {.rule = rule};
	for (size_t i = 0; i < count; i++) {
		if (!insert(&next, &facts[i])) return false;
	}

	const uint32_t changes = changed(current, &next);
	for (size_t i = 0; i < count; i++) {
		const uint32_t reads = current->dependencies[i];
		if (reads != 0 && (reads & changes) == 0) {
			/* 再利用時も同じ規則の全件評価と同額を差し引く。 */
			const uint32_t cost = current->cost[i];
			if (!cost || cost > fuel) return false;
			fuel -= cost;
			next.cost[i] = cost;
			next.dependencies[i] = reads;
			continue;
		}
		if (!check_unit(&next, i, &fuel)) return false;
	}

	*current = next;
	return true;
}

void ipm_invalidate(ipm_certificates_t *current) {
	*current = (ipm_certificates_t){0};
}
