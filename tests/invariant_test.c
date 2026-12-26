/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "invariant.h"
#include "framework/test.h"

enum { Selector = 1, Target, Observer };

static unsigned calls;

static bool safe_selection(ipm_observation_t *view, const ipm_fact_t *fact) {
	calls++;
	if (fact->kind != Selector) return true;
	const ipm_fact_t *selected = ipm_observe(view, fact->links[0]);
	return selected != NULL && selected->kind == Target && selected->state == 1;
}

static void replaces_reads_after_a_successful_switch(void) {
	ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Selector, .links = {{2, 1}}},
		{.ref = {2, 1}, .kind = Target, .state = 1},
		{.ref = {3, 1}, .kind = Target, .state = 1},
	};
	ipm_certificates_t current = {0};
	Assert(ipm_certify(&current, facts, 3, safe_selection));
	Assert(current.dependencies[0] == 3);

	facts[0].links[0].id = 3;
	calls = 0;
	Assert(ipm_certify(&current, facts, 3, safe_selection));
	Assert(calls == 1 && current.dependencies[0] == 5);

	facts[1].state = 0;
	calls = 0;
	Assert(ipm_certify(&current, facts, 3, safe_selection));
	Assert(calls == 1);
	facts[2].state = 0;
	Assert(!ipm_certify(&current, facts, 3, safe_selection));
	Assert(current.facts[2].state == 1 && current.dependencies[0] == 5);
}

static void rejection_discards_all_candidate_reads(void) {
	ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Selector, .links = {{2, 1}}},
		{.ref = {2, 1}, .kind = Target, .state = 1},
		{.ref = {3, 1}, .kind = Target, .state = 1},
		{.ref = {4, 1}, .kind = Selector, .links = {{2, 1}}},
	};
	ipm_certificates_t current = {0};
	Assert(ipm_certify(&current, facts, 4, safe_selection));

	facts[0].links[0].id = 3;
	facts[3].links[0].id = 7;
	Assert(!ipm_certify(&current, facts, 4, safe_selection));
	Assert(current.dependencies[0] == 3 && current.facts[0].links[0].id == 2);

	facts[0].links[0].id = 2;
	facts[3].links[0].id = 3;
	facts[1].state = 0;
	Assert(!ipm_certify(&current, facts, 4, safe_selection));
}

static bool ordered(ipm_observation_t *view, const ipm_fact_t *fact) {
	calls++;
	if (fact->kind != Observer) return true;
	uint64_t count;
	if (ipm_count(view, Target, &count) != IpmLookupOk) return false;
	if (!count) return true;

	const ipm_fact_t *first = ipm_enumerate(view, Target, 0);
	if (!first || !first->state) return false;
	if (count == 1) return true;

	const ipm_fact_t *second = ipm_enumerate(view, Target, 1);
	return second && first->ref.id < second->ref.id;
}

static void tracks_membership_and_generation(void) {
	ipm_fact_t facts[] = {
		{.ref = {3, 1}, .kind = Observer},
		{.ref = {2, 1}, .kind = Target, .state = 1},
		{.ref = {1, 1}, .kind = Target, .state = 0},
	};
	ipm_certificates_t current = {0};
	Assert(ipm_certify(&current, facts, 1, ordered));
	Assert(ipm_certify(&current, facts, 2, ordered));
	Assert(!ipm_certify(&current, facts, 3, ordered));
	Assert(current.count == 2);

	facts[2].state = 1;
	Assert(ipm_certify(&current, facts, 3, ordered));
	const ipm_fact_t shuffled[] = {facts[1], facts[2], facts[0]};
	calls = 0;
	Assert(ipm_certify(&current, shuffled, 3, ordered));
	Assert(calls == 0 && current.facts[0].ref.id == 1);

	Assert(ipm_certify(&current, facts, 1, ordered));
	Assert(current.count == 1 && current.dependencies[1] == 0);
	facts[1].ref.generation++;
	facts[1].state = 0;
	Assert(!ipm_certify(&current, facts, 2, ordered));
	Assert(current.count == 1);
	facts[1].state = 1;
	Assert(ipm_certify(&current, facts, 2, ordered));
	facts[1].ref.generation++;
	calls = 0;
	Assert(ipm_certify(&current, facts, 2, ordered));
	Assert(calls == 2 && current.facts[0].ref.generation == 3);
}

/* EA-T25。集合が空になっても監視を続け、同じ位置の旧証票を使わない。 */
static void replaces_dynamic_units(void) {
	ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Observer},
		{.ref = {2, 1}, .kind = Target, .state = 1},
		{.ref = {3, 1}, .kind = Target, .state = 1},
	};
	ipm_certificates_t current = {0};
	Assert(ipm_certify(&current, facts, 3, ordered));
	Assert(current.dependencies[0] == 7);

	calls = 0;
	Assert(ipm_certify(&current, facts, 1, ordered));
	Assert(calls == 1 && current.dependencies[0] == 1);
	for (size_t i = 1; i < IpmInvariantCapacity; i++) {
		Assert(!current.dependencies[i] && !current.cost[i]);
		Assert(!current.facts[i].ref.id && !current.facts[i].ref.generation);
	}

	/* 同じ ID の次世代と、新しい ID の対象を同時に登録する。 */
	facts[1].ref.generation++;
	facts[2].ref.id = 4;
	calls = 0;
	Assert(ipm_certify(&current, facts, 3, ordered));
	Assert(calls == 3 && current.dependencies[0] == 7);
	Assert(current.facts[1].ref.generation == 2 && current.facts[2].ref.id == 4);

	/* 件数が同じでも、新たな先頭要素を検査する。失敗した候補は公開しない。 */
	facts[1].ref.id = 5;
	facts[2].state = 0;
	Assert(!ipm_certify(&current, facts, 3, ordered));
	Assert(current.facts[1].ref.id == 2 && current.dependencies[0] == 7);
	facts[2].state = 1;
	calls = 0;
	Assert(ipm_certify(&current, facts, 3, ordered));
	Assert(calls == 3 && current.facts[1].ref.id == 4 && current.facts[2].ref.id == 5);

	calls = 0;
	Assert(ipm_certify(&current, facts, 3, ordered));
	Assert(!calls);
}

static bool absent(ipm_observation_t *view, const ipm_fact_t *fact) {
	if (fact->kind != Observer) return true;
	return ipm_observe(view, fact->links[0]) == NULL;
}

static void distinguishes_absence_from_fault(void) {
	ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Observer, .links = {{2, 1}}},
		{.ref = {2, 1}, .kind = Target},
	};
	ipm_certificates_t current = {0};
	/* 不在を確かめる走査にも燃料が必要。記録不能なら NULL でも成功にしない。 */
	Assert(!ipm_certify_bounded(&current, facts, 1, absent, 4));
	Assert(!current.count && !current.rule);
	Assert(ipm_certify_bounded(&current, facts, 1, absent, 5));
	Assert(current.dependencies[0] == 1 && current.cost[0] == 5);
	Assert(!ipm_certify(&current, facts, 2, absent));
	Assert(current.count == 1 && current.dependencies[0] == 1 && current.cost[0] == 5);

	/* 同じ ID でも別世代は不在。参照先の世代が一致した時点で再検査する。 */
	facts[1].ref.generation = 2;
	Assert(ipm_certify(&current, facts, 2, absent));
	facts[1].ref.generation = 1;
	Assert(!ipm_certify(&current, facts, 2, absent));
	Assert(current.facts[1].ref.generation == 2);
	facts[0].links[0].id = 0;
	Assert(!ipm_certify(&current, facts, 1, absent));
	Assert(current.facts[0].links[0].id == 2);
	ipm_invalidate(&current);
	Assert(current.rule == NULL && current.count == 0);
	Assert(!ipm_certify(&current, facts, IpmInvariantCapacity + 1, absent));
}

static void compare_step(ipm_certificates_t *current, const ipm_fact_t *facts, size_t count) {
	ipm_certificates_t full = {0};
	const ipm_certificates_t before = *current;
	const bool expected = ipm_certify(&full, facts, count, safe_selection);
	const bool actual = ipm_certify(current, facts, count, safe_selection);
	Assert(actual == expected);

	const ipm_certificates_t *reference = expected ? &full : &before;
	Assert(current->count == reference->count && current->rule == reference->rule);
	for (size_t i = 0; i < IpmInvariantCapacity; i++) {
		Assert(current->dependencies[i] == reference->dependencies[i]);
		Assert(current->cost[i] == reference->cost[i]);
		Assert(current->facts[i].ref.id == reference->facts[i].ref.id);
		Assert(current->facts[i].ref.generation == reference->facts[i].ref.generation);
		Assert(current->facts[i].state == reference->facts[i].state);
		Assert(current->facts[i].kind == reference->facts[i].kind);
		Assert(current->facts[i].links[0].id == reference->facts[i].links[0].id);
		Assert(current->facts[i].links[0].generation == reference->facts[i].links[0].generation);
	}
}

static void decode_candidate(ipm_fact_t *facts, unsigned code) {
	facts[0] = (ipm_fact_t){
		.ref = {1, 1}, .kind = Selector,
		.links = {{2 + (code & 1u), 1 + ((code >> 1) & 1u)}}};
	facts[1] = (ipm_fact_t){
		.ref = {2, 1 + ((code >> 2) & 1u)}, .kind = Target, .state = (code >> 3) & 1u};
	facts[2] = (ipm_fact_t){
		.ref = {3, 1 + ((code >> 4) & 1u)}, .kind = Target, .state = (code >> 5) & 1u};
}

static void compares_every_pair_of_selection_states(void) {
	/* 各対象の有効性と世代、選択先とその世代の全組合せを比較する。 */
	for (unsigned pair = 0; pair < 64 * 64; pair++) {
		ipm_certificates_t current = {0};
		ipm_fact_t facts[3];
		decode_candidate(facts, pair >> 6);
		compare_step(&current, facts, 3);
		decode_candidate(facts, pair & 63u);
		compare_step(&current, facts, 3);
		compare_step(&current, facts, 2);
		compare_step(&current, facts, 3);
	}
}

static bool enumerate_targets(ipm_observation_t *view, const ipm_fact_t *fact) {
	calls++;
	if (fact->kind != Observer) return true;

	uint64_t count = 0;
	ipm_ea01_ref_t ref = {0};
	if (ipm_count(view, Target, &count) != IpmLookupOk || count != 2) return false;
	if (ipm_ref_at(view, Target, 0, &ref) != IpmLookupOk ||
	    ref.id != 256 || ref.generation != 7) return false;
	if (ipm_ref_at(view, Target, 1, &ref) != IpmLookupOk ||
	    ref.id != UINT64_MAX || ref.generation != 1) return false;
	return ipm_count(view, Selector, &count) == IpmLookupOk && count == 0;
}

static bool ignores_bad_position(ipm_observation_t *view, const ipm_fact_t *fact) {
	if (fact->kind != Observer) return true;

	ipm_ea01_ref_t ref = {1, 1};
	const ipm_lookup_status_t status = ipm_ref_at(view, Target, fact->state, &ref);
	if (!fact->state) return status == IpmLookupOk && ref.id == 2;

	Assert(status == IpmLookupOutOfRange && !ref.id && !ref.generation);
	return true;
}

static void rejects_ignored_position(void) {
	ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Observer},
		{.ref = {2, 1}, .kind = Target},
	};
	ipm_certificates_t current = {0};
	Assert(ipm_certify(&current, facts, 2, ignores_bad_position));
	Assert(current.dependencies[0] == 3);
	const uint32_t cost = current.cost[0];

	facts[0].state = 1;
	Assert(!ipm_certify(&current, facts, 2, ignores_bad_position));
	Assert(current.dependencies[0] == 3 && !current.facts[0].state && current.cost[0] == cost);
	facts[0].state = UINT64_MAX;
	Assert(!ipm_certify(&current, facts, 2, ignores_bad_position));
	Assert(current.dependencies[0] == 3 && !current.facts[0].state && current.cost[0] == cost);
}

static void checks_order_and_fuel(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Observer},
		{.ref = {256, 7}, .kind = Target},
		{.ref = {UINT64_MAX, 1}, .kind = Target},
	};
	const unsigned order[][3] = {
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	};
	/* 評価開始3回と、3件の走査4回。 */
	const uint32_t budget = 3 + 4 * (1 + 3 * 3);
	ipm_certificates_t cached = {0};
	Assert(ipm_certify_bounded(&cached, facts, 3, enumerate_targets, budget));

	for (size_t i = 0; i < 6; i++) {
		const unsigned *index = order[i];
		ipm_fact_t input[] = {facts[index[0]], facts[index[1]], facts[index[2]]};
		ipm_certificates_t full = {0};
		Assert(!ipm_certify_bounded(&full, input, 3, enumerate_targets, budget - 1));
		Assert(!full.count);
		Assert(ipm_certify_bounded(&full, input, 3, enumerate_targets, budget));
		Assert(full.dependencies[0] == 7 && full.cost[0] == budget - 2);

		calls = 0;
		Assert(!ipm_certify_bounded(&cached, input, 3, enumerate_targets, budget - 1));
		Assert(ipm_certify_bounded(&cached, input, 3, enumerate_targets, budget));
		Assert(calls == 0);
		for (size_t j = 0; j < 3; j++) {
			Assert(full.facts[j].ref.id == cached.facts[j].ref.id);
			Assert(full.dependencies[j] == cached.dependencies[j]);
			Assert(full.cost[j] == cached.cost[j]);
		}
	}
}

static bool ignores_limit(ipm_observation_t *view, const ipm_fact_t *fact) {
	uint64_t count = 1;
	Assert(ipm_count(view, fact->kind, &count) == IpmLookupLimitExceeded);
	Assert(count == 0);
	return true;
}

static void rejects_ignored_limit(void) {
	const ipm_fact_t fact = {.ref = {1, 1}, .kind = Observer};
	ipm_certificates_t current = {0};
	Assert(!ipm_certify_bounded(&current, &fact, 1, ignores_limit, 4));
	Assert(!current.count && !current.rule);
}

static void rechecks_core_without_reusing_or_replacing_proofs(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Selector, .links = {{2, 1}}},
		{.ref = {2, 1}, .kind = Target, .state = 1},
	};
	ipm_certificates_t current = {0};
	Assert(ipm_certify(&current, facts, 2, safe_selection));

	calls = 0;
	current.dependencies[0] = 0;
	current.cost[1] = 0;
	Assert(ipm_revalidate(&current, safe_selection));
	Assert(calls == 2 && !current.dependencies[0] && !current.cost[1]);

	current.facts[1].state = 0;
	Assert(!ipm_revalidate(&current, safe_selection));
	current.facts[1].state = 1;

	/* 不正な並びや規則の差し替えは、規則を呼び出す前に検出する。 */
	calls = 0;
	Assert(!ipm_revalidate(&current, enumerate_targets));
	current.facts[1].ref.id = 1;
	Assert(!ipm_revalidate(&current, safe_selection));
	current.facts[1] = facts[0];
	current.facts[0] = facts[1];
	Assert(!ipm_revalidate(&current, safe_selection));
	current.count = IpmInvariantCapacity + 1;
	Assert(!ipm_revalidate(&current, safe_selection));
	Assert(!calls);
}

static void compares_the_complete_boot_projection(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = Selector, .links = {{2, 1}}},
		{.ref = {2, 1}, .kind = Target, .state = 1},
	};
	ipm_certificates_t initial = {0};
	Assert(ipm_certify(&initial, facts, 2, safe_selection));

	ipm_certificates_t current = initial;
	current.dependencies[0] = 0;
	current.cost[1] = 0;
	calls = 0;
	Assert(ipm_same_projection(&current, &initial));

	current.facts[1].retiring = true;
	Assert(!ipm_same_projection(&current, &initial));
	current = initial;
	current.facts[1].exhausted = true;
	Assert(!ipm_same_projection(&current, &initial));
	current = initial;
	current.facts[0].links[2].generation++;
	Assert(!ipm_same_projection(&current, &initial));
	current = initial;
	current.facts[0].ref.generation++;
	Assert(!ipm_same_projection(&current, &initial));
	current = initial;
	current.facts[1].state++;
	Assert(!ipm_same_projection(&current, &initial));
	current = initial;
	current.facts[1].kind++;
	Assert(!ipm_same_projection(&current, &initial));

	current = initial;
	current.rule = enumerate_targets;
	Assert(!ipm_same_projection(&current, &initial));
	current = initial;
	current.count--;
	Assert(!ipm_same_projection(&current, &initial));
	current.count = IpmInvariantCapacity + 1;
	Assert(!ipm_same_projection(&current, &current));
	ipm_invalidate(&current);
	Assert(!ipm_same_projection(&current, &current));
	Assert(!calls);
}

int main(void) {
	RunTest(compares_the_complete_boot_projection);
	RunTest(rechecks_core_without_reusing_or_replacing_proofs);
	RunTest(replaces_reads_after_a_successful_switch);
	RunTest(rejection_discards_all_candidate_reads);
	RunTest(tracks_membership_and_generation);
	RunTest(replaces_dynamic_units);
	RunTest(distinguishes_absence_from_fault);
	RunTest(compares_every_pair_of_selection_states);
	RunTest(checks_order_and_fuel);
	RunTest(rejects_ignored_limit);
	RunTest(rejects_ignored_position);
	return ipm_test_end();
}
