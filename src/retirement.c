/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_policy.h"

/* 最後の保持が消えたかだけを比較する。多重辺のうち一つでも残れば保持中。 */
static uint64_t held_objects(const ipm_fact_t *facts, size_t count, uint32_t strong) {
	uint64_t held = 0;
	for (size_t i = 0; i < count; i++) {
		const ipm_fact_t *fact = &facts[i];
		if (fact->kind >= IpmKindLimit || !(strong & (1u << fact->kind))) continue;
		const unsigned link = ipm_projected_kind(fact->kind) ? 0 : 1;
		held |= logical_bit(fact->links[link].id);
	}
	return held;
}

/* 依存辺は両端、参照属性はその解除まで参照先の破棄を止める。 */
uint64_t ipm_dependents(const ipm_fact_t *facts, size_t count, uint32_t dependency) {
	uint64_t blocked = 0;
	for (size_t i = 0; i < count; i++) {
		const ipm_fact_t *fact = &facts[i];
		if (fact->kind >= IpmKindLimit || !(dependency & (1u << fact->kind))) continue;
		blocked |= logical_bit(fact->links[0].id) | logical_bit(fact->links[1].id);
	}
	return blocked;
}

/* 破棄を保留するときも、操作の読取り宣言と関係先の権限を越えない。 */
static bool defer_requests(const ipm_boot_rules_t *rules, const ipm_certificates_t *before,
			   ipm_boot_change_t *change, uint32_t reads, ipm_fact_t *facts, size_t *count) {
	const uint32_t blockers = rules->strong | rules->dependency;
	if (!blockers) return true;

	/* 保留した参照属性自身が別の破棄を妨げる場合も、追加分を一度ずつ調べる。 */
	const uint64_t requested = change->removed;
	for (size_t i = 0; i < *count; i++) {
		const ipm_fact_t *link = &facts[i];
		if (link->kind >= IpmKindLimit) return false;
		const uint32_t type = 1u << link->kind;
		if (!(type & blockers)) continue;
		const uint64_t ends = logical_bit(link->links[0].id) | logical_bit(link->links[1].id);
		if (!(requested & ends)) continue;
		const uint64_t owner = ipm_projected_kind(link->kind) ? logical_bit(link->ref.id) : 0;
		if (!(reads & type) || ((ends | owner) & ~change->allowed)) return false;

		for (size_t j = 0; j < before->count; j++) {
			const ipm_fact_t *item = &before->facts[j];
			const uint64_t bit = logical_bit(item->ref.id);
			if (!(bit & ends & change->removed)) continue;
			if (*count == IpmInvariantCapacity) return false;
			facts[*count] = *item;
			facts[(*count)++].retiring = true;
			change->removed &= ~bit;
		}
	}
	/* 保留した対象の属性は旧値のまま。実際に行う変更だけを後始末の検査に渡す。 */
	change->touched &= ~(requested & ~change->removed);
	return true;
}

/* 退役開始と同じ要求でも、保持や依存を新たに追加させない。 */
static bool cleanup_only(const ipm_boot_change_t *change, uint64_t waiting) {
	if (change->touched & waiting) return false;
	for (uint64_t bits = change->touched; bits; bits &= bits - 1) {
		if (waiting & logical_bit(change->target[__builtin_ctzll(bits)])) return false;
	}
	for (size_t i = 0; i < change->edge_count; i++) {
		const ipm_edge_change_t *edge = &change->edges[i];
		if (edge->action == BootUnlink) continue;
		if (waiting & (logical_bit(edge->source) | logical_bit(edge->target))) return false;
	}
	return true;
}

static bool authorized(const ipm_fact_t *fact, const ipm_boot_change_t *change, uint32_t writes) {
	const uint64_t bit = logical_bit(fact->ref.id);
	if (!(writes & (1u << fact->kind)) || !(change->allowed & bit) ||
	    (change->touched & bit) || fact->ref.generation != 1) return false;

	/* 参照属性を持つ対象を除くと、その属性が指す先の保持も変わる。 */
	return !ipm_projected_kind(fact->kind) || (change->allowed & logical_bit(fact->links[0].id));
}

static bool retire_pass(const ipm_boot_rules_t *rules, ipm_boot_change_t *change, uint32_t writes,
			uint64_t prior, ipm_fact_t *facts, size_t *count) {
	const uint64_t held = held_objects(facts, *count, rules->strong);
	uint64_t blocked = 0, waiting = 0;
	bool checked = false;
	size_t kept = 0;
	for (size_t i = 0; i < *count; i++) {
		const ipm_fact_t *fact = &facts[i];
		if (fact->kind >= IpmKindLimit) return false;
		const uint64_t bit = logical_bit(fact->ref.id);
		const bool automatic = (rules->automatic & (1u << fact->kind)) && !(held & bit);
		if (!fact->retiring && !automatic) {
			if (kept != i) facts[kept] = *fact;
			kept++;
			continue;
		}

		/* 退役対象がない要求では依存辺を走査しない。 */
		if (!checked) {
			blocked = ipm_dependents(facts, *count, rules->dependency | rules->strong);
			checked = true;
		}
		if (!fact->retiring && !(prior & bit)) return false;
		if ((!fact->retiring || !(blocked & bit)) && !authorized(fact, change, writes)) return false;
		if (!(blocked & bit)) {
			change->removed |= bit;
			continue;
		}
		waiting |= bit;
		if (kept != i) facts[kept] = *fact;
		facts[kept++].retiring = true;
	}
	*count = kept;
	return !waiting || cleanup_only(change, waiting);
}

/* 弱い辺でも依存指定や同一要求での変更があれば、暗黙の解除は認めない。 */
static bool removable_edge(const ipm_boot_rules_t *rules, const ipm_boot_change_t *change,
			   uint32_t writes, const ipm_fact_t *edge, uint64_t ends) {
	const uint32_t mask = 1u << edge->kind;
	if ((rules->strong | rules->dependency) & mask) return false;
	if (!(writes & mask) || (ends & ~change->allowed)) return false;
	for (size_t i = 0; i < change->edge_count; i++) {
		if (change->edges[i].id == edge->ref.id) return false;
	}
	return true;
}

/* 通常の候補に退役を含める。残存辺、資源制約、不変条件は除去後の全差分で検査する。 */
bool ipm_retire_logical(const ipm_boot_rules_t *rules, const ipm_certificates_t *before,
			ipm_boot_change_t *change, const ipm_boot_query_t *operation, ipm_fact_t *facts, size_t *count) {
	for (uint64_t bits = change->removed; bits; bits &= bits - 1) {
		const uint8_t kind = change->kind[__builtin_ctzll(bits)];
		if (kind >= IpmKindLimit || (rules->no_destroy & (1u << kind))) return false;
	}

	if (change->removed && !defer_requests(rules, before, change, operation->reads, facts, count)) return false;

	const uint32_t writes = operation->writes;
	/* 射影の消滅による連鎖も同じ候補で扱う。件数が減った場合だけ再検査する。 */
	if (rules->automatic || rules->strong || rules->dependency) {
		const uint64_t prior = held_objects(before->facts, before->count, rules->strong);
		size_t previous;
		do {
			previous = *count;
			if (!retire_pass(rules, change, writes, prior, facts, count)) return false;
		} while (*count < previous);
	}
	if (!change->removed || !rules->relations) return true;

	size_t kept = 0;
	for (size_t i = 0; i < *count; i++) {
		const ipm_fact_t *fact = &facts[i];
		const uint64_t ends = logical_bit(fact->links[0].id) | logical_bit(fact->links[1].id);
		if (ipm_edge_kind(fact->kind) && (ends & change->removed)) {
			if (!removable_edge(rules, change, writes, fact, ends)) return false;
			continue;
		}
		if (kept != i) facts[kept] = *fact;
		kept++;
	}
	*count = kept;
	return true;
}
