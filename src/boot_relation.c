/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_policy.h"
#include "ea01_ref.h"
#include "memory.h"

/* 参照元と異なる時点の状態を読む場合も、同じ世代の端点を探す。 */
static uint64_t endpoint(ipm_observation_t *view, uint64_t handle, uint8_t kind) {
	const ipm_fact_t *item = ipm_boot_source(view, handle);
	if (item && item->kind == kind && item->ref.generation == 1)
		return item->ref.id;

	const uint64_t first = 2 * IpmInvariantCapacity + 1;
	if (!view->change || handle < first || handle >= first + 64) return 0;
	const uint64_t id = LogicalFirst + handle - first;
	if (view->change->kind[id - LogicalFirst] != kind) return 0;
	return view->change->created & logical_bit(id) ? id : 0;
}

uint64_t ipm_boot_endpoint(ipm_observation_t *view, uint64_t handle) {
	return endpoint(view, handle, IpmLogical);
}

static bool permitted(const ipm_boot_change_t *change, uint64_t id) {
	return (change->allowed & logical_bit(id)) != 0;
}

static bool change_edge(const ipm_instruction_t *ins, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	const uint8_t action = ins->arg, kind = ins->source;
	const ipm_edge_types_t pair = ins->operand.endpoints;
	ipm_boot_change_t *change = view->change;
	if (!change || change->edge_count >= IpmInvariantCapacity * 2) return false;
	ipm_edge_change_t *edit = &change->edges[change->edge_count];
	edit->action = action;
	edit->kind = kind;
	if (action != BootUnlink) edit->state = stack[--*depth];

	if (action == BootLink) {
		const uint64_t target = endpoint(view, stack[--*depth], pair.target);
		const uint64_t source = endpoint(view, stack[--*depth], pair.source);
		if (!permitted(change, target) || !permitted(change, source) ||
		    change->issued > UINT64_MAX - EdgeFirst) return false;
		edit->id = EdgeFirst + change->issued++;
		edit->source = (uint8_t)source;
		edit->target = (uint8_t)target;
	} else {
		const ipm_fact_t *edge = ipm_boot_source(view, stack[--*depth]);
		if (!edge || edge->kind != kind || edge->ref.generation != 1 ||
		    !permitted(change, edge->links[0].id) || !permitted(change, edge->links[1].id))
			return false;
		edit->id = edge->ref.id;
		edit->source = (uint8_t)edge->links[0].id;
		edit->target = (uint8_t)edge->links[1].id;
		for (size_t i = 0; i < change->edge_count; i++) {
			if (change->edges[i].id == edit->id) return false;
		}
	}

	stack[*depth - 1] = IpmLookupOk;
	if (action == BootLink) stack[(*depth)++] = 2 * IpmInvariantCapacity + 65 + change->edge_count;
	change->edge_count++;
	return true;
}

static uint64_t resolve_endpoint(ipm_observation_t *selected, ipm_ea01_ref_t ref, uint8_t kind) {
	const ipm_fact_t *item = ipm_observe(selected, ref);
	if (!item || item->kind != kind) return 0;
	return (uint64_t)(item - selected->candidate->facts) + 1;
}

/* 絞り込みで同じビューの型・識別子・世代を照合した端点は再探索しない。 */
static uint64_t matched_endpoint(ipm_observation_t *view, ipm_ea01_ref_t ref, uint8_t kind, uint64_t known) {
	if (!known) return resolve_endpoint(view, ref, kind);
	return ipm_charge_scan(view) == IpmLookupOk ? known : 0;
}

/* 絞り込みがなければ、型の一致だけで列挙できる。 */
static const ipm_fact_t *edge_at(const ipm_certificates_t *state, uint8_t kind, uint64_t position) {
	uint64_t count = 0;
	for (size_t i = 0; i < state->count; i++) {
		const ipm_fact_t *edge = &state->facts[i];
		if (edge->kind == kind && count++ == position) return edge;
	}
	return NULL;
}

/* 片端だけを指定した場合は、走査前に照合する側を決める。 */
static uint64_t count_endpoint(const ipm_certificates_t *state, uint8_t kind,
			       unsigned side, ipm_ea01_ref_t ref) {
	uint64_t count = 0;
	for (size_t i = 0; i < state->count; i++) {
		const ipm_fact_t *edge = &state->facts[i];
		if (edge->kind == kind && same_ref(ref, edge->links[side])) count++;
	}
	return count;
}

static uint64_t edge_count(const ipm_certificates_t *state, uint8_t kind,
			   const ipm_fact_t *left, const ipm_fact_t *right) {
	uint64_t count = 0;
	if (!left && !right) {
		for (size_t i = 0; i < state->count; i++) count += state->facts[i].kind == kind;
		return count;
	}

	if (!left) return count_endpoint(state, kind, 1, right->ref);
	if (!right) return count_endpoint(state, kind, 0, left->ref);
	for (size_t i = 0; i < state->count; i++) {
		const ipm_fact_t *edge = &state->facts[i];
		if (edge->kind != kind || !same_ref(left->ref, edge->links[0])) continue;
		if (!same_ref(right->ref, edge->links[1])) continue;
		count++;
	}
	return count;
}

static const ipm_fact_t *filtered_edge(const ipm_certificates_t *state, uint8_t kind,
				       const ipm_fact_t *left, const ipm_fact_t *right, uint64_t position) {
	if (!left && !right) return edge_at(state, kind, position);

	uint64_t seen = 0;
	if (!left || !right) {
		const unsigned side = left ? 0 : 1;
		const ipm_ea01_ref_t ref = (left ? left : right)->ref;
		for (size_t i = 0; i < state->count; i++) {
			const ipm_fact_t *edge = &state->facts[i];
			if (edge->kind == kind && same_ref(ref, edge->links[side]) && seen++ == position) return edge;
		}
		return NULL;
	}

	for (size_t i = 0; i < state->count; i++) {
		const ipm_fact_t *edge = &state->facts[i];
		if (edge->kind != kind || !same_ref(left->ref, edge->links[0]) ||
		    !same_ref(right->ref, edge->links[1])) continue;
		if (seen++ == position) return edge;
	}
	return NULL;
}

static bool read_edge(const ipm_instruction_t *ins, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	const uint8_t action = ins->arg, kind = ins->source;
	const ipm_edge_types_t pair = ins->operand.endpoints;
	const uint64_t position = action == BootEdgeAt ? stack[--*depth] : 0;
	const uint64_t target = stack[--*depth];
	const uint64_t source = stack[--*depth];
	const uint64_t prior = stack[*depth - 1];
	const ipm_certificates_t *state = prior ? view->before : view->candidate;
	if (prior > 1 || !state || state->count > IpmInvariantCapacity) return false;

	ipm_observation_t selected = *view;
	selected.candidate = state;
	const ipm_fact_t *left = source ? ipm_boot_source(view, source) : NULL;
	const ipm_fact_t *right = target ? ipm_boot_source(view, target) : NULL;
	const uint64_t a = left ? resolve_endpoint(&selected, left->ref, pair.source) : 0;
	if (source && !a) goto fail;
	const uint64_t b = right ? resolve_endpoint(&selected, right->ref, pair.target) : 0;
	if (target && !b) goto fail;

	/* 列挙位置は集合全体に依存する。途中で見つかっても全件分の依存を残す。 */
	selected.reads |= (UINT32_C(1) << state->count) - 1;
	if (action == BootEdgeCount) {
		stack[*depth - 1] = IpmLookupOk;
		stack[(*depth)++] = edge_count(state, kind, left, right);
	} else {
		const ipm_fact_t *match = filtered_edge(state, kind, left, right, position);
		if (!match) {
			ipm_observation_fail(&selected, IpmLookupOutOfRange);
			goto fail;
		}

		const uint64_t from = matched_endpoint(&selected, match->links[0], pair.source, a);
		if (!from) goto fail;
		const uint64_t to = matched_endpoint(&selected, match->links[1], pair.target, b);
		if (!to) goto fail;

		stack[*depth - 1] = IpmLookupOk;
		const uint64_t base = prior * IpmInvariantCapacity;
		stack[(*depth)++] = base + (uint64_t)(match - state->facts) + 1;
		stack[(*depth)++] = base + from;
		stack[(*depth)++] = base + to;
		stack[(*depth)++] = match->state;
	}

	view->remaining = selected.remaining;
	view->reads = selected.reads;
	return true;

fail:
	view->remaining = selected.remaining;
	view->reads = selected.reads;
	ipm_observation_fail(view, selected.fault ? selected.fault : IpmLookupInvalid);
	return false;
}

bool ipm_boot_edge(const ipm_instruction_t *ins, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	if (view->fault) return false;

	/* 変更は既存の重複検査費。列挙は要素、型、両端の識別子と世代、位置の7単位。 */
	const bool mutation = ins->arg >= BootLink;
	const uint32_t limit = 1 + (mutation ? 5u : 7u) * IpmInvariantCapacity;
	if (view->remaining < limit) {
		ipm_observation_fail(view, IpmLookupLimitExceeded);
		return false;
	}
	view->remaining -= limit;
	if (mutation) return change_edge(ins, view, stack, depth);
	return read_edge(ins, view, stack, depth);
}

/* 同一候補に追加した端点も含め、ID から種別を直接照合する。 */
static bool matches(const uint8_t *kinds, ipm_ea01_ref_t ref, uint8_t kind) {
	return kind && logical_bit(ref.id) && ref.generation == 1 && kinds[ref.id - LogicalFirst] == kind;
}

/* 多重辺は候補内の位置で区別する。保持数と索引は同じ候補の検査中だけ使う。 */
enum { ObjectSlots = LogicalLast - LogicalFirst + 1 };
_Static_assert(IpmInvariantCapacity <= 16, "outgoing edge mask");

struct retention {
	uint16_t outgoing[ObjectSlots];
	uint8_t incoming[ObjectSlots];
	uint8_t target[IpmInvariantCapacity];
	uint64_t roots;
};

static bool retain(struct retention *graph, size_t index, uint64_t from, uint64_t to) {
	const unsigned source = (unsigned)(from - LogicalFirst);
	const unsigned target = (unsigned)(to - LogicalFirst);
	if (graph->incoming[target] >= IpmInvariantCapacity) return false;
	graph->incoming[target]++;
	graph->outgoing[source] |= (uint16_t)(1u << index);
	graph->target[index] = (uint8_t)target;
	graph->roots &= ~logical_bit(to);
	return true;
}

/* 入次数が0の頂点から順に取り除く。残った頂点があれば強い保持の循環がある。 */
static bool acyclic(struct retention *graph, uint64_t nodes) {
	while (graph->roots) {
		const unsigned source = (unsigned)__builtin_ctzll(graph->roots);
		graph->roots &= graph->roots - 1;
		nodes &= ~(UINT64_C(1) << source);
		for (unsigned bits = graph->outgoing[source]; bits; bits &= bits - 1) {
			const unsigned target = graph->target[__builtin_ctz(bits)];
			if (!graph->incoming[target]) return false;
			if (!--graph->incoming[target]) graph->roots |= UINT64_C(1) << target;
		}
	}
	return !nodes;
}

/* 識別子順に一度だけ進め、読取り専用の原本との追加・削除・差替えを検出する。 */
static const ipm_fact_t *next_external(const ipm_certificates_t *initial, size_t *cursor) {
	while (*cursor < initial->count) {
		const ipm_fact_t *fact = &initial->facts[(*cursor)++];
		if (ipm_external_kind(fact->kind)) return fact;
	}
	return NULL;
}

/* 参照属性と独立した辺を同じグラフで検査し、強い保持だけの循環を拒否する。 */
bool ipm_boot_graph(const ipm_certificates_t *candidate, const ipm_boot_rules_t *rules) {
	uint8_t kinds[ObjectSlots] = {0};
	uint64_t nodes = 0, requires_holder = 0, waiting = 0, automatic_wait = 0;
	if (candidate->count > IpmInvariantCapacity) return false;
	if (rules->external_count > IpmKindLimit - IpmExternal || rules->initial.count > IpmInvariantCapacity)
		return false;
	size_t cursor = 0;
	for (size_t i = 0; i < candidate->count; i++) {
		const ipm_fact_t *item = &candidate->facts[i];
		/* CREATE の管理原本は起動時に固定する。公開型のビット集合には含めない。 */
		if (item->kind == IpmMemoryRoot) {
			if (item->state != IpmActive || item->retiring || item->exhausted ||
			    !valid_ref(item->links[0]) || item->links[1].id || item->links[2].id) return false;
			continue;
		}
		if (item->kind == IpmExecutionContext) {
			if (item->ref.id != InitialThread || !valid_ref(item->ref) ||
			    item->state < ThreadRunning || item->state > ThreadStopped ||
			    item->retiring || item->exhausted || !valid_ref(item->links[0]) ||
			    !valid_ref(item->links[1]) || !valid_ref(item->links[2])) return false;
			continue;
		}
		if (item->kind >= IpmKindLimit) return false;
		if (ipm_external_kind(item->kind)) {
			if (item->kind - IpmExternal >= rules->external_count || !ipm_external_fact(item)) return false;
			const ipm_fact_t *original = next_external(&rules->initial, &cursor);
			if (!original || original->kind != item->kind || original->ref.id != item->ref.id ||
			    original->state != item->state) return false;
			continue;
		}
		if (item->retiring && item->kind != IpmLogical && !ipm_projected_kind(item->kind)) return false;
		if (item->retiring && (rules->no_destroy & ~rules->automatic & (1u << item->kind))) return false;
		if (item->kind >= IpmEdge && !(rules->relations & (1u << item->kind))) return false;
		if (item->kind != IpmLogical && !ipm_projected_kind(item->kind)) continue;
		const uint64_t bit = logical_bit(item->ref.id);
		if (!bit || (bit & nodes) || item->ref.generation != 1) return false;
		kinds[item->ref.id - LogicalFirst] = (uint8_t)item->kind;
		nodes |= bit;
		if (item->retiring) {
			waiting |= bit;
			if (rules->no_destroy & (1u << item->kind)) automatic_wait |= bit;
		} else if (rules->automatic & (1u << item->kind)) requires_holder |= bit;
	}

	if (rules->external_count && next_external(&rules->initial, &cursor)) return false;

	/* 未宣言の辺と参照属性は上で拒否済み。保持元も破棄を保留する依存先も存在しない。 */
	if (!rules->relations) return !requires_holder && !waiting;

	struct retention graph = {.roots = nodes};
	for (size_t i = 0; i < candidate->count; i++) {
		const ipm_fact_t *item = &candidate->facts[i];
		if (item->kind == IpmExecutionContext || item->kind == IpmMemoryRoot ||
		    item->kind < IpmEdge || ipm_external_kind(item->kind)) continue;
		if (item->exhausted || item->links[2].id || item->links[2].generation) return false;
		const bool strong = (rules->strong & (1u << item->kind)) != 0;
		if (ipm_projected_kind(item->kind)) {
			if (!matches(kinds, item->links[0], IpmLogical) ||
			    item->links[1].id || item->links[1].generation) return false;
			if (strong && !retain(&graph, i, item->ref.id, item->links[0].id)) return false;
			continue;
		}

		const ipm_edge_types_t pair = rules->endpoints[item->kind - IpmEdge];
		if (item->ref.id < EdgeFirst || item->ref.generation != 1 ||
		    !matches(kinds, item->links[0], pair.source) ||
		    !matches(kinds, item->links[1], pair.target)) return false;
		if (strong && !retain(&graph, i, item->links[0].id, item->links[1].id)) return false;
	}

	/* 自動退役だけの型は、最後の保持を外すまで退役できない。 */
	if (automatic_wait & ~graph.roots) return false;
	if (waiting && (waiting & ~ipm_dependents(candidate->facts, candidate->count, rules->dependency | rules->strong)))
		return false;
	if (graph.roots & requires_holder) return false;
	return graph.roots == nodes || acyclic(&graph, nodes);
}
