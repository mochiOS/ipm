/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_policy.h"
#include "ea01_ref.h"

/* 参照元と異なる時点の状態を読む場合も、同じ世代の端点を探す。 */
uint64_t ipm_boot_endpoint(ipm_observation_t *view, uint64_t handle) {
	const ipm_fact_t *item = ipm_boot_source(view, handle);
	if (item && item->kind == IpmLogical && item->ref.generation == 1)
		return item->ref.id;

	const uint64_t first = 2 * IpmInvariantCapacity + 1;
	if (!view->change || handle < first || handle >= first + 64) return 0;
	const uint64_t id = LogicalFirst + handle - first;
	if (view->change->kind[id - LogicalFirst] != IpmLogical) return 0;
	return view->change->created & logical_bit(id) ? id : 0;
}

static bool permitted(const ipm_boot_change_t *change, uint64_t id) {
	return (change->allowed & logical_bit(id)) != 0;
}

static bool change_edge(uint8_t action, uint8_t kind, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	ipm_boot_change_t *change = view->change;
	if (!change || change->edge_count >= IpmInvariantCapacity * 2) return false;
	ipm_edge_change_t *edit = &change->edges[change->edge_count];
	edit->action = action;
	edit->kind = kind;
	if (action != BootUnlink) edit->state = stack[--*depth];

	if (action == BootLink) {
		const uint64_t target = ipm_boot_endpoint(view, stack[--*depth]);
		const uint64_t source = ipm_boot_endpoint(view, stack[--*depth]);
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
		for (size_t i = 0; i < change->edge_count; i++) {
			if (change->edges[i].id == edit->id) return false;
		}
	}

	stack[*depth - 1] = IpmLookupOk;
	if (action == BootLink) stack[(*depth)++] = 2 * IpmInvariantCapacity + 65 + change->edge_count;
	change->edge_count++;
	return true;
}

static uint64_t resolve_endpoint(ipm_observation_t *selected, ipm_ea01_ref_t ref) {
	const ipm_fact_t *item = ipm_observe(selected, ref);
	if (!item || item->kind != IpmLogical) return 0;
	return (uint64_t)(item - selected->candidate->facts) + 1;
}

static bool read_edge(uint8_t action, uint8_t kind, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	const uint64_t position = action == BootEdgeAt ? stack[--*depth] : 0;
	const uint64_t target = stack[--*depth];
	const uint64_t source = stack[--*depth];
	const uint64_t prior = stack[*depth - 1];
	const ipm_certificates_t *state = prior ? view->before : view->candidate;
	if (prior > 1 || !state || state->count > IpmInvariantCapacity) return false;

	ipm_observation_t selected = *view;
	selected.candidate = state;
	const ipm_fact_t *left = ipm_boot_source(view, source);
	const ipm_fact_t *right = ipm_boot_source(view, target);
	if (source && (!left || !resolve_endpoint(&selected, left->ref))) goto fail;
	if (target && (!right || !resolve_endpoint(&selected, right->ref))) goto fail;

	uint64_t count = 0;
	const ipm_fact_t *match = NULL;
	for (size_t i = 0; i < state->count; i++) {
		const ipm_fact_t *edge = &state->facts[i];
		if (edge->kind != kind || (left && !same_ref(left->ref, edge->links[0])) ||
		    (right && !same_ref(right->ref, edge->links[1]))) continue;
		if (count++ == position) match = edge;
	}

	stack[*depth - 1] = IpmLookupOk;
	if (action == BootEdgeCount) {
		stack[(*depth)++] = count;
	} else {
		if (!match) goto fail;
		const uint64_t a = resolve_endpoint(&selected, match->links[0]);
		const uint64_t b = resolve_endpoint(&selected, match->links[1]);
		if (!a || !b) goto fail;
		const uint64_t base = prior * IpmInvariantCapacity;
		stack[(*depth)++] = base + (uint64_t)(match - state->facts) + 1;
		stack[(*depth)++] = base + a;
		stack[(*depth)++] = base + b;
		stack[(*depth)++] = match->state;
	}

	view->remaining = selected.remaining;
	view->reads = selected.reads | ((UINT32_C(1) << state->count) - 1);
	return true;

fail:
	view->fault = selected.fault;
	return false;
}

bool ipm_boot_edge(const ipm_instruction_t *ins, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	/* 絞り込み結果の有無にかかわらず、全件走査の上限を先に差し引く。 */
	const uint32_t limit = 1 + 5 * IpmInvariantCapacity;
	if (view->remaining < limit) {
		view->fault = true;
		return false;
	}
	view->remaining -= limit;
	if (ins->arg >= BootLink) return change_edge(ins->arg, ins->source, view, stack, depth);
	return read_edge(ins->arg, ins->source, view, stack, depth);
}

/* 端点の削除は関連する辺の解除と同じ候補で行う。強い保持だけは循環も拒否する。 */
bool ipm_boot_graph(const ipm_certificates_t *candidate, uint32_t relations, uint32_t strong) {
	uint64_t objects = 0, endpoints = 0;
	for (size_t i = 0; i < candidate->count; i++) {
		const ipm_fact_t *item = &candidate->facts[i];
		if (item->kind == IpmLogical) {
			if (item->ref.generation != 1 || !logical_bit(item->ref.id)) return false;
			objects |= logical_bit(item->ref.id);
		}
		if (item->kind < IpmEdge) continue;
		if (item->kind >= IpmKindLimit || !(relations & (1u << item->kind))) return false;
		/* 射影の始点は参照属性の所有元に固定し、終点だけが Logical になる。 */
		if (ipm_projected_kind(item->kind)) {
			const uint64_t target = logical_bit(item->links[0].id);
			if (!logical_bit(item->ref.id) || item->ref.generation != 1 ||
			    !target || item->links[0].generation != 1 || item->exhausted ||
			    item->links[1].id || item->links[1].generation ||
			    item->links[2].id || item->links[2].generation) return false;
			endpoints |= target;
			continue;
		}
		if (item->ref.id < EdgeFirst || item->ref.generation != 1 || item->exhausted ||
		    item->links[2].id || item->links[2].generation) return false;
		const uint64_t from = logical_bit(item->links[0].id);
		const uint64_t to = logical_bit(item->links[1].id);
		if (!from || !to || item->links[0].generation != 1 || item->links[1].generation != 1)
			return false;
		endpoints |= from | to;
	}
	if (endpoints & ~objects) return false;
	if (!(strong & ((1u << IpmProjection) - 1))) return true;

	while (endpoints) {
		uint64_t retained = 0;
		for (size_t i = 0; i < candidate->count; i++) {
			const ipm_fact_t *edge = &candidate->facts[i];
			if (ipm_edge_kind(edge->kind) && (strong & (1u << edge->kind)) &&
			    (logical_bit(edge->links[0].id) & endpoints))
				retained |= logical_bit(edge->links[1].id);
		}
		if (retained == endpoints) return false;
		endpoints = retained;
	}
	return true;
}
