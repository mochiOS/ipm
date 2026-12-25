/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_query.h"
#include "clock_page.h"

static const ipm_edge_change_t *edge_change(const ipm_boot_change_t *change, uint64_t id) {
	for (size_t i = 0; i < change->edge_count; i++) {
		if (change->edges[i].id == id) return &change->edges[i];
	}
	return NULL;
}

static ipm_policy_result_t propose(const ipm_effect_store_t *store, const ipm_boot_change_t *change,
				   ipm_certificates_t *candidate) {
	const ipm_certificates_t *before = &store->current;
	ipm_fact_t facts[IpmInvariantCapacity];
	size_t count = 0;
	for (size_t i = 0; i < before->count; i++) {
		ipm_fact_t fact = before->facts[i];
		if (ipm_edge_kind(fact.kind)) {
			const ipm_edge_change_t *edit = edge_change(change, fact.ref.id);
			if (edit && edit->action == BootUnlink) continue;
			if (edit) fact.state = edit->state;
		}
		const uint64_t bit = logical_bit(fact.ref.id);
		if (change->touched & bit) {
			const size_t slot = fact.ref.id - LogicalFirst;
			if (fact.kind != change->kind[slot] || fact.ref.generation != 1) return IpmPolicyReject;
			if (change->removed & bit) continue;
			fact.state = change->state[slot];
			if (ipm_projected_kind(fact.kind)) fact.links[0].id = change->target[slot];
		}
		facts[count++] = fact;
	}

	for (uint64_t pending = change->created; pending; pending &= pending - 1) {
		if (count == IpmInvariantCapacity) return IpmPolicyLimit;
		const unsigned slot = (unsigned)__builtin_ctzll(pending);
		facts[count++] = (ipm_fact_t){
			.ref = {LogicalFirst + slot, 1}, .kind = change->kind[slot], .state = change->state[slot],
			.links = {{change->target[slot], change->target[slot] ? 1u : 0u}}};
	}

	for (size_t i = 0; i < change->edge_count; i++) {
		const ipm_edge_change_t *edge = &change->edges[i];
		if (edge->action != BootLink) continue;
		if (count == IpmInvariantCapacity) return IpmPolicyLimit;
		facts[count++] = (ipm_fact_t){
			.ref = {edge->id, 1}, .kind = edge->kind, .state = edge->state,
			.links = {{edge->source, 1}, {edge->target, 1}}};
	}

	return ipm_certify(candidate, facts, count, before->rule) ? IpmPolicyPass : IpmPolicyInvalid;
}

/* 下位ビットで同時に状態を固定している読者数を保持する。 */
enum {
	Reading = 1u, Committing = 1u << 28, Closed = 1u << 29, Quarantined = 1u << 30,
	Readers = Committing - 1
};

/* 通常の変更停止と区別し、修復中は照会のための新規読取りも禁止する。 */
void ipm_boot_quarantine(ipm_effect_store_t *store) {
	__atomic_fetch_or(&store->access, Quarantined | Closed, __ATOMIC_ACQ_REL);
}

/* 停止は読取りや確定を待たずに入口を閉じる。先に確定を開始した処理だけが完了できる。 */
void ipm_boot_close_effect(ipm_effect_store_t *store) {
	__atomic_fetch_or(&store->access, Closed, __ATOMIC_ACQ_REL);
}

bool ipm_boot_effect_stopped(const ipm_effect_store_t *store) {
	const unsigned access = __atomic_load_n(&store->access, __ATOMIC_ACQUIRE);
	return (access & (Closed | Committing)) == Closed;
}

static bool enter(ipm_effect_store_t *store, unsigned mode) {
	for (unsigned attempt = 0; attempt < 256; attempt++) {
		unsigned access = __atomic_load_n(&store->access, __ATOMIC_RELAXED);
		if (access & Quarantined) return false;
		if (mode == Committing && (access & Closed)) return false;
		if (access & Committing) continue;
		if (mode == Committing && (access & Readers)) continue;
		if ((access & Readers) == Readers) return false;
		if (__atomic_compare_exchange_n(&store->access, &access, access + mode,
						false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return true;
	}
	return false;
}

/* 照会は変更権限の停止後も独立して利用できる。 */
bool ipm_boot_snapshot(ipm_effect_store_t *store, ipm_effect_store_t *snapshot) {
	if (!store || !snapshot || store == snapshot || !enter(store, Reading)) return false;
	snapshot->current = store->current;
	snapshot->issued = store->issued;
	snapshot->retired = store->retired;
	snapshot->version = store->version;
	snapshot->limit = store->limit;
	snapshot->repair = NULL;
	snapshot->repair_serial = 0;
	snapshot->access = __atomic_load_n(&store->access, __ATOMIC_RELAXED) & Closed;
	__atomic_fetch_sub(&store->access, Reading, __ATOMIC_RELEASE);
	return true;
}

static bool logical_update(const ipm_boot_change_t *change, uint64_t issued) {
	if (!change->touched || (change->touched & ~change->allowed) ||
	    change->created || change->removed || change->edge_count || change->issued != issued)
		return false;
	for (uint64_t bits = change->touched; bits; bits &= bits - 1) {
		if (change->kind[__builtin_ctzll(bits)] != IpmLogical) return false;
	}
	return true;
}

static ipm_policy_result_t evaluate_change(const ipm_boot_rules_t *rules, const ipm_effect_store_t *before,
					   const ipm_ea01_submit_t *request, uint64_t targets,
					   ipm_effect_candidate_t *candidate, bool repair) {
	const ipm_boot_query_t *operation = ipm_boot_lookup(rules, request);
	if (!operation || !operation->effect || !before->current.rule ||
	    before->current.count > IpmInvariantCapacity || !targets) return IpmPolicyInvalid;

	candidate->version = before->version;
	targets &= ~before->retired;
	if (!targets) return IpmPolicyReject;
	if (before->version == UINT64_MAX) return IpmPolicyLimit;

	ipm_boot_value_t args = {0};
	if (!ipm_boot_arguments(rules, operation, request, &args)) return IpmPolicyInvalid;
	ipm_observation_t view = {.candidate = &before->current, .remaining = InitialFuel};
	ipm_policy_result_t result = ipm_boot_call(operation->authorize, &view, &args, NULL);
	if (result != IpmPolicyPass) return result;

	/* 削除予定の対象も発行中は使用済みとして扱う。 */
	ipm_boot_change_t change = {.allowed = targets, .available = targets, .issued = before->issued};
	for (size_t i = 0; i < before->current.count; i++)
		change.available &= ~logical_bit(before->current.facts[i].ref.id);

	view.change = &change;
	result = ipm_boot_call(operation->evaluate, &view, &args, NULL);
	if (result != IpmPolicyPass) return result;
	if (!change.touched && !change.edge_count) return IpmPolicyReject;

	if (repair && !logical_update(&change, before->issued)) return IpmPolicyReject;

	ipm_invalidate(&candidate->state);
	result = propose(before, &change, &candidate->state);
	if (result != IpmPolicyPass) return result;
	result = repair ? ipm_boot_check_repair(rules, &before->current, &candidate->state)
			: ipm_boot_check_candidate(rules, &before->current, &candidate->state);
	if (result != IpmPolicyPass) return result;

	view.change = NULL;
	view.before = &before->current;
	view.candidate = &candidate->state;
	result = ipm_boot_check_operation(rules, operation, &view, &args);
	if (result != IpmPolicyPass) return result;

	candidate->issued = change.issued;
	candidate->retired = before->retired | change.removed;
	return IpmPolicyPass;
}

ipm_policy_result_t ipm_boot_prepare_effect(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
					   const ipm_ea01_submit_t *request, uint64_t targets,
					   ipm_effect_candidate_t *candidate) {
	if (!candidate) return IpmPolicyInvalid;
	candidate->owner = NULL;
	if (!store) return IpmPolicyInvalid;

	ipm_effect_store_t snapshot;
	if (!ipm_boot_snapshot(store, &snapshot)) return IpmPolicyLimit;
	if (snapshot.access & Closed) return IpmPolicyReject;

	if (store->repair && (store->repair->rules != rules ||
			      store->repair->operation == ipm_boot_lookup(rules, request)))
		return IpmPolicyReject;

	const ipm_policy_result_t result = evaluate_change(rules, &snapshot, request, targets, candidate, false);
	if (result == IpmPolicyPass) candidate->owner = store;
	return result;
}

/* 修復の確定点では停止した世代を維持し、通常利用の入口を一切開かない。 */
static ipm_policy_result_t repair_locked(ipm_effect_store_t *store, uint64_t epoch,
					 const ipm_ea01_submit_t *request) {
	const ipm_logical_repair_t *contract = store->repair;
	if (!contract || !contract->operation || !contract->closed || !contract->authorize ||
	    request->serial <= store->repair_serial ||
	    ipm_boot_lookup(contract->rules, request) != contract->operation ||
	    !contract->closed(epoch) || !contract->authorize(request, epoch)) return IpmPolicyReject;

	ipm_effect_candidate_t candidate;
	const ipm_policy_result_t result = evaluate_change(contract->rules, store, request,
							   contract->targets, &candidate, true);
	if (result != IpmPolicyPass) return result;
	if (!contract->authorize(request, epoch) || !contract->closed(epoch) ||
	    (store->limit && !ipm_time_permits(store->limit))) return IpmPolicyReject;

	store->current = candidate.state;
	store->repair_serial = request->serial;
	store->version++;
	return IpmPolicyPass;
}

ipm_policy_result_t ipm_boot_repair(ipm_effect_store_t *store, uint64_t epoch,
				    const ipm_ea01_submit_t *request) {
	if (!store || !request || !epoch) return IpmPolicyInvalid;
	unsigned expected = Quarantined | Closed;
	if (!__atomic_compare_exchange_n(&store->access, &expected, Quarantined | Closed | Committing,
					 false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return IpmPolicyReject;

	const ipm_policy_result_t result = repair_locked(store, epoch, request);
	__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
	return result;
}

/* 版と期限を最終区間で照合する。期限の判定に外部呼び出しは使わない。 */
ipm_policy_result_t ipm_boot_commit_effect(ipm_effect_store_t *store, ipm_effect_candidate_t *candidate) {
	if (!store || !candidate || candidate->owner != store) return IpmPolicyInvalid;
	candidate->owner = NULL;
	if (!enter(store, Committing))
		return ipm_boot_effect_stopped(store) ? IpmPolicyReject : IpmPolicyLimit;
	if (store->version != candidate->version || store->version == UINT64_MAX) {
		__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
		return IpmPolicyReject;
	}

	if (store->limit && !ipm_time_permits(store->limit)) {
		if (store->limit->closed) ipm_boot_close_effect(store);
		__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
		return IpmPolicyReject;
	}

	store->current = candidate->state;
	store->issued = candidate->issued;
	store->retired = candidate->retired;
	store->version++;
	__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
	return IpmPolicyPass;
}

ipm_policy_result_t ipm_boot_apply(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
				    const ipm_ea01_submit_t *request, uint64_t targets) {
	ipm_effect_candidate_t candidate;
	const ipm_policy_result_t result = ipm_boot_prepare_effect(rules, store, request, targets, &candidate);
	if (result != IpmPolicyPass) return result;
	return ipm_boot_commit_effect(store, &candidate);
}
