/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_query.h"
#include "clock_page.h"
#include "delegation_internal.h"
#include "projection_writer.h"
#include "ea01_gate.h"

static const ipm_edge_change_t *edge_change(const ipm_boot_change_t *change, uint64_t id) {
	for (size_t i = 0; i < change->edge_count; i++) {
		if (change->edges[i].id == id) return &change->edges[i];
	}
	return NULL;
}

static ipm_policy_result_t propose(const ipm_boot_rules_t *rules, const ipm_effect_store_t *store,
				   ipm_boot_change_t *change, const ipm_boot_query_t *operation, ipm_certificates_t *candidate) {
	const ipm_certificates_t *before = &store->current;
	ipm_fact_t facts[IpmInvariantCapacity];
	size_t count = 0;
	bool waiting = false;
	for (size_t i = 0; i < before->count; i++) {
		ipm_fact_t fact = before->facts[i];
		waiting |= fact.retiring;
		if (ipm_edge_kind(fact.kind)) {
			const ipm_edge_change_t *edit = edge_change(change, fact.ref.id);
			if (edit && edit->action == BootUnlink) continue;
			if (edit) fact.state = edit->state;
		}
		const uint64_t bit = logical_bit(fact.ref.id);
		if (change->touched & bit) {
			if (fact.retiring) return IpmPolicyReject;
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

	if ((waiting || rules->automatic || change->removed) &&
	    !ipm_retire_logical(rules, before, change, operation, facts, &count)) return IpmPolicyReject;
	return ipm_certify(candidate, facts, count, before->rule) ? IpmPolicyPass : IpmPolicyInvalid;
}

/* 下位ビットで同時に状態を固定している読者数を保持する。 */
enum {
	Reading = 1u, Committing = 1u << 28, Closed = 1u << 29, Quarantined = 1u << 30,
	Readers = Committing - 1
};

/* 上位32ビットは遮断の通番。状態の版や ACK が同じでも、再遮断前の通知は使わない。 */
static uint32_t stop_revision(uint64_t access) {
	return (uint32_t)(access >> 32);
}

/* 読者数と確定中の印を残し、停止通番を再開不能な終端値に固定する。 */
static uint64_t seal_access(ipm_effect_store_t *store) {
	const uint64_t terminal = (uint64_t)UINT32_MAX << 32;
	return __atomic_fetch_or(&store->access, terminal | Closed | Quarantined, __ATOMIC_ACQ_REL);
}

/* 確定版は単調増加する。固定した写しが最終版なら本体にも次の版はない。 */
static bool has_next_version(ipm_effect_store_t *store, uint64_t version) {
	if (version != UINT64_MAX) return true;
	seal_access(store);
	return false;
}

static void block_access(ipm_effect_store_t *store, unsigned flags) {
	uint64_t access = __atomic_load_n(&store->access, __ATOMIC_RELAXED);
	for (unsigned attempt = 0; attempt < 256 && stop_revision(access) < UINT32_MAX - 1; attempt++) {
		const uint64_t next = (access | flags) + (UINT64_C(1) << 32);
		if (__atomic_compare_exchange_n(&store->access, &access, next, false,
						__ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
	}

	/* 競合上限でも入口を閉じる。通番の最大値からは修復も再開もしない。 */
	seal_access(store);
}

void ipm_boot_quarantine(ipm_effect_store_t *store) {
	block_access(store, Quarantined | Closed);
}

void ipm_boot_close_effect(ipm_effect_store_t *store) {
	block_access(store, Closed);
}

bool ipm_boot_effect_stopped(const ipm_effect_store_t *store) {
	const uint64_t access = __atomic_load_n(&store->access, __ATOMIC_ACQUIRE);
	return (access & (Closed | Committing)) == Closed;
}

/* 両方の停止要求を受けた単一の受信処理から呼ぶ。未確認の送出は回収しない。 */
bool ipm_boot_drain_closed(ipm_effect_store_t *store, const ipm_ea01_scope_t *scope) {
	if (!store || !scope || !scope->query_closed) return false;

	const ipm_ea01_scope_config_t *config = &scope->config;
	const ipm_query_t *query = config->query;
	if (!query || !query->grants || !config->count || config->count != query->count ||
	    config->controls.count != 1 || !config->controls.records || !config->controls.records[0].closed)
		return false;

	for (size_t i = 0; i < query->count; i++) {
		const ipm_query_grant_t *grant = &query->grants[i];
		if (grant->uncertain || (grant->request.serial && !grant->cancelled)) return false;
	}

	/* 読取りと確定が終了した時点で固定する。既に固定済みなら状態を変えない。 */
	uint64_t access = __atomic_load_n(&store->access, __ATOMIC_ACQUIRE);
	if ((uint32_t)access == (Closed | Quarantined)) return true;
	if ((uint32_t)access != Closed) return false;
	return __atomic_compare_exchange_n(&store->access, &access, access | Quarantined,
					   false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static bool enter(ipm_effect_store_t *store, unsigned mode) {
	for (unsigned attempt = 0; attempt < 256; attempt++) {
		uint64_t access = __atomic_load_n(&store->access, __ATOMIC_RELAXED);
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

/* 版だけを照合する場合は状態を複製しない。読取り中の再遮断も反映する。 */
bool ipm_boot_query_current(ipm_effect_store_t *store, uint64_t version) {
	if (!store || !version || !enter(store, Reading)) return false;

	const bool current = store->version == version;
	const uint64_t previous = __atomic_fetch_sub(&store->access, Reading, __ATOMIC_ACQ_REL);
	return current && !(previous & Quarantined);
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
	snapshot->issue_epoch = 0;
	snapshot->repair_epoch = 0;
	snapshot->repair_serial = 0;
	snapshot->repair_boot_epoch = 0;
	snapshot->repair_query_ack = 0;
	snapshot->repair_effect_ack = 0;
	snapshot->repair_index = 0;
	snapshot->repair_targets = 0;
	snapshot->access = __atomic_load_n(&store->access, __ATOMIC_RELAXED) & Closed;
	__atomic_fetch_sub(&store->access, Reading, __ATOMIC_RELEASE);
	return true;
}

static bool repair_operation(const ipm_boot_query_t *entry) {
	return entry && entry->effect && entry->authorize && entry->evaluate &&
	       entry->writes == (1u << IpmLogical);
}

/* 起動時に検査した操作だけを予約する。登録だけでは誰にも修復を許可しない。 */
bool ipm_boot_register_repair(ipm_boot_rules_t *rules, ipm_cbor_span_t operation, uint64_t targets) {
	if (!rules || !rules->count || rules->repair_targets || !targets) return false;
	const ipm_ea01_submit_t request = {.version = 1, .operation = operation};
	const ipm_boot_query_t *entry = ipm_boot_lookup(rules, &request);
	if (!repair_operation(entry)) return false;

	rules->repair_index = (size_t)(entry - rules->queries);
	rules->repair_targets = targets;
	return true;
}

static bool registered_repair(const ipm_logical_repair_t *contract) {
	if (!contract || !contract->rules || !contract->targets) return false;
	const ipm_boot_rules_t *rules = contract->rules;
	return rules->repair_targets == contract->targets && rules->query_count <= MaxBootQueries &&
	       rules->repair_index < rules->query_count && contract->operation == &rules->queries[rules->repair_index] &&
	       repair_operation(contract->operation);
}

/* 操作表の絞り込み後に起動設定を再照合する。停止証拠と認可の検査は別途必要。 */
bool ipm_boot_bind_repair(ipm_effect_store_t *store, ipm_logical_repair_t *contract,
			  const ipm_boot_rules_t *rules, ipm_cbor_span_t name, uint64_t targets,
			  ipm_cbor_span_t arguments) {
	if (!store || !contract || store->repair || store->version != 1 || store->access ||
	    store->issue_epoch || store->repair_serial || store->repair_epoch || store->repair_boot_epoch ||
	    store->repair_query_ack || store->repair_effect_ack ||
	    store->repair_index || store->repair_targets) return false;

	const ipm_ea01_submit_t request = {.version = 1, .operation = name, .arguments = arguments};
	const ipm_logical_repair_t binding = {
		.rules = rules, .operation = ipm_boot_lookup(rules, &request), .targets = targets,
		.arguments = arguments};
	if (!registered_repair(&binding)) return false;

	/* 起動イメージ内の固定引数を、署名済みの操作の型に照らして検査する。 */
	ipm_boot_value_t decoded = {0};
	if (arguments.data || arguments.len) {
		if (!arguments.len || !ipm_boot_arguments(rules, binding.operation, &request, &decoded)) return false;
	}

	*contract = binding;
	store->repair = contract;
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
	if ((repair && request && request->delegated) || !operation || !operation->effect || !before->current.rule ||
	    before->current.count > IpmInvariantCapacity || !targets) return IpmPolicyInvalid;

	candidate->version = before->version;
	targets &= ~before->retired;
	if (!targets) return IpmPolicyReject;

	ipm_boot_value_t args = {0};
	if (!ipm_boot_arguments(rules, operation, request, &args)) return IpmPolicyInvalid;
	ipm_observation_t view = {
		.candidate = &before->current, .remaining = InitialFuel, .request = request,
		.logical_writes = operation->writes & (1u << IpmLogical) ? targets : 0};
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
	result = propose(rules, before, &change, operation, &candidate->state);
	if (result != IpmPolicyPass) return result;
	if (repair && change.removed) return IpmPolicyReject;
	result = repair ? ipm_boot_check_repair(rules, &before->current, &candidate->state)
			: ipm_boot_check_request(rules, &before->current, &candidate->state, &view);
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

static ipm_policy_result_t prepare_effect(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
					   const ipm_ea01_submit_t *request, uint64_t targets,
					   ipm_effect_candidate_t *candidate) {
	if (!candidate) return IpmPolicyInvalid;
	candidate->owner = NULL;
	if (!store) return IpmPolicyInvalid;

	ipm_effect_store_t snapshot;
	if (!ipm_boot_snapshot(store, &snapshot)) return IpmPolicyLimit;
	if (snapshot.access & Closed) return IpmPolicyReject;

	if (!rules) return IpmPolicyInvalid;
	const ipm_logical_repair_t *contract = __atomic_load_n(&store->repair, __ATOMIC_ACQUIRE);
	if (contract && (!registered_repair(contract) || contract->rules != rules))
		return IpmPolicyReject;
	if (rules->repair_targets && (rules->repair_index >= rules->query_count ||
	    rules->query_count > MaxBootQueries ||
	    ipm_boot_lookup(rules, request) == &rules->queries[rules->repair_index]))
		return IpmPolicyReject;

	if (!has_next_version(store, snapshot.version)) return IpmPolicyLimit;
	const ipm_policy_result_t result = evaluate_change(rules, &snapshot, request, targets, candidate, false);
	if (result == IpmPolicyPass) candidate->owner = store;
	return result;
}

ipm_policy_result_t ipm_boot_prepare_effect(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
					   const ipm_ea01_submit_t *request, uint64_t targets,
					   ipm_effect_candidate_t *candidate) {
	if (request && request->delegated) {
		if (candidate) candidate->owner = NULL;
		return IpmPolicyReject;
	}
	return prepare_effect(rules, store, request, targets, candidate);
}

/* 通常の照会と同様に、実資源の証明が起動時から変わっていないことを確認する。 */
static bool repair_projection_current(const ipm_logical_repair_t *contract) {
	return ipm_same_projection(contract->registry, &contract->rules->initial);
}

/* 起動時と停止時に同じ契約で範囲・権限・制御先を照合する。 */
static bool registered_scope(const ipm_ea01_scope_t *scope, uint64_t id, uint64_t target, uint64_t control) {
	if (!scope) return false;
	const ipm_ea01_scope_config_t *config = &scope->config;
	if (config->scope.id != id || config->scope.generation != BootOperationGeneration ||
	    config->controls.count != 1 || config->controls.context != config->context ||
	    !config->controls.records || !config->records || config->count != 1 ||
	    config->records->serial || config->delegation) return false;

	const ipm_ea01_control_record_t *record = config->controls.records;
	return record->target.id == target && record->target.generation == record->id.generation &&
	       record->id.id == control && record->id.generation != 0 &&
	       same_ref(config->owner, record->stopper) && same_ref(config->owner, record->observer) &&
	       same_ref(config->owner, config->recipient);
}

static bool registered_pair(const ipm_logical_repair_t *contract) {
	if (!contract->boot_epoch ||
	    !registered_scope(contract->queries, BootQueryScope, BootQueryAuthority, BootQueryControl) ||
	    !registered_scope(contract->effects, BootEffectScope, BootEffectAuthority, BootEffectControl))
		return false;

	const ipm_ea01_scope_config_t *read = &contract->queries->config;
	const ipm_ea01_scope_config_t *write = &contract->effects->config;
	if (!contract->boot_epoch || read->reference_epoch != contract->boot_epoch ||
	    write->reference_epoch != contract->boot_epoch)
		return false;

	const ipm_ea01_ref_t query = read->controls.records->id, effect = write->controls.records->id;
	if (query.generation != effect.generation) return false;
	if (query.generation != BootOperationGeneration &&
	    (contract->gate_count != 2 || !contract->gates ||
	     !same_ref(contract->gates[0].control, query) || !same_ref(contract->gates[1].control, effect)))
		return false;
	if (!read->query || read->query->count != 1 || !read->query->grants || write->query ||
	    read->issue || !contract->context ||
	    read->context != contract->context || !same_ref(read->owner, system_peer) ||
	    !same_ref(read->owner, write->owner) ||
	    read->context != write->context)
		return false;

	return ipm_ea01_independent(contract->queries, contract->effects);
}

/* 照会と変更のスコープそのものを停止範囲として登録する。申請権限は付与しない。 */
bool ipm_boot_bind_scopes(ipm_logical_repair_t *contract, ipm_ea01_scope_t *queries,
			  ipm_ea01_scope_t *effects) {
	static const ipm_resume_gate_t gates[] = {
		{{BootQueryScope, BootOperationGeneration}, {BootQueryControl, BootOperationGeneration}},
		{{BootEffectScope, BootOperationGeneration}, {BootEffectControl, BootOperationGeneration}}};
	if (!registered_repair(contract) || contract->queries || contract->effects ||
	    contract->gates || contract->gate_count) return false;

	ipm_logical_repair_t next = *contract;
	next.queries = queries;
	next.effects = effects;
	if (!registered_pair(&next) || queries->query_closed || effects->query_closed ||
	    !ipm_issue_fresh(queries->config.controls.records->boundary) ||
	    !ipm_issue_fresh(effects->config.controls.records->boundary) ||
	    queries->config.controls.records->closed || effects->config.controls.records->closed)
		return false;
	next.gates = gates;
	next.gate_count = sizeof(gates) / sizeof(gates[0]);
	*contract = next;
	return true;
}

/* ACK の代行や結果不明の要求の回収はしない。 */
static bool stopped_scope(const ipm_ea01_scope_t *scope) {
	const ipm_ea01_control_record_t *record = scope->config.controls.records;
	return scope->query_closed && record->closed && record->phase == IpmEa01ControlStopped &&
	       ipm_issue_stopped(record->boundary);
}

static bool stopped_pair(const ipm_logical_repair_t *contract) {
	if (!registered_pair(contract) || !stopped_scope(contract->queries) || !stopped_scope(contract->effects))
		return false;

	const ipm_query_grant_t *grant = contract->queries->config.query->grants;
	return !grant->request.serial && !grant->uncertain && !grant->value.size &&
	       !grant->issued.deliveries && !grant->issued.bytes && !grant->confirmed && !grant->end;
}

/* 読取り・修復の間も閉鎖を維持する。再遮断は同じワードの通番で検出する。 */
static bool lock_stopped(ipm_effect_store_t *store, unsigned mode, uint64_t *locked) {
	uint64_t access = __atomic_load_n(&store->access, __ATOMIC_ACQUIRE);
	if ((uint32_t)access != (Closed | Quarantined) || stop_revision(access) == UINT32_MAX)
		return false;
	*locked = access | mode;
	return __atomic_compare_exchange_n(&store->access, &access, *locked, false,
					   __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

static bool capture_stop(const ipm_effect_store_t *store, ipm_logical_stop_t *stop) {
	const ipm_logical_repair_t *contract = store->repair;
	if (!store->version || !stopped_pair(contract)) return false;

	/* 修復の段階間では回収だけが進んでよい。起動の交代と片側の巻き戻しは拒否する。 */
	if (store->repair_serial && !store->repair_epoch) return false;
	if ((store->repair_serial || store->issue_epoch) && (store->repair_boot_epoch != contract->boot_epoch ||
	    store->repair_index != contract->rules->repair_index || store->repair_targets != contract->targets))
		return false;
	if (contract->queries->retired_through < store->repair_query_ack ||
	    contract->effects->retired_through < store->repair_effect_ack) return false;

	*stop = (ipm_logical_stop_t){
		.boot_epoch = contract->boot_epoch, .version = store->version,
		.stop_revision = stop_revision(__atomic_load_n(&store->access, __ATOMIC_RELAXED)),
		.repair_epoch = store->repair_epoch, .repair_serial = store->repair_serial,
		.operation_index = contract->rules->repair_index, .targets = contract->targets,
		.query_scope = contract->queries->config.scope, .effect_scope = contract->effects->config.scope,
		.query_control = contract->queries->config.controls.records->id,
		.effect_control = contract->effects->config.controls.records->id,
		.query_boundary = contract->queries->config.controls.records->boundary,
		.effect_boundary = contract->effects->config.controls.records->boundary,
		.query_ack = contract->queries->retired_through,
		.effect_ack = contract->effects->retired_through};
	return true;
}

/* 受信処理だけが両スコープを更新する。状態の版は修復処理と排他して読む。 */
bool ipm_boot_read_stop(ipm_effect_store_t *store, ipm_logical_stop_t *stop) {
	if (!stop) return false;
	*stop = (ipm_logical_stop_t){0};
	uint64_t locked;
	if (!store || !lock_stopped(store, Reading, &locked)) return false;
	const bool captured = registered_repair(store->repair) && repair_projection_current(store->repair) &&
			      capture_stop(store, stop);
	if (__atomic_fetch_sub(&store->access, Reading, __ATOMIC_ACQ_REL) != locked) {
		*stop = (ipm_logical_stop_t){0};
		return false;
	}
	return captured;
}

static bool same_boundary(ipm_issue_boundary_t a, ipm_issue_boundary_t b) {
	return a.issued == b.issued && a.cutoff == b.cutoff && a.causes == b.causes;
}

static bool same_stop(const ipm_logical_stop_t *a, const ipm_logical_stop_t *b) {
	return a->boot_epoch == b->boot_epoch && a->version == b->version &&
	       a->stop_revision == b->stop_revision &&
	       a->repair_epoch == b->repair_epoch && a->repair_serial == b->repair_serial &&
	       a->operation_index == b->operation_index && a->targets == b->targets &&
	       same_ref(a->query_scope, b->query_scope) && same_ref(a->effect_scope, b->effect_scope) &&
	       same_ref(a->query_control, b->query_control) && same_ref(a->effect_control, b->effect_control) &&
	       same_boundary(a->query_boundary, b->query_boundary) &&
	       same_boundary(a->effect_boundary, b->effect_boundary) &&
	       a->query_ack == b->query_ack && a->effect_ack == b->effect_ack;
}

/* 制御参照と回収済み番号を対にする。構造体の空き領域やホストのバイト順に依存しない。 */
static size_t stop_scope(uint8_t *out, ipm_ea01_ref_t scope, ipm_ea01_ref_t control,
			 uint64_t ack, ipm_issue_boundary_t boundary) {
	out[0] = 0x87;
	size_t end = 1 + ipm_write_cbor_uint(out + 1, scope.id);
	end += ipm_write_cbor_uint(out + end, scope.generation);
	end += ipm_write_cbor_uint(out + end, control.id);
	end += ipm_write_cbor_uint(out + end, control.generation);
	end += ipm_write_cbor_uint(out + end, ack);
	end += ipm_write_cbor_uint(out + end, boundary.cutoff);
	return end + ipm_write_cbor_uint(out + end, boundary.causes);
}

/* 起動時に選択した操作表の添字と対象を、修復済みの世代・申請番号と一緒に固定する。 */
static bool measure_stop(const ipm_logical_repair_t *contract, const ipm_logical_stop_t *stop,
			 uint8_t digest[32]) {
	if (!contract->measure) return false;

	/* 整数21個、配列3個。整数は最大9バイトの正準表現を使う。 */
	static const char purpose[] = "ipm.stop.v4";
	uint8_t encoded[3 + sizeof(purpose) + 21 * 9] = {0x8a, 0x60 + sizeof(purpose) - 1};
	size_t end = 2;
	for (size_t i = 0; i < sizeof(purpose) - 1; i++) encoded[end++] = (uint8_t)purpose[i];
	end += ipm_write_cbor_uint(encoded + end, stop->boot_epoch);
	end += ipm_write_cbor_uint(encoded + end, stop->stop_revision);
	end += ipm_write_cbor_uint(encoded + end, stop->version);
	end += ipm_write_cbor_uint(encoded + end, stop->repair_epoch);
	end += ipm_write_cbor_uint(encoded + end, stop->repair_serial);
	end += ipm_write_cbor_uint(encoded + end, stop->operation_index);
	end += ipm_write_cbor_uint(encoded + end, stop->targets);
	end += stop_scope(encoded + end, stop->query_scope, stop->query_control, stop->query_ack, stop->query_boundary);
	end += stop_scope(encoded + end, stop->effect_scope, stop->effect_control, stop->effect_ack, stop->effect_boundary);
	return contract->measure(encoded, end, digest);
}

bool ipm_boot_measure_stop(ipm_effect_store_t *store, const ipm_logical_stop_t *notice,
			   uint8_t digest[32]) {
	if (!digest) return false;
	for (size_t i = 0; i < 32; i++) digest[i] = 0;
	ipm_logical_stop_t before, after;
	if (!notice || !ipm_boot_read_stop(store, &before) || !same_stop(notice, &before))
		return false;

	uint8_t measured[32];
	const ipm_logical_repair_t *contract = __atomic_load_n(&store->repair, __ATOMIC_ACQUIRE);
	if (!measure_stop(contract, &before, measured) || !ipm_boot_read_stop(store, &after) ||
	    !same_stop(&before, &after)) return false;
	for (size_t i = 0; i < 32; i++) digest[i] = measured[i];
	return true;
}

/* 修復の確定点では停止した世代を維持し、通常利用の入口を一切開かない。 */
static ipm_policy_result_t repair_locked(ipm_effect_store_t *store, uint64_t epoch,
					 const ipm_logical_stop_t *expected_stop,
					 const ipm_ea01_submit_t *request) {
	const ipm_logical_repair_t *contract = store->repair;
	ipm_logical_stop_t before, after;
	if (!registered_repair(contract) || !contract->closed || !contract->authorize ||
	    (store->issue_epoch && store->issue_epoch != epoch) ||
	    (store->repair_epoch && store->repair_epoch != epoch) ||
	    request->serial <= store->repair_serial ||
	    (contract->arguments.len && (!request->arguments.data ||
	     request->arguments.len != contract->arguments.len ||
	     memcmp(request->arguments.data, contract->arguments.data, contract->arguments.len))) ||
	    ipm_boot_lookup(contract->rules, request) != contract->operation ||
	    !contract->closed(epoch) || !repair_projection_current(contract) ||
	    !capture_stop(store, &before) || !same_stop(&before, expected_stop) ||
	    !contract->authorize(request, epoch)) return IpmPolicyReject;

	/* 停止中に偽を許せるのは業務上の不変条件だけ。変更前も起動時の Core 規則で検査する。 */
	if (!ipm_revalidate(&store->current, contract->rules->initial.rule) ||
	    !ipm_boot_graph(&store->current, contract->rules)) return IpmPolicyReject;

	ipm_effect_candidate_t candidate;
	if (!has_next_version(store, store->version)) return IpmPolicyLimit;
	const ipm_policy_result_t result = evaluate_change(contract->rules, store, request,
							   contract->targets, &candidate, true);
	if (result != IpmPolicyPass) return result;
	if (!contract->authorize(request, epoch) || !contract->closed(epoch) ||
	    !repair_projection_current(contract) || !capture_stop(store, &after) || !same_stop(&before, &after) ||
	    (store->limit && !ipm_time_permits(store->limit))) return IpmPolicyReject;

	/* 再遮断が先なら候補を破棄する。確定中は読取りも通常の変更も開始できない。 */
	const uint64_t access = __atomic_load_n(&store->access, __ATOMIC_ACQUIRE);
	if (stop_revision(access) != before.stop_revision) return IpmPolicyReject;

	store->current = candidate.state;
	store->repair_epoch = epoch;
	store->repair_serial = request->serial;
	store->repair_boot_epoch = after.boot_epoch;
	store->repair_index = after.operation_index;
	store->repair_targets = after.targets;
	store->repair_query_ack = after.query_ack;
	store->repair_effect_ack = after.effect_ack;
	store->version++;
	return IpmPolicyPass;
}

ipm_policy_result_t ipm_boot_repair(ipm_effect_store_t *store, uint64_t epoch, const ipm_logical_stop_t *stop,
				    const ipm_ea01_submit_t *request) {
	if (!store || !request || !epoch || !stop || !stop->version || !stop->boot_epoch)
		return IpmPolicyInvalid;
	const ipm_logical_stop_t submitted = *stop;
	uint64_t locked;
	if (!lock_stopped(store, Committing, &locked)) return IpmPolicyReject;

	/* 停止世代が同じでも、先行する修復で変わった版には古い申請を適用しない。 */
	ipm_policy_result_t result = IpmPolicyReject;
	if (store->version == submitted.version && stop_revision(locked) == submitted.stop_revision)
		result = repair_locked(store, epoch, &submitted, request);
	__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
	return result;
}

/* 全体ゲートは既存の発行世代を保ち、論理操作の再開では物理アクセスを発行しない。 */
static bool logical_gates(struct writer *out, const ipm_logical_repair_t *contract, uint64_t successor) {
	if (!contract->global_epoch || !byte(out, 0x83) || !byte(out, 0x83)) return false;
	const uint64_t epoch = contract->global_epoch(contract->context);
	if (!gate_row(out, (ipm_ea01_ref_t){11, 1}, epoch, 0)) return false;

	for (size_t i = 0; i < contract->gate_count; i++)
		if (!gate_row(out, contract->gates[i].gate, successor, 6)) return false;
	return byte(out, 0x80);
}

/* 対象の選択は起動時の契約だけに従う。照会、変更の順に停止記録と照合する。 */
size_t ipm_boot_resume_projection(const ipm_logical_repair_t *contract, const ipm_logical_stop_t *stop,
				  const uint8_t digest[32], uint8_t *buffer, size_t capacity) {
	if (!contract || !contract->gates || contract->gate_count != 2 || !contract->context ||
	    !stop || !stop->repair_epoch || stop->repair_epoch == UINT64_MAX || !digest || !buffer) return 0;

	const ipm_resume_gate_t *query = &contract->gates[0], *effect = &contract->gates[1];
	if (query->gate.id != BootQueryScope || effect->gate.id != BootEffectScope ||
	    !same_ref(query->gate, stop->query_scope) || !same_ref(query->control, stop->query_control) ||
	    !same_ref(effect->gate, stop->effect_scope) || !same_ref(effect->control, stop->effect_control))
		return 0;

	struct writer out = {.data = buffer, .capacity = capacity};
	if (!logical_gates(&out, contract, stop->repair_epoch + 1) || !byte(&out, 0x82) ||
	    !resume_row(&out, query->gate, stop->repair_epoch, query->control, digest) ||
	    !resume_row(&out, effect->gate, stop->repair_epoch, effect->control, digest)) return 0;
	return out.size;
}

/* 参照がない場合だけ null にする。片方だけ欠けた参照は符号化しない。 */
static bool resume_fact(struct writer *out, const ipm_certificates_t *state, size_t index) {
	const ipm_fact_t *fact = &state->facts[index];
	if (!byte(out, 0x87) || !reference(out, fact->ref) || !number(out, fact->kind) ||
	    !number(out, fact->state) || !byte(out, 0x83)) return false;

	for (size_t i = 0; i < 3; i++) {
		const ipm_ea01_ref_t link = fact->links[i];
		if (!(link.id || link.generation ? reference(out, link) : byte(out, 0xf6))) return false;
	}

	const unsigned flags = fact->exhausted | (fact->retiring << 1);
	return number(out, flags) && number(out, state->dependencies[index]) && number(out, state->cost[index]);
}

/* 両方の操作が同じ時計で利用できる期間だけを固定する。 */
static bool resume_window(const ipm_effect_store_t *store, ipm_eap1_deadline_t *window) {
	const ipm_time_limit_t *limits[] = {store->limit, store->repair->queries->config.query->limit};
	*window = (ipm_eap1_deadline_t){0};
	for (size_t i = 0; i < 2; i++) {
		if (!limits[i]) continue;
		const ipm_eap1_deadline_t next = limits[i]->deadline;
		if (!next.clock_epoch || next.not_before >= next.expires_at) return false;
		if (!window->clock_epoch) *window = next;
		if (window->clock_epoch != next.clock_epoch) return false;
		if (window->not_before < next.not_before) window->not_before = next.not_before;
		if (window->expires_at > next.expires_at) window->expires_at = next.expires_at;
	}
	return !window->clock_epoch || window->not_before < window->expires_at;
}

static bool same_window(ipm_eap1_deadline_t a, ipm_eap1_deadline_t b) {
	return a.clock_epoch == b.clock_epoch && a.not_before == b.not_before && a.expires_at == b.expires_at;
}

static bool write_window(struct writer *out, ipm_eap1_deadline_t window) {
	if (!window.clock_epoch) return !window.not_before && !window.expires_at && byte(out, 0xf6);
	return window.not_before < window.expires_at && byte(out, 0x83) && number(out, window.clock_epoch) &&
	       number(out, window.not_before) && number(out, window.expires_at);
}

/* 関数ポインタや構造体の詰め物を含めず、起動時の規則に対応する状態を固定する。 */
size_t ipm_boot_resume_state(const ipm_resume_candidate_t *candidate, uint8_t *buffer, size_t capacity) {
	static const char purpose[] = "ipm.resume.v2";
	if (!candidate || !buffer || !candidate->stop.boot_epoch || !candidate->stop.version ||
	    candidate->stop.version == UINT64_MAX || !candidate->state.rule ||
	    candidate->state.count > IpmInvariantCapacity || !candidate->old_epoch ||
	    !candidate->new_epoch || candidate->new_epoch != candidate->old_epoch + 1)
		return 0;

	struct writer out = {.data = buffer, .capacity = capacity};
	if (!byte(&out, 0x89) || !byte(&out, 0x60 + sizeof(purpose) - 1) ||
	    !append(&out, (const uint8_t *)purpose, sizeof(purpose) - 1) ||
	    !number(&out, candidate->stop.boot_epoch) || !byte(&out, 0x58) || !byte(&out, 32) ||
	    !append(&out, candidate->stop_digest, 32) || !number(&out, candidate->stop.version + 1) ||
	    !number(&out, candidate->new_epoch) || !number(&out, candidate->issued) ||
	    !number(&out, candidate->retired) || !write_window(&out, candidate->deadline) ||
	    !byte(&out, (uint8_t)(0x80 + candidate->state.count))) return 0;

	for (size_t i = 0; i < candidate->state.count; i++)
		if (!resume_fact(&out, &candidate->state, i)) return 0;
	return out.size;
}

/* 証票は値の一致だけでは再利用できない。観測した依存先と消費した評価量も比較する。 */
static bool same_resume(const ipm_resume_candidate_t *current, const ipm_resume_candidate_t *saved) {
	if (!same_stop(&current->stop, &saved->stop) || current->old_epoch != saved->old_epoch ||
	    current->new_epoch != saved->new_epoch || current->repair_serial != saved->repair_serial ||
	    current->issued != saved->issued || current->retired != saved->retired ||
	    !ipm_same_projection(&current->state, &saved->state))
		return false;

	for (size_t i = 0; i < current->state.count; i++) {
		if (current->state.dependencies[i] != saved->state.dependencies[i] ||
		    current->state.cost[i] != saved->state.cost[i]) return false;
	}

	return !memcmp(current->digests, saved->digests, sizeof(current->digests)) &&
	       current->projection_size == saved->projection_size &&
	       !memcmp(current->projection, saved->projection, current->projection_size) &&
	       !memcmp(current->stop_digest, saved->stop_digest, sizeof(current->stop_digest));
}

static bool inspect_candidate(const ipm_effect_store_t *store, const ipm_logical_stop_t *stop,
			      ipm_resume_candidate_t *candidate, const ipm_resume_candidate_t *published) {
	const ipm_logical_repair_t *contract = store->repair;
	candidate->old_epoch = stop->repair_epoch;
	candidate->new_epoch = stop->repair_epoch + 1;
	candidate->repair_serial = stop->repair_serial;
	candidate->retired = store->retired;
	candidate->issued = store->issued;

	if (!resume_window(store, &candidate->deadline)) return false;
	/* 公開後に停止を再登録すると再遮断になる。公開済みの原本との一致で証明する。 */
	if (published) memcpy(candidate->stop_digest, published->stop_digest, sizeof(candidate->stop_digest));
	else if (!measure_stop(contract, stop, candidate->stop_digest)) return false;
	candidate->projection_size = ipm_boot_resume_projection(contract, stop, candidate->stop_digest,
							       candidate->projection, sizeof(candidate->projection));
	if (!candidate->projection_size) return false;
	if (published) return contract->verify_resume && contract->verify_resume(candidate, candidate->digests);
	return contract->seal_resume && contract->seal_resume(candidate, candidate->digests);
}

enum resume_action { CheckOnly, PublishResume, IssueResume };

static ipm_policy_result_t review_locked(ipm_effect_store_t *store, uint64_t epoch, uint64_t version,
					  ipm_resume_candidate_t *candidate, const ipm_resume_candidate_t *saved,
					  const ipm_eap1_status_session_t *published, enum resume_action action) {
	const ipm_logical_repair_t *contract = store->repair;
	if (!registered_repair(contract) || store->repair_epoch != epoch || !store->repair_serial ||
	    store->version != version || !repair_projection_current(contract)) return IpmPolicyReject;
	if (published ? !ipm_boot_resume_published(published, saved) : !contract->closed || !contract->closed(epoch))
		return IpmPolicyReject;
	if (version == UINT64_MAX || epoch == UINT64_MAX) return IpmPolicyLimit;
	ipm_logical_stop_t before;
	if (!capture_stop(store, &before) || (candidate && !same_stop(&before, &candidate->stop)))
		return IpmPolicyReject;

	const ipm_policy_result_t result = candidate
		? ipm_boot_rebuild_repaired(contract->rules, &store->current, &candidate->state)
		: ipm_boot_check_resume(contract->rules, &store->current, &store->current);
	if (result != IpmPolicyPass) return result;

	/* mBoot から戻った後にも保存済みの候補と比較し、最後に両側の期限を確認する。 */
	if (candidate && !inspect_candidate(store, &before, candidate, published ? saved : NULL)) return IpmPolicyReject;
	if ((!published && !contract->closed(epoch)) || !registered_repair(contract) || !repair_projection_current(contract))
		return IpmPolicyReject;
	if (saved && !same_resume(candidate, saved)) return IpmPolicyReject;

	/* 保存済みの申請ではなく、停止の継続と証票を照合した候補だけを認可に渡す。 */
	if (action != CheckOnly) {
		ipm_logical_stop_t checked;
		if (!candidate || !capture_stop(store, &checked) || !same_stop(&before, &checked))
			return IpmPolicyReject;
		candidate->owner = store;
		const bool allowed = action == IssueResume
			? contract->authorize_issue && contract->authorize_issue(candidate)
			: contract->authorize_resume && contract->authorize_resume(candidate);
		if (!allowed) return IpmPolicyReject;
	}

	if (store->limit && !ipm_time_permits(store->limit)) return IpmPolicyReject;

	/* 全件検査中に停止世代が変わった場合は、新しい記録を混ぜない。 */
	ipm_logical_stop_t current;
	if (!capture_stop(store, &current) || !same_stop(&before, &current))
		return IpmPolicyReject;

	/* 照会の期限は変更の期限と独立する。同じ時計制約を二度消費しない。 */
	ipm_time_limit_t *limit = contract->queries->config.query->limit;
	if (limit && limit != store->limit && !ipm_time_permits(limit)) return IpmPolicyReject;

	ipm_eap1_deadline_t current_window;
	if (!resume_window(store, &current_window) ||
	    (candidate && !same_window(current_window, candidate->deadline)) ||
	    (saved && !same_window(current_window, saved->deadline))) return IpmPolicyReject;
	return IpmPolicyPass;
}

static ipm_policy_result_t review_repaired(ipm_effect_store_t *store, uint64_t epoch, uint64_t version,
					    ipm_resume_candidate_t *candidate, const ipm_resume_candidate_t *saved) {
	if (!store || !epoch || !version) return IpmPolicyInvalid;

	/* 再検査の開始から解放まで、同じ遮断の通番を要求する。 */
	uint64_t locked;
	if (!lock_stopped(store, Committing, &locked)) return IpmPolicyReject;

	const ipm_policy_result_t result = review_locked(store, epoch, version, candidate, saved, NULL, CheckOnly);
	if (result == IpmPolicyLimit && version == UINT64_MAX) {
		/* 自身の永久閉鎖と、検査中に別の停止要求が先行した場合を区別する。 */
		const uint64_t previous = seal_access(store);
		__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
		return previous == locked ? IpmPolicyLimit : IpmPolicyReject;
	}
	const uint64_t previous = __atomic_fetch_sub(&store->access, Committing, __ATOMIC_ACQ_REL);
	return previous == locked ? result : IpmPolicyReject;
}

ipm_policy_result_t ipm_boot_review_repaired(ipm_effect_store_t *store, uint64_t epoch, uint64_t version) {
	return review_repaired(store, epoch, version, NULL, NULL);
}

ipm_policy_result_t ipm_boot_prepare_resume(ipm_effect_store_t *store, uint64_t epoch,
					    const ipm_logical_stop_t *stop, ipm_resume_candidate_t *candidate) {
	if (!candidate) return IpmPolicyInvalid;
	candidate->owner = NULL;
	if (!stop || !stop->boot_epoch) {
		*candidate = (ipm_resume_candidate_t){0};
		return IpmPolicyInvalid;
	}
	candidate->stop = *stop;
	const ipm_policy_result_t result = review_repaired(store, epoch, candidate->stop.version, candidate, NULL);
	if (result == IpmPolicyPass) candidate->owner = store;
	else *candidate = (ipm_resume_candidate_t){0};
	return result;
}

ipm_policy_result_t ipm_boot_recheck_resume(ipm_effect_store_t *store, ipm_resume_candidate_t *candidate) {
	if (!candidate) return IpmPolicyInvalid;

	ipm_policy_result_t result = IpmPolicyReject;
	if (store && candidate->owner == store) {
		ipm_resume_candidate_t fresh = {.stop = candidate->stop};
		result = review_repaired(store, fresh.stop.repair_epoch, fresh.stop.version, &fresh, candidate);
	}
	if (result != IpmPolicyPass) *candidate = (ipm_resume_candidate_t){0};
	return result;
}

bool ipm_boot_resume_closed(const ipm_eap1_status_session_t *session, const ipm_logical_stop_t *stop) {
	if (!stop || !session || !stop->boot_epoch || !stop->version) return false;
	const ipm_eap1_state_t *state = &session->observed;
	if (session->peer.endpoint != LogicalStatus || session->peer.generation != 1 ||
	    session->pending_sequence || session->publication_unknown || session->refresh_required || session->activation_pending ||
	    session->boot_epoch != stop->boot_epoch || state->boot_epoch != stop->boot_epoch ||
	    !state->gate_closed || state->permanent_closed) return false;

	if (!state->published) return !session->expected_generation && state->generation == stop->version;
	return state->generation <= stop->version && ipm_eap1_publication_matches(session);
}

bool ipm_boot_confirm_stop(ipm_effect_store_t *store, const ipm_eap1_status_session_t *session,
			   const ipm_logical_stop_t *stop) {
	/* 照会の往復中に進んだ遮断通番や回収位置は、状態の版だけでは判別できない。 */
	ipm_logical_stop_t current;
	return ipm_boot_resume_closed(session, stop) && ipm_boot_read_stop(store, &current) &&
	       same_stop(stop, &current);
}

static bool resume_descriptor(const ipm_eap1_descriptor_t *result, const ipm_resume_candidate_t *candidate) {
	return result->candidate.id == BootResumeState && result->projection.id == BootResumeProjection &&
	       result->candidate.generation == candidate->new_epoch &&
	       result->projection.generation == candidate->new_epoch &&
	       !memcmp(result->candidate_digest, candidate->digests, 32) &&
	       !memcmp(result->projection_digest, candidate->digests + 32, 32);
}

static bool confirmed_resume(const ipm_eap1_status_session_t *session, const ipm_resume_candidate_t *candidate) {
	if (!candidate || !candidate->owner || !ipm_eap1_publication_matches(session) ||
	    session->peer.endpoint != LogicalStatus || session->peer.generation != 1 ||
	    session->pending_sequence || session->activation_pending ||
	    session->observed.permanent_closed || session->boot_epoch != candidate->stop.boot_epoch ||
	    session->expected_generation != candidate->stop.version) return false;

	return resume_descriptor(&session->observed.descriptor, candidate);
}

/* 応答を待たず、変更側の制御参照で同じ射影の両ゲートを閉じる。 */
bool ipm_boot_withdraw_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			      ipm_eap1_status_session_t *session, uint8_t *frame, size_t capacity, size_t *size) {
	if (!size) return false;
	*size = 0;
	if (!store || !candidate || candidate->owner != store || !session || !frame ||
	    session->peer.endpoint != LogicalStatus || session->peer.generation != 1 ||
	    !session->publication_unknown || session->pending_kind != IpmEap1Publish ||
	    session->boot_epoch != candidate->stop.boot_epoch || session->expected_generation != candidate->stop.version ||
	    !resume_descriptor(&session->pending_descriptor, candidate)) return false;

	ipm_boot_quarantine(store);
	ipm_eap1_status_cancel(session);
	uint8_t bytes[20] = {0x84, 0x82, 0x18, BootEffectControl, 1, 0x82, BootEffectScope, 1};
	size_t end = 8 + ipm_write_cbor_uint(bytes + 8, candidate->new_epoch);
	bytes[end++] = 0;
	const ipm_cbor_span_t close = {bytes, end};
	return ipm_eap1_command_begin(session, IpmEap1CloseGate, close, frame, capacity, size) == IpmEap1StatusOk;
}

bool ipm_boot_resume_published(const ipm_eap1_status_session_t *session, const ipm_resume_candidate_t *candidate) {
	return confirmed_resume(session, candidate) && !session->observed.gate_closed;
}

static bool encode_resume(ipm_eap1_status_session_t *session, const ipm_resume_candidate_t *candidate,
			  uint8_t *frame, size_t capacity, size_t *size) {
	ipm_eap1_descriptor_t descriptor = {
		.candidate = {BootResumeState, candidate->new_epoch},
		.projection = {BootResumeProjection, candidate->new_epoch}
	};
	memcpy(descriptor.candidate_digest, candidate->digests, 32);
	memcpy(descriptor.projection_digest, candidate->digests + 32, 32);

	const ipm_eap1_deadline_t *deadline = candidate->deadline.clock_epoch ? &candidate->deadline : NULL;
	return ipm_eap1_publish_begin(session, candidate->stop.version, &descriptor, deadline,
				       frame, capacity, size) == IpmEap1StatusOk;
}

bool ipm_boot_begin_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			   ipm_eap1_status_session_t *session, uint8_t *frame, size_t capacity, size_t *size) {
	if (!size) return false;
	*size = 0;
	if (!store || !candidate || candidate->owner != store || !session || !frame ||
	    !ipm_boot_resume_closed(session, &candidate->stop)) return false;

	uint64_t locked;
	if (!lock_stopped(store, Committing, &locked)) return false;

	/* 修復の許可だけでは再開しない。再遮断時には通番も送信内容も確定しない。 */
	const ipm_logical_repair_t *contract = store->repair;
	ipm_resume_candidate_t fresh = {.stop = candidate->stop};
	ipm_eap1_status_session_t next = *session;
	uint8_t bytes[IpmEap1PublishFrameCapacity];
	size_t length = 0;
	const bool ready = contract && contract->authorize_resume &&
		review_locked(store, fresh.stop.repair_epoch, fresh.stop.version, &fresh, candidate,
			      NULL, PublishResume) == IpmPolicyPass &&
		encode_resume(&next, &fresh, bytes, sizeof(bytes), &length);
	const uint64_t previous = __atomic_fetch_sub(&store->access, Committing, __ATOMIC_ACQ_REL);
	if (!ready || previous != locked || length > capacity) return false;

	memcpy(frame, bytes, length);
	*session = next;
	*size = length;
	return true;
}

/* 回収済みの位置を維持し、旧発行の世代と申請番号を新しい停止記録から切り離す。 */
static void advance_resume(ipm_effect_store_t *store, const ipm_logical_stop_t *stop) {
	store->version = stop->version + 1;
	store->issue_epoch = stop->repair_epoch + 1;
	store->repair_epoch = 0;
	store->repair_serial = 0;
	store->repair_query_ack = stop->query_ack;
	store->repair_effect_ack = stop->effect_ack;
}

bool ipm_boot_retire_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			    const ipm_eap1_status_session_t *session) {
	if (!store || !confirmed_resume(session, candidate) || candidate->owner != store ||
	    !session->observed.gate_closed || !candidate->stop.repair_epoch ||
	    candidate->stop.repair_epoch == UINT64_MAX || !candidate->stop.repair_serial ||
	    candidate->new_epoch != candidate->stop.repair_epoch + 1) return false;

	uint64_t locked;
	if (!lock_stopped(store, Committing, &locked)) return false;

	/* 両ゲートの閉鎖を確認しても、新しい権限の発行や通常利用の再開は行わない。 */
	ipm_logical_stop_t current;
	const bool matched = registered_repair(store->repair) && capture_stop(store, &current) &&
		current.stop_revision > candidate->stop.stop_revision;
	bool retired = false;
	if (matched) {
		current.stop_revision = candidate->stop.stop_revision;
		retired = same_stop(&current, &candidate->stop) &&
			__atomic_load_n(&store->access, __ATOMIC_ACQUIRE) == locked;
		if (retired) advance_resume(store, &current);
	}
	__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
	return retired;
}

/* 旧世代に配送するのは停止結果の照会だけ。送信元の認証は通常の受信処理が行う。 */
ipm_ea01_scope_t *ipm_boot_stopped_control(const ipm_logical_repair_t *contract, ipm_ea01_ref_t ref) {
	if (!contract || !contract->history || !ref.generation ||
	    (ref.id != BootQueryControl && ref.id != BootEffectControl)) return NULL;

	const size_t index = ref.id == BootEffectControl;
	uint64_t current = contract->history->controls[index].id.generation;
	if (ref.generation >= current) return NULL;

	for (ipm_logical_issue_t *slot = contract->history; slot; slot = slot->older) {
		ipm_ea01_scope_t *scope = &slot->previous[index];
		const ipm_ea01_control_record_t *record = scope->config.controls.records;
		if (!record || record->id.id != ref.id || record->id.generation >= current ||
		    record->id.generation < ref.generation || !stopped_scope(scope)) return NULL;
		if (same_ref(record->id, ref)) return scope;
		current = record->id.generation;
	}
	return NULL;
}

static bool can_issue(const ipm_logical_repair_t *contract, const ipm_resume_candidate_t *candidate,
		      const ipm_logical_issue_t *reservation) {
	if (!registered_repair(contract) || !contract->authorize_issue || !stopped_pair(contract) ||
	    contract->gate_count != 2 || !contract->gates || reservation->contract.rules ||
	    candidate->new_epoch <= contract->queries->config.controls.records->id.generation) return false;
	return true;
}

/* 予約先の書き換えは再遮断との競合が解決し、確定できる場合だけに限る。 */
static void install_issue(ipm_effect_store_t *store, ipm_logical_issue_t *reservation) {
	const ipm_logical_repair_t *contract = store->repair;
	const ipm_ea01_scope_t *scopes[] = {contract->queries, contract->effects};
	for (size_t i = 0; i < 2; i++) {
		ipm_ea01_control_record_t next = *scopes[i]->config.controls.records;
		next.id.generation = next.target.generation = store->issue_epoch;
		next.closed = false;
		next.phase = IpmEa01ControlBlocked;
		next.boundary = (ipm_issue_boundary_t){0};
		/* 旧世代は停止結果の照会だけに使う。要求や開示の記憶域を引き継がない。 */
		reservation->previous[i] = (ipm_ea01_scope_t){.query_closed = true, .config = {
			.reference_epoch = scopes[i]->config.reference_epoch,
			.recipient = scopes[i]->config.recipient,
			.controls = {.records = scopes[i]->config.controls.records, .count = 1}}};
		reservation->controls[i] = next;
		reservation->gates[i] = (ipm_resume_gate_t){scopes[i]->config.scope, next.id};
	}

	reservation->contract = *contract;
	reservation->contract.gates = reservation->gates;
	reservation->older = contract->history;
	reservation->contract.history = reservation;
	ipm_ea01_scope_t *read = reservation->contract.queries, *write = reservation->contract.effects;
	read->config.controls.records = &reservation->controls[0];
	write->config.controls.records = &reservation->controls[1];
	read->query_closed = write->query_closed = false;
	__atomic_store_n(&store->repair, &reservation->contract, __ATOMIC_RELEASE);
}

static bool adopt_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			 const ipm_eap1_status_session_t *session, ipm_logical_issue_t *reservation) {
	if (!store || !candidate || candidate->owner != store || !session) return false;
	uint64_t locked;
	if (!lock_stopped(store, Committing, &locked)) return false;

	ipm_resume_candidate_t fresh = {.stop = candidate->stop};
	/* 再遮断が先に通番を進めた場合は、公開済みでもローカルの状態を更新しない。 */
	uint64_t next = locked + (UINT64_C(1) << 32);
	if (reservation) next &= ~(uint64_t)(Closed | Quarantined);
	const bool ready = stop_revision(next) < UINT32_MAX &&
		(!reservation || (ipm_boot_resume_published(session, candidate) &&
				  can_issue(store->repair, candidate, reservation))) &&
		review_locked(store, fresh.stop.repair_epoch, fresh.stop.version,
			      &fresh, candidate, session, reservation ? IssueResume : CheckOnly) == IpmPolicyPass &&
		__atomic_compare_exchange_n(&store->access, &locked, next, false,
					    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
	if (ready) {
		store->current = fresh.state;
		advance_resume(store, &fresh.stop);
		if (reservation) install_issue(store, reservation);
	}
	__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
	return ready;
}

bool ipm_boot_adopt_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			   const ipm_eap1_status_session_t *session) {
	return adopt_resume(store, candidate, session, NULL);
}

bool ipm_boot_issue_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			   const ipm_eap1_status_session_t *session, ipm_logical_issue_t *reservation) {
	return reservation && adopt_resume(store, candidate, session, reservation);
}

/* 版と期限を最終区間で照合する。期限の判定に外部呼び出しは使わない。 */
static ipm_policy_result_t commit_effect(ipm_effect_store_t *store, ipm_effect_candidate_t *candidate,
					 ipm_delegation_t *grant, ipm_ea01_record_t *record) {
	if (!store || !candidate || candidate->owner != store) return IpmPolicyInvalid;
	candidate->owner = NULL;
	if (!enter(store, Committing))
		return ipm_boot_effect_stopped(store) ? IpmPolicyReject : IpmPolicyLimit;
	if (store->version != candidate->version || !has_next_version(store, store->version)) {
		__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
		return IpmPolicyReject;
	}

	if (store->limit && !ipm_time_permits(store->limit)) {
		if (store->limit->closed) ipm_boot_close_effect(store);
		__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
		return IpmPolicyReject;
	}

	/* 委任の受付枠と変更の確定枠を保持し、失敗し得る検査を消費より先に終える。 */
	if (grant) {
		const ipm_logical_delegation_t *binding = grant->logical;
		if (!ipm_same_projection(binding->registry, &binding->rules->initial) ||
		    !ipm_delegation_commit_ready(grant)) {
			__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
			return IpmPolicyReject;
		}
		grant->consumed = true;
		record->result = (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	}

	store->current = candidate->state;
	store->issued = candidate->issued;
	store->retired = candidate->retired;
	store->version++;
	__atomic_fetch_sub(&store->access, Committing, __ATOMIC_RELEASE);
	return IpmPolicyPass;
}

ipm_policy_result_t ipm_boot_commit_effect(ipm_effect_store_t *store, ipm_effect_candidate_t *candidate) {
	return commit_effect(store, candidate, NULL, NULL);
}

void ipm_boot_delegate_effect(ipm_delegation_t *grant, const ipm_ea01_submit_t *request,
			      ipm_ea01_record_t *record) {
	const ipm_logical_delegation_t *binding = grant->logical;
	record->result = (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (binding->query || !__atomic_load_n(&grant->receiving, __ATOMIC_RELAXED) || grant->consumed ||
	    grant->revoked || grant->clock_failed || !record->delegated ||
	    record->serial != request->serial || !ipm_boot_delegable(binding, request)) return;

	ipm_effect_candidate_t candidate;
	ipm_policy_result_t result = prepare_effect(binding->rules, binding->store, request,
						    binding->targets, &candidate);
	if (result == IpmPolicyPass && grant->authorize(grant->context, &grant->request, IpmDelegateUse))
		result = commit_effect(binding->store, &candidate, grant, record);
	if (result == IpmPolicyLimit) record->result.reason = IpmEa01ReasonEvaluationLimit;
	if (result == IpmPolicyError) record->result.reason = IpmEa01ReasonEvaluationError;
	if (result == IpmPolicyInvalid) record->result.reason = IpmEa01ReasonInvalid;
}

ipm_policy_result_t ipm_boot_apply(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
				    const ipm_ea01_submit_t *request, uint64_t targets) {
	ipm_effect_candidate_t candidate;
	const ipm_policy_result_t result = ipm_boot_prepare_effect(rules, store, request, targets, &candidate);
	if (result != IpmPolicyPass) return result;
	return ipm_boot_commit_effect(store, &candidate);
}
