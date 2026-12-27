/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_SYSTEM_QUERY_H
#define IPM_SYSTEM_QUERY_H

#include "boot_query.h"
#include "ea01_ref.h"
#include "platform.h"

enum { SystemQueryPort = 17 };

struct system_queries {
	ipm_ea01_scope_t scope;
	ipm_ea01_control_record_t control;
	ipm_query_t contract;
	ipm_query_grant_t grant;
	ipm_ea01_record_t record;
	uint8_t request[MailboxLimit];
	const ipm_memory_policy_t *policy;
	ipm_effect_store_t store;
	uint64_t targets[MaxBootQueries];
	ipm_ea01_scope_t effects;
	ipm_ea01_control_record_t effect_control;
	ipm_ea01_record_t effect_record;
	uint8_t effect_request[MailboxLimit];
};

/* 起動設定と役割が一致した操作だけを残す。対象0は読み取り専用。 */
static bool select_queries(struct system_queries *queries, ipm_boot_rules_t *rules) {
	static const struct {
		ipm_cbor_span_t name;
		uint64_t target;
	} bindings[] = {
#include "system_queries.inc"
	};
	const size_t count = sizeof(bindings) / sizeof(bindings[0]);
	if (!rules || !count || count > rules->query_count) return false;

	/* 修復専用の操作は表に残すが、System に対象を渡さない。 */
	const size_t reserved = rules->repair_index;
	size_t next = 0;
	for (size_t i = 0; i < rules->query_count; i++) {
		const ipm_boot_query_t *entry = &rules->queries[i];
		if (rules->repair_targets && i == reserved) {
			rules->repair_index = next;
			queries->targets[next] = 0;
			rules->queries[next++] = *entry;
			continue;
		}
		for (size_t j = 0; j < count; j++) {
			const ipm_cbor_span_t name = bindings[j].name;
			if (name.len != entry->name.len || memcmp(name.data, entry->name.data, name.len)) continue;
			if (!(entry->modes & BootSelf) || entry->effect != (bindings[j].target != 0)) return false;
			queries->targets[next] = bindings[j].target;
			rules->queries[next++] = *entry;
			break;
		}
	}
	if (next != count + (rules->repair_targets != 0)) return false;
	rules->query_count = next;
	return true;
}

/* 起動後に実資源の証明が失効・変更された場合、古い射影を認可に使わない。 */
static bool current_projection(const struct system_queries *queries) {
	const ipm_memory_policy_t *policy = queries->policy;
	return ipm_same_projection(&policy->registry, &policy->rules->initial);
}

/* 再発行時は現在の予約枠を参照する。初回の記録は旧世代の停止結果として残す。 */
static ipm_ea01_control_record_t *query_control(const struct system_queries *queries) {
	return queries->scope.config.controls.records;
}

static ipm_ea01_control_record_t *effect_control(const struct system_queries *queries) {
	return queries->effects.config.controls.records;
}

#include "system_effect.h"

static ipm_ea01_reason_t read_system_query(void *context, const ipm_ea01_submit_t *request,
					 ipm_query_value_t *value) {
	struct system_queries *queries = context;
	const ipm_memory_policy_t *policy = queries->policy;
	if (!same_ref(request->authority, query_control(queries)->target) || query_control(queries)->closed ||
	    !current_projection(queries))
		return IpmEa01ReasonDenied;

	ipm_effect_store_t snapshot;
	if (!ipm_boot_snapshot(&queries->store, &snapshot)) return IpmEa01ReasonEvaluationLimit;
	value->target = query_control(queries)->target;
	value->version = snapshot.version;
	return ipm_boot_system_query(policy, &snapshot.current, request, value);
}

static bool allow_system_query(void *context, const ipm_query_grant_t *grant,
			       ipm_query_boundary_t boundary) {
	struct system_queries *queries = context;
	const ipm_memory_policy_t *policy = queries->policy;
	if (!same_ref(grant->request.authority, query_control(queries)->target)) return false;
	if (boundary == IpmQueryObserve) return true;
	if (query_control(queries)->closed || !current_projection(queries) || !same_ref(grant->value.target, query_control(queries)->target))
		return false;

	const uint64_t version = grant->value.version;
	if (boundary == IpmQueryAccept) {
		return ipm_boot_system_query_current(policy, &grant->request) &&
		       ipm_boot_query_current(&queries->store, version);
	}
	if (boundary != IpmQueryDisclose || !ipm_issue_open(&query_control(queries)->boundary)) return false;

	/* 評価中は更新を妨げず、送出直前に評価した版がまだ有効か確かめる。 */
	ipm_effect_store_t snapshot;
	if (!ipm_boot_snapshot(&queries->store, &snapshot) || version != snapshot.version) return false;
	return ipm_boot_system_query(policy, &snapshot.current, &grant->request, NULL) == IpmEa01ReasonNone &&
	       ipm_boot_query_current(&queries->store, version);
}

static ipm_query_delivery_t deliver_system_query(void *context, ipm_ea01_source_t source,
						ipm_cbor_span_t frame) {
	const struct system_queries *queries = context;
	if (!same_ref(source.principal, system_peer) || !same_ref(source.reply_endpoint, system_peer) ||
	    query_control(queries)->closed || frame.len > MailboxLimit) return IpmQueryNotDelivered;

	/* 送出枠を消費した時点を数える。受渡しの拒否や結果不明でも番号を戻さない。 */
	if (!ipm_issue_record(&query_control(queries)->boundary)) return IpmQueryNotDelivered;
	memcpy(mailbox, frame.data, frame.len);
	/* 単独の Send はキュー登録前の拒否だけが InvalidArgument を返す。 */
	const uint64_t result = call(Send, SystemQueryPort, frame.len);
	if (result == 0) return IpmQueryDelivered;
	return result == InvalidArgument ? IpmQueryNotDelivered : IpmQueryUncertain;
}

static bool close_system_query(void *context, ipm_ea01_ref_t target) {
	const struct system_queries *queries = context;
	if (!queries->scope.query_closed || !same_ref(target, query_control(queries)->target)) return false;
	ipm_issue_cutoff(&query_control(queries)->boundary, IpmStopRequested);
	return true;
}

static ipm_ea01_control_phase_t observe_system_query(void *context, ipm_ea01_ref_t target) {
	struct system_queries *queries = context;
	if (!query_control(queries)->closed || !same_ref(target, query_control(queries)->target) || queries->grant.uncertain)
		return IpmEa01ControlDraining;
	if (effect_control(queries)->closed && !ipm_boot_drain_closed(&queries->store, &queries->scope))
		return IpmEa01ControlDraining;
	return IpmEa01ControlStopped;
}

static bool bind_system_queries(struct system_queries *queries, const ipm_memory_policy_t *policy) {
	queries->policy = policy;
	/* 初期状態にも有効な版を割り当て、変更の確定時だけ進める。 */
	queries->store.current = policy->registry;
	queries->store.version = 1;
	if (!bind_system_effects(queries)) return false;
	queries->control = (ipm_ea01_control_record_t){
		.target = {BootQueryAuthority, BootOperationGeneration}, .id = {BootQueryControl, BootOperationGeneration}, .stopper = system_peer, .observer = system_peer};
	queries->contract = (ipm_query_t){
		&queries->grant, 1, IpmQueryMaxBytes, 1, read_system_query, allow_system_query, deliver_system_query, NULL, NULL};

	const ipm_ea01_scope_config_t config = {
		.scope = {BootQueryScope, BootOperationGeneration}, .owner = system_peer, .recipient = system_peer,
		.records = &queries->record, .count = 1, .envelopes = queries->request,
		.envelope_capacity = sizeof(queries->request), .query = &queries->contract,
		.context = queries,
		.controls = {&queries->control, 1, close_system_query, observe_system_query, queries}};
	return ipm_ea01_bind(&queries->scope, &config);
}

#endif
