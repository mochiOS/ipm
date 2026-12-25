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

static const ipm_ea01_ref_t system_peer = {1, 1};
static const ipm_ea01_ref_t query_authority = {19, 1};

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

	size_t next = 0;
	for (size_t i = 0; i < rules->query_count; i++) {
		const ipm_boot_query_t *entry = &rules->queries[i];
		for (size_t j = 0; j < count; j++) {
			const ipm_cbor_span_t name = bindings[j].name;
			if (name.len != entry->name.len || memcmp(name.data, entry->name.data, name.len)) continue;
			if (entry->effect != (bindings[j].target != 0)) return false;
			queries->targets[next] = bindings[j].target;
			rules->queries[next++] = *entry;
			break;
		}
	}
	if (next != count) return false;
	rules->query_count = count;
	return true;
}

/* 起動後に実資源の証明が失効・変更された場合、古い射影を認可に使わない。 */
static bool current_projection(const struct system_queries *queries) {
	const ipm_certificates_t *active = &queries->policy->registry;
	const ipm_certificates_t *initial = &queries->policy->rules->initial;
	if (!active->rule || active->rule != initial->rule || active->count != initial->count) return false;
	for (size_t i = 0; i < active->count; i++) {
		const ipm_fact_t *a = &active->facts[i], *b = &initial->facts[i];
		if (!same_ref(a->ref, b->ref) || a->kind != b->kind || a->state != b->state ||
		    a->exhausted != b->exhausted || memcmp(a->links, b->links, sizeof(a->links))) return false;
	}
	return true;
}

#include "system_effect.h"

static ipm_ea01_reason_t read_system_query(void *context, const ipm_ea01_submit_t *request,
					 ipm_query_value_t *value) {
	struct system_queries *queries = context;
	const ipm_memory_policy_t *policy = queries->policy;
	if (!same_ref(request->authority, query_authority) || queries->control.closed ||
	    !current_projection(queries))
		return IpmEa01ReasonDenied;

	ipm_effect_store_t snapshot;
	if (!ipm_boot_snapshot(&queries->store, &snapshot)) return IpmEa01ReasonEvaluationLimit;
	value->target = query_authority;
	value->version = snapshot.version;
	return ipm_boot_query_read(policy->rules, &snapshot.current, request, value);
}

static bool allow_system_query(void *context, const ipm_query_grant_t *grant,
			       ipm_query_boundary_t boundary) {
	struct system_queries *queries = context;
	const ipm_memory_policy_t *policy = queries->policy;
	if (!same_ref(grant->request.authority, query_authority)) return false;
	if (boundary == IpmQueryObserve) return true;
	ipm_effect_store_t snapshot;
	if (queries->control.closed || !current_projection(queries) || !same_ref(grant->value.target, query_authority) ||
	    !ipm_boot_snapshot(&queries->store, &snapshot) || grant->value.version != snapshot.version)
		return false;

	return boundary == IpmQueryAccept ||
	       ipm_boot_query_permits(policy->rules, &snapshot.current, &grant->request);
}

static ipm_query_delivery_t deliver_system_query(void *context, ipm_ea01_source_t source,
						ipm_cbor_span_t frame) {
	const struct system_queries *queries = context;
	if (!same_ref(source.principal, system_peer) || !same_ref(source.reply_endpoint, system_peer) ||
	    queries->control.closed || frame.len > MailboxLimit) return IpmQueryUncertain;

	memcpy(mailbox, frame.data, frame.len);
	return call(Send, SystemQueryPort, frame.len) == 0 ? IpmQueryDelivered : IpmQueryUncertain;
}

static bool close_system_query(void *context, ipm_ea01_ref_t target) {
	const struct system_queries *queries = context;
	return queries->scope.query_closed && same_ref(target, query_authority);
}

static ipm_ea01_control_phase_t observe_system_query(void *context, ipm_ea01_ref_t target) {
	const struct system_queries *queries = context;
	if (!queries->control.closed || !same_ref(target, query_authority) || queries->grant.uncertain)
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
		.target = query_authority, .id = {20, 1}, .stopper = system_peer, .observer = system_peer};
	queries->contract = (ipm_query_t){
		&queries->grant, 1, IpmQueryMaxBytes, 1, read_system_query, allow_system_query, deliver_system_query, NULL};

	const ipm_ea01_scope_config_t config = {
		.scope = {21, 1}, .owner = system_peer, .recipient = system_peer,
		.records = &queries->record, .count = 1, .envelopes = queries->request,
		.envelope_capacity = sizeof(queries->request), .query = &queries->contract,
		.context = queries,
		.controls = {&queries->control, 1, close_system_query, observe_system_query, queries}};
	return ipm_ea01_bind(&queries->scope, &config);
}

#endif
