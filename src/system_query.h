/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_SYSTEM_QUERY_H
#define IPM_SYSTEM_QUERY_H

#include "boot_query.h"
#include "query_internal.h"
#include "ea01_gate.h"
#include "ea01_ref.h"
#include "platform.h"

enum { SystemQueryPort = 17, ReceiptWithdrawn = 2 };

#if defined(IPM_TEST_QUERY_FAULT) || defined(IPM_TEST_PRIOR_QUERY)
#include "../tests/query_replay_fixture.h"
#endif

struct system_queries {
	ipm_ea01_scope_t scope;
	ipm_ea01_control_record_t control;
	ipm_query_t contract;
	ipm_query_transport_t transport;
	ipm_query_transfer_t pending;
	uint64_t ticket;
	bool withdrawing;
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

#ifdef IPM_TEST_QUERY_REVOKED
	/* 初回の発行後、停止要求を処理する前の再検査だけで失効を模擬する。 */
	if (boundary == IpmQueryPending) return false;
#endif
	const uint64_t version = grant->value.version;
	/* 転送中は発行済みの版と登録を照合する。発行枠の残数は次の送出時に調べる。 */
	if (boundary == IpmQueryAccept || boundary == IpmQueryPending) {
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

/* 期限は本文の外に付ける。旧 mBoot が拒否しても無期限の送信には戻さない。 */
static uint64_t send_query_frame(const ipm_time_limit_t *limit, ipm_cbor_span_t frame, uint64_t epoch) {
	if (!limit) {
		memcpy(mailbox, frame.data, frame.len);
		return call3(TrackedSend, SystemQueryPort, frame.len, epoch);
	}

	const ipm_eap1_deadline_t window = limit->deadline;
	const uint64_t header[] = {window.clock_epoch, window.not_before, window.expires_at};
	_Static_assert(sizeof(header) + MailboxLimit <= sizeof(mailbox), "deadline and frame");
	memcpy(mailbox, header, sizeof(header));
	memcpy(mailbox + sizeof(header), frame.data, frame.len);
	return call3(TimedSend, SystemQueryPort, sizeof(header) + frame.len, epoch);
}

static ipm_query_delivery_t deliver_system_query(void *context, const ipm_query_transfer_t *unit,
						ipm_cbor_span_t frame) {
	struct system_queries *queries = context;
	const ipm_ea01_source_t source = unit->source;
	if (queries->ticket) return IpmQueryNotDelivered;
	if (!same_ref(source.principal, system_peer) || !same_ref(source.reply_endpoint, system_peer) ||
	    query_control(queries)->closed || frame.len > MailboxLimit) return IpmQueryNotDelivered;

	/* 送出枠を消費した時点を数える。受渡しの拒否や結果不明でも番号を戻さない。 */
	if (!ipm_issue_record(&query_control(queries)->boundary)) return IpmQueryNotDelivered;
	/* キュー登録時に消費し、受信ページへの転送は mBoot の記録だけで確認する。 */
#ifdef IPM_TEST_PRIOR_QUERY
	reject_prior_response(unit->epoch);
#endif
	const uint64_t ticket = send_query_frame(queries->contract.limit, frame, unit->epoch);
#ifdef IPM_TEST_QUERY_FAULT
	record_query_transfer(unit->epoch, ticket, frame);
#elif defined(IPM_TEST_PRIOR_QUERY)
	reject_prior_receipt(unit->epoch, ticket);
#endif
	if (ticket == InvalidArgument) return IpmQueryNotDelivered;
	if (ticket && ticket <= INT64_MAX) {
		queries->ticket = ticket;
		queries->pending = *unit;
	}
	return IpmQueryUncertain;
}

static ipm_query_delivery_t poll_system_query(void *context, uint64_t serial, ipm_query_transfer_t *receipt) {
	struct system_queries *queries = context;
	if (!queries->ticket || serial != queries->pending.serial) return IpmQueryUncertain;
#ifdef IPM_TEST_QUERY_RECEIPT
	/* 同じ端点でも別起動・別通番の確認で現在の記録を消費しない。 */
	const uint64_t other = queries->pending.epoch == 1 ? 2 : 1;
	if (call3(TakeReceipt, SystemQueryPort, queries->ticket, other) != InvalidArgument) finish(106);
	if (call3(TakeReceipt, SystemQueryPort, queries->ticket + 1, queries->pending.epoch) != InvalidArgument)
		finish(107);
#endif
	/* 通常照会の 0 は未受信。取消時だけ、mBoot がキューから取り除いた証拠になる。 */
	const bool cancel = queries->withdrawing || queries->scope.query_closed || queries->grant.cancelled;
	const uint64_t operation = cancel ? CancelDelivery : TakeReceipt;
	const uint64_t result = call3(operation, SystemQueryPort, queries->ticket, queries->pending.epoch);
	const bool withdrawn = !cancel && queries->contract.limit && result == ReceiptWithdrawn;
	if (result != 1 && !withdrawn && !(cancel && result == 0)) return IpmQueryUncertain;

#ifdef IPM_TEST_QUERY_RECEIPT
	if (call3(TakeReceipt, SystemQueryPort, queries->ticket, queries->pending.epoch) != InvalidArgument)
		finish(108);
	if (queries->ticket == 1) {
		static const char message[] = "IPM: mailbox receipt matched once after epoch and serial rejection\n";
		call(Console, (uintptr_t)message, sizeof(message) - 1);
	}
#endif
	*receipt = queries->pending;
	queries->ticket = 0;
	queries->pending = (ipm_query_transfer_t){0};
	return result == 1 ? IpmQueryDelivered : IpmQueryNotDelivered;
}

static bool close_system_query(void *context, ipm_ea01_ref_t target) {
	const struct system_queries *queries = context;
	if (!queries->scope.query_closed || !same_ref(target, query_control(queries)->target)) return false;
	ipm_issue_cutoff(&query_control(queries)->boundary, IpmStopRequested);
	/* 受付枠は停止処理が保持する。確認を失った場合は観測時に停止完了としない。 */
#ifdef IPM_TEST_QUERY_CANCEL
	if (!queries->ticket || !queries->grant.uncertain) finish(109);
#elif defined(IPM_TEST_QUERY_REVOKED)
	if (queries->ticket || queries->grant.uncertain || queries->grant.confirmed ||
	    queries->grant.issued.deliveries != 1 || queries->grant.issued.bytes != 1) finish(109);
	static const char message[] = "IPM: pending disclosure withdrawn before stop without refund\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
#endif
	if (queries->ticket) ipm_query_settle(&queries->scope.config, 0);
#ifdef IPM_TEST_QUERY_CANCEL
	const ipm_query_grant_t *grant = &queries->grant;
	if (queries->ticket || grant->uncertain || grant->confirmed || !grant->cancelled ||
	    grant->issued.deliveries != 1 || grant->issued.bytes != 1) finish(110);
	static const char message[] = "IPM: cancelled queued disclosure without refund\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
#endif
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

static bool bind_system_queries(struct system_queries *queries, const ipm_memory_policy_t *policy, uint64_t epoch) {
	queries->policy = policy;
	/* 初期状態にも有効な版を割り当て、変更の確定時だけ進める。 */
	queries->store.current = policy->registry;
	queries->store.version = 1;
	if (!epoch || !bind_system_effects(queries, epoch)) return false;
	queries->control = (ipm_ea01_control_record_t){
		.target = {BootQueryAuthority, BootOperationGeneration}, .id = {BootQueryControl, BootOperationGeneration}, .stopper = system_peer, .observer = system_peer};
	queries->contract = (ipm_query_t){
		&queries->grant, 1, IpmQueryMaxBytes, 1, read_system_query, allow_system_query, NULL, NULL, NULL};
	queries->transport = (ipm_query_transport_t){epoch, deliver_system_query, poll_system_query};

	const ipm_ea01_scope_config_t config = {
		.reference_epoch = epoch,
		.scope = {BootQueryScope, BootOperationGeneration}, .owner = system_peer, .recipient = system_peer,
		.records = &queries->record, .count = 1, .envelopes = queries->request,
		.envelope_capacity = sizeof(queries->request), .query = &queries->contract,
		.context = queries, .transport = &queries->transport,
		.controls = {&queries->control, 1, close_system_query, observe_system_query, queries}};
	return ipm_ea01_bind(&queries->scope, &config) &&
	       ipm_ea01_independent(&queries->scope, &queries->effects);
}

#endif
