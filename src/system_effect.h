/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_SYSTEM_EFFECT_H
#define IPM_SYSTEM_EFFECT_H

#include "effect_gate.h"

/* 照会と変更は同じ受信ループで直列化される。旧版の回答を受信箱に残して次の版を公開しない。 */
static bool settle_before_change(struct system_queries *queries) {
	if (!queries->grant.uncertain) return !queries->ticket;
	if (!queries->ticket) return false;

	const ipm_effect_gate_t gate = ipm_effect_gate(&queries->effects);
	queries->withdrawing = true;
	const bool settled = ipm_query_poll(&queries->scope, 0);
	queries->withdrawing = false;
#ifdef IPM_TEST_EFFECT_PENDING
	const ipm_query_grant_t *grant = &queries->grant;
	if (!settled || queries->ticket || grant->uncertain || grant->confirmed || !grant->cancelled ||
	    grant->issued.deliveries != 1 || grant->issued.bytes != 1) finish(111);
	static const char message[] = "IPM: unread disclosure withdrawn before commit\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
#endif
	return settled && !queries->ticket && !queries->grant.uncertain &&
	       ipm_effect_gate_current(&queries->effects, gate) && current_projection(queries);
}

static ipm_policy_result_t apply_system_effect(struct system_queries *queries,
					       const ipm_ea01_submit_t *request, uint64_t targets) {
	ipm_effect_candidate_t candidate;
	const ipm_policy_result_t result = ipm_boot_prepare_effect(queries->policy->rules, &queries->store,
								  request, targets, &candidate);
	if (result != IpmPolicyPass) return result;
	if (!settle_before_change(queries)) return IpmPolicyReject;
	return ipm_boot_commit_effect(&queries->store, &candidate);
}

static ipm_ea01_result_t issue_effect(void *context, const ipm_ea01_submit_t *request) {
	struct system_queries *queries = context;
	const ipm_boot_rules_t *rules = queries->policy->rules;
	const ipm_boot_query_t *entry = ipm_boot_lookup(rules, request);
	ipm_ea01_reason_t reason = IpmEa01ReasonDenied;
	if (entry && entry->effect && !effect_control(queries)->closed &&
	    ipm_issue_open(&effect_control(queries)->boundary) && current_projection(queries) &&
	    same_ref(request->authority, effect_control(queries)->target) && same_ref(request->principal, system_peer)) {
		const uint64_t targets = queries->targets[entry - rules->queries];
		switch (apply_system_effect(queries, request, targets)) {
		case IpmPolicyPass:
			/* 変更の確定時だけ進める。同じ要求への再応答では呼ばれない。 */
			ipm_issue_record(&effect_control(queries)->boundary);
			return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
		case IpmPolicyReject: break;
		case IpmPolicyInvalid: reason = IpmEa01ReasonInvalid; break;
		case IpmPolicyLimit: reason = IpmEa01ReasonEvaluationLimit; break;
		default: reason = IpmEa01ReasonEvaluationError; break;
		}
	}
	return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason};
}

static bool close_effect(void *context, ipm_ea01_ref_t target) {
	struct system_queries *queries = context;
	if (!same_ref(target, effect_control(queries)->target)) return false;
	ipm_issue_cutoff(&effect_control(queries)->boundary, IpmStopRequested);
	ipm_boot_close_effect(&queries->store);
	queries->effects.query_closed = true;
	return true;
}

static ipm_ea01_control_phase_t observe_effect(void *context, ipm_ea01_ref_t target) {
	struct system_queries *queries = context;
	if (!same_ref(target, effect_control(queries)->target) || !ipm_boot_effect_stopped(&queries->store))
		return IpmEa01ControlDraining;
	if (query_control(queries)->closed && !ipm_boot_drain_closed(&queries->store, &queries->scope))
		return IpmEa01ControlDraining;
	return IpmEa01ControlStopped;
}

static bool bind_system_effects(struct system_queries *queries, uint64_t epoch) {
	queries->effect_control = (ipm_ea01_control_record_t){
		.target = {BootEffectAuthority, BootOperationGeneration}, .id = {BootEffectControl, BootOperationGeneration}, .stopper = system_peer, .observer = system_peer};
	const ipm_ea01_scope_config_t config = {
		.reference_epoch = epoch,
		.scope = {BootEffectScope, BootOperationGeneration}, .owner = system_peer, .recipient = system_peer,
		.records = &queries->effect_record, .count = 1, .envelopes = queries->effect_request,
		.envelope_capacity = sizeof(queries->effect_request), .issue = issue_effect,
		.context = queries,
		.controls = {&queries->effect_control, 1, close_effect, observe_effect, queries}};
	return ipm_ea01_bind(&queries->effects, &config);
}

/* 同じ端点上で操作記録と停止記録を振り分ける。認証と包絡検査は各スコープで行う。 */
static ipm_ea01_scope_t *system_scope(struct system_queries *queries, const uint8_t *frame, size_t size) {
	ipm_frame_header_t header;
	ipm_ea01_ref_t ref;
	if (!request_reference(frame, size, &header, &ref)) return &queries->scope;
	ref = local_ref(ref, queries->scope.config.reference_epoch);
	if (header.kind == IpmEa01ControlStatus) {
		ipm_ea01_scope_t *old = ipm_boot_stopped_control(queries->store.repair, ref);
		if (old) return old;
	}
	if (same_ref(ref, queries->effects.config.scope) || same_ref(ref, effect_control(queries)->target) ||
	    same_ref(ref, effect_control(queries)->id)) return &queries->effects;
	return &queries->scope;
}

#endif
