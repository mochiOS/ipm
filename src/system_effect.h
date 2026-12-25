/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_SYSTEM_EFFECT_H
#define IPM_SYSTEM_EFFECT_H

static const ipm_ea01_ref_t effect_authority = {23, 1};

static ipm_ea01_result_t issue_effect(void *context, const ipm_ea01_submit_t *request) {
	struct system_queries *queries = context;
	const ipm_boot_rules_t *rules = queries->policy->rules;
	const ipm_boot_query_t *entry = ipm_boot_lookup(rules, request);
	ipm_ea01_reason_t reason = IpmEa01ReasonDenied;
	if (entry && entry->effect && !queries->effect_control.closed && current_projection(queries) &&
	    same_ref(request->authority, effect_authority) && same_ref(request->principal, system_peer)) {
		const uint64_t targets = queries->targets[entry - rules->queries];
		switch (ipm_boot_apply(rules, &queries->store, request, targets)) {
		case IpmPolicyPass:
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
	if (!same_ref(target, effect_authority)) return false;
	ipm_boot_close_effect(&queries->store);
	queries->effects.query_closed = true;
	return true;
}

static ipm_ea01_control_phase_t observe_effect(void *context, ipm_ea01_ref_t target) {
	const struct system_queries *queries = context;
	return ipm_boot_effect_stopped(&queries->store) && same_ref(target, effect_authority)
		? IpmEa01ControlStopped : IpmEa01ControlDraining;
}

static bool bind_system_effects(struct system_queries *queries) {
	queries->effect_control = (ipm_ea01_control_record_t){
		.target = effect_authority, .id = {24, 1}, .stopper = system_peer, .observer = system_peer};
	const ipm_ea01_scope_config_t config = {
		.scope = {22, 1}, .owner = system_peer, .recipient = system_peer,
		.records = &queries->effect_record, .count = 1, .envelopes = queries->effect_request,
		.envelope_capacity = sizeof(queries->effect_request), .issue = issue_effect,
		.context = queries,
		.controls = {&queries->effect_control, 1, close_effect, observe_effect, queries}};
	return ipm_ea01_bind(&queries->effects, &config);
}

/* 同じ端点上で操作記録と停止記録を振り分ける。認証と包絡検査は各スコープで行う。 */
static ipm_ea01_scope_t *system_scope(struct system_queries *queries, const uint8_t *frame, size_t size) {
	ipm_frame_header_t header;
	if (ipm_decode_frame(IpmFrameEa01Request, frame, size, &header) != IpmFrameOk)
		return &queries->scope;

	ipm_cbor_reader_t reader = {frame + IpmFrameHeaderSize, header.payload_len, 0};
	uint64_t fields;
	ipm_ea01_ref_t ref;
	if (ipm_cbor_read_array(&reader, &fields) != IpmCborOk || !read_ref(&reader, &ref))
		return &queries->scope;
	if (same_ref(ref, queries->effects.config.scope) || same_ref(ref, effect_authority) ||
	    same_ref(ref, queries->effect_control.id)) return &queries->effects;
	return &queries->scope;
}

#endif
