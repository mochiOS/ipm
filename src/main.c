/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_modules.h"
#include "receiver.h"

#ifdef IPM_TEST_CODE_RULE
#include "../tests/code_rule_fixture.h"
#endif

static volatile uint8_t window[WindowSize] __attribute__((section(".ea_mapping"), used));

static bool measure(const uint8_t *bytes, size_t length, uint8_t digest[32]) {
	if (length == 0 || length > StatusFrameLimit) return false;
	memcpy(page, bytes, length);
	if (call(Measure, length, 0) != 32) return false;
	memcpy(digest, page, 32);
	return true;
}

static uint8_t mapping_epoch = 1;

static bool command(ipm_eap1_status_session_t *session, ipm_eap1_kind_t kind,
		    const uint8_t *payload, size_t length, int expected) {
	size_t size;
	if (ipm_eap1_command_begin(session, kind, (ipm_cbor_span_t){payload, length},
				   page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;

	ipm_eap1_status_reply_t reply;
	if (exchange_control(session, size, &reply) && reply.status != IpmEap1Unknown)
		return reply.status == IpmEap1Ok && reply.value.len == 1 &&
		       reply.value.data[0] == expected;

	/* A missing reply does not authorize another registration or execution. */
	if (kind != IpmEap1PlanRegister && kind != IpmEap1Execute) return false;
	const ipm_eap1_status_query_t query = {
		.id = permit.operation.id, .generation = mapping_epoch,
		.has_step = true, .step = permit.step};
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;
	return exchange_control(session, size, &reply) &&
	       ipm_eap1_operation_confirmed(&reply, kind, mapping_epoch);
}

static bool publish(ipm_eap1_status_session_t *session, ipm_cbor_span_t candidate,
		    const ipm_memory_mapping_t *mapping) {
	const ipm_memory_permit_t *next = &permit;
#ifdef IPM_RECOVERY
	if (retired_length) next = &successor;
#endif
	ipm_eap1_descriptor_t descriptor = {
		.candidate = {1, next->epoch}, .projection = {2, next->epoch}};
	if (!measure(candidate.data, candidate.len, descriptor.candidate_digest)) return false;

	memcpy(page, candidate.data, candidate.len);
	const size_t length = ipm_memory_projection(mapping, next, descriptor.candidate_digest,
						page + candidate.len, StatusFrameLimit - candidate.len);
	if (length == 0) return false;

	/* Seal returns the digest of the validated projection in the control page. */
	const size_t digest_size = sizeof(descriptor.projection_digest);
	uint64_t revision = 1;
#ifdef IPM_RECOVERY
	if (next == &successor) {
		revision = call(RecoverySeal, candidate.len + length, 0);
		if (!revision || revision >= InvalidArgument) return false;
		mapping_epoch = 2;
	}
#endif
	if (next == &permit && call(Seal, candidate.len + length, digest_size) != descriptor.candidate.id)
		return false;
	memcpy(descriptor.projection_digest, page, digest_size);

	size_t size;
	if (ipm_eap1_publish_begin(session, revision, &descriptor, NULL,
				   page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;

	ipm_eap1_status_reply_t reply;
	if (exchange_control(session, size, &reply) && reply.status != IpmEap1Unknown)
		return reply.publication_confirmed;

	/* Resolve uncertainty by observing the descriptor. Never publish twice. */
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;
	return exchange_control(session, size, &reply) &&
	       reply.publication_confirmed && !reply.state.gate_closed;
}

enum mapping_stop_cause { MappingRevoked, MappingResultUnavailable };

static bool close_gate(ipm_eap1_status_session_t *session, enum mapping_stop_cause cause) {
	const uint8_t close[] = {0x84, 0x82, 9, mapping_epoch, 0x82, 2, 1, mapping_epoch, (uint8_t)cause};
	return command(session, IpmEap1CloseGate, close, sizeof(close), 0xf6);
}

static bool close_mapping(void *context, ipm_ea01_ref_t target) {
	return target.id == 10 && target.generation == 1 && close_gate(context, MappingRevoked);
}

static bool mapping_stopped(ipm_eap1_status_session_t *session) {
	const ipm_eap1_status_query_t query = {.id = 9, .generation = mapping_epoch};
	const uint8_t stopped[] = {0x84, 0x82, 9, mapping_epoch, 0x82, 2, 1, mapping_epoch, 2};
	ipm_eap1_status_reply_t reply;
	size_t size;
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok)
		return false;

	return reply.value.len == sizeof(stopped) && memcmp(reply.value.data, stopped, sizeof(stopped)) == 0;
}

static ipm_ea01_control_phase_t observe_mapping(void *context, ipm_ea01_ref_t target) {
	const ipm_memory_policy_t *policy = context;
	if (target.id != 10 || target.generation != 1 || !mapping_stopped(policy->context))
		return IpmEa01ControlQuarantined;
	return IpmEa01ControlStopped;
}

#ifdef IPM_RECOVERY
/* 停止証拠から発行結果を推測せず、旧操作の引き渡し記録も照合する。 */
static bool handoff_recorded(ipm_eap1_status_session_t *session) {
	const ipm_eap1_status_query_t query = {
		.id = permit.operation.id, .generation = mapping_epoch,
		.has_step = true, .step = permit.step};
	ipm_eap1_status_reply_t reply;
	size_t size;
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok)
		return false;

	return reply.operation.issue_epoch == mapping_epoch && reply.operation.stopping &&
	       reply.operation.spent && reply.operation.permit == 2;
}
#endif

static ipm_ea01_result_t issue_mapping(void *context, const ipm_ea01_submit_t *submit,
				       const ipm_memory_mapping_t *mapping, ipm_cbor_span_t plan) {
	const bool registered = publish(context, submit->arguments, mapping) &&
				command(context, IpmEap1PlanRegister, plan.data, plan.len, 0);
	const uint8_t execute[] = {0x86, 0x82, 7, mapping_epoch, 1, mapping_epoch, 0xf6, 0xf6, 0xf6};
	if (registered && command(context, IpmEap1Execute, execute, sizeof(execute), 2)) {
#ifdef IPM_TEST_HANDOFF_FAULT
		/* 発行済みかつ応答前の障害。読取り専用の時計ページで停止を確認する。 */
		static const char message[] = "EA MAP: IPM fault after handoff\n";
		call(Console, (uintptr_t)message, sizeof(message) - 1);
		*(volatile uint64_t *)(uintptr_t)&clock_page = 0;
		finish(55);
#endif
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	}

	if (!close_gate(context, MappingResultUnavailable)) finish(5);

	const ipm_ea01_result_t unknown = {
		IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
#ifdef IPM_RECOVERY
	if (!mapping_stopped(context) || (registered && !handoff_recorded(context))) return unknown;

	if (submit->arguments.len > sizeof(recovery_arguments)) finish(5);
	recovery_length = submit->arguments.len;
	memcpy(recovery_arguments, submit->arguments.data, recovery_length);
	recovery_mapping = *mapping;
	recovery_authority = submit->authority;
	recovery_pending = call(RecoveryCheck, 2, 1) == 2;

	/* 旧要求には引き渡し時の結果を返す。再開には別の要求が必要。 */
	if (registered)
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
#else
	if (registered || !mapping_stopped(context)) return unknown;
#endif
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
}

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->magic != UINT64_C(0x00004d4f44554e4d) || info->version != 14 ||
	    info->size < sizeof(*info) || info->role != 4 || info->domain != 4 ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);

	if (!ipm_clock_read(&boot_clock, NULL)) finish(49);

#ifdef IPM_TEST_CODE_RULE
	if (!test_code_rule()) finish(50);
#endif

	if (info->module_start != 0 || info->module_size != 0) {
		if (!info->module_size || info->module_start < (uintptr_t)&clock_page + sizeof(clock_page) ||
		    (info->module_start & 4095) != 0 ||
		    info->module_start > info->memory_size ||
		    info->module_size > info->memory_size - info->module_start)
			finish(47);
	}

	for (size_t i = 0; i < sizeof(window); i++) window[i] = 0;
	ipm_eap1_status_session_t session;

	serve(info, window, sizeof(window), &session, &session, issue_mapping, close_mapping, observe_mapping);
	finish(0);
}
