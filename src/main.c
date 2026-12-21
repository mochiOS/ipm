/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_modules.h"
#include "receiver.h"

static volatile uint8_t window[WindowSize] __attribute__((section(".ea_mapping"), used));

static bool measure(const uint8_t *bytes, size_t length, uint8_t digest[32]) {
	if (length == 0 || length > StatusFrameLimit) return false;
	memcpy(page, bytes, length);
	if (call(Measure, length, 0) != 32) return false;
	memcpy(digest, page, 32);
	return true;
}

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
		.id = permit.operation.id, .generation = permit.operation.generation,
		.has_step = true, .step = permit.step};
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;
	return exchange_control(session, size, &reply) &&
	       ipm_eap1_operation_confirmed(&reply, kind, permit.epoch);
}

static bool publish(ipm_eap1_status_session_t *session, ipm_cbor_span_t candidate,
		    const ipm_memory_mapping_t *mapping) {
	ipm_eap1_descriptor_t descriptor = {.candidate = {1, 1}, .projection = {2, 1}};
	if (!measure(candidate.data, candidate.len, descriptor.candidate_digest)) return false;

	memcpy(page, candidate.data, candidate.len);
	const size_t length = ipm_memory_projection(mapping, &permit, descriptor.candidate_digest,
						page + candidate.len, StatusFrameLimit - candidate.len);
	if (length == 0) return false;

	/* Seal returns the digest of the validated projection in the control page. */
	const size_t digest_size = sizeof(descriptor.projection_digest);
	if (call(Seal, candidate.len + length, digest_size) != descriptor.candidate.id) return false;
	memcpy(descriptor.projection_digest, page, digest_size);

	size_t size;
	if (ipm_eap1_publish_begin(session, 1, &descriptor, NULL,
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
	const uint8_t close[] = {0x84, 0x82, 9, 1, 0x82, 2, 1, 1, (uint8_t)cause};
	return command(session, IpmEap1CloseGate, close, sizeof(close), 0xf6);
}

static bool close_mapping(void *context, ipm_ea01_ref_t target) {
	return target.id == 10 && target.generation == 1 && close_gate(context, MappingRevoked);
}

static ipm_ea01_control_phase_t observe_mapping(void *context, ipm_ea01_ref_t target) {
	const ipm_memory_policy_t *policy = context;
	ipm_eap1_status_session_t *session = policy->context;
	const ipm_eap1_status_query_t query = {.id = 9, .generation = 1};
	const uint8_t stopped[] = {0x84, 0x82, 9, 1, 0x82, 2, 1, 1, 2};
	size_t size;
	if (target.id != 10 || target.generation != 1 ||
	    ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk)
		return IpmEa01ControlQuarantined;

	const ipm_cbor_span_t result = receive_control(session, size).value;
	if (result.len == sizeof(stopped) && memcmp(result.data, stopped, result.len) == 0)
		return IpmEa01ControlStopped;
	return IpmEa01ControlQuarantined;
}

static ipm_ea01_result_t issue_mapping(void *context, const ipm_ea01_submit_t *submit,
				       const ipm_memory_mapping_t *mapping) {
	static const uint8_t execute[] = {0x86, 0x82, 7, 1, 1, 1, 0xf6, 0xf6, 0xf6};
	uint8_t plan[MailboxLimit];
	const size_t length = ipm_memory_plan(mapping, &permit, plan, sizeof(plan));
	if (length == 0)
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure,
					  IpmEa01ReasonResourceLimit};

	if (!publish(context, submit->arguments, mapping) ||
	    !command(context, IpmEap1PlanRegister, plan, length, 0) ||
	    !command(context, IpmEap1Execute, execute, sizeof(execute), 2)) {
		if (!close_gate(context, MappingResultUnavailable)) finish(5);
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone,
					  IpmEa01ReasonResultUnavailable};
	}
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->magic != UINT64_C(0x00004d4f44554e4d) || info->version != 14 ||
	    info->size < sizeof(*info) || info->role != 4 || info->domain != 4 ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);

	if (info->module_start != 0 || info->module_size != 0) {
		if (info->module_start < (uintptr_t)window + sizeof(window) ||
		    (info->module_start & 4095) != 0 ||
		    info->module_start > info->memory_size ||
		    info->module_size > info->memory_size - info->module_start)
			finish(47);

		const ipm_boot_result_t result =
			ipm_check_boot_modules((const uint8_t *)info->module_start, info->module_size);
		if (result == IpmBootDependency) finish(48);
		if (result != IpmBootOk) finish(47);
	}

	for (size_t i = 0; i < sizeof(window); i++) window[i] = 0;
	ipm_eap1_status_session_t session;

	ipm_stream_t stream = {0};
	if (info->grant_size >= 2 * IpmStreamPage &&
	    call3(IpmStreamBind, 11, info->grant_start, IpmStreamVersion) == 0)
		stream = ipm_stream_pages(info->grant_start);

	serve(stream, &session, &session, issue_mapping, close_mapping, observe_mapping);
	finish(0);
}
