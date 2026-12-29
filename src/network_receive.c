/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "network_receive.h"
#include "clock_page.h"
#include "ea01_gate.h"
#include "ea01_pending.h"
#include "network_route.h"
#include "region.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};

/* 受信本文を受付記録、停止記録、保護時計の領域と共有しない。 */
static bool separate(ipm_region_t region, const ipm_ea01_scope_config_t *config, const ipm_time_limit_t *limit) {
	if (config->count > SIZE_MAX / sizeof(*config->records)) return false;
	const ipm_region_t storage[] = {
		{config->records, config->count * sizeof(*config->records)},
		{config->envelopes, config->envelope_capacity},
		{config->controls.records, sizeof(*config->controls.records)},
		{limit, limit ? sizeof(*limit) : 0},
		{limit ? (const void *)limit->clock.page : NULL, limit ? sizeof(ipm_clock_page_t) : 0},
	};
	return ipm_disjoint(region, storage, sizeof(storage) / sizeof(storage[0]));
}

static void discard(ipm_network_receiver_t *receiver) {
	volatile uint8_t *bytes = receiver->snapshot;
	for (size_t i = 0; i < receiver->length; ++i) bytes[i] = 0;
	receiver->length = 0;
}

static bool receiver_current(const void *context) {
	const ipm_network_receiver_t *receiver = context;
	const ipm_network_route_t *route = &receiver->registration.route;
	const ipm_receive_policy_t *policy = &receiver->policy;
	return !receiver->closed && route->direction == IpmInbound &&
	       same_ref(receiver->registered_buffer, policy->buffer) &&
	       ipm_network_same_scope(route, &receiver->scope.config) && same_ref(route->endpoint, policy->endpoint) &&
	       same_ref(route->adapter, policy->adapter) && route->port == policy->port &&
	       ipm_network_address_equal(&route->address, &policy->address) &&
	       ipm_network_within_budget(&receiver->registration, policy->packets, policy->bytes);
}

static bool same_window(ipm_eap1_deadline_t a, ipm_eap1_deadline_t b) {
	return a.clock_epoch == b.clock_epoch && a.not_before == b.not_before && a.expires_at == b.expires_at;
}

static bool window_current(const ipm_receive_policy_t *policy, const ipm_receive_grant_t *grant) {
	const ipm_eap1_deadline_t window = policy->limit ? policy->limit->deadline : (ipm_eap1_deadline_t){0};
	return same_window(window, grant->deadline);
}

static bool same_disclosure(const ipm_receive_grant_t *a, const ipm_receive_grant_t *b) {
	return a->serial == b->serial && a->epoch == b->epoch && a->version == b->version &&
	       a->length == b->length && same_ref(a->scope, b->scope) && same_ref(a->principal, b->principal) &&
	       same_ref(a->authority, b->authority) && same_ref(a->recipient, b->recipient) &&
	       same_ref(a->endpoint, b->endpoint) && same_ref(a->buffer, b->buffer) &&
	       same_window(a->deadline, b->deadline);
}

/* 同じ期限でも、発行時と異なる時計の読取状態を使わない。 */
static bool pending_current(const ipm_network_receiver_t *receiver) {
	return receiver->policy.limit == receiver->pending_limit && receiver_current(receiver) &&
	       window_current(&receiver->policy, &receiver->pending);
}

/* 受付枠を保持したまま、発行時の記録だけを確定する。取消の申請自体は未配達の証拠にならない。 */
static bool settle_receive(ipm_network_receiver_t *receiver) {
	ipm_ea01_record_t *record = receiver->record;
	const ipm_receive_grant_t *sent = &receiver->pending;
	const ipm_receive_policy_t *policy = &receiver->policy;
	if (!record || !policy->poll || record->serial != sent->serial ||
	    record->result.phase != IpmEa01IssuedUnknown) return false;

	/* 一度撤回を始めたら、再認可や期限の変更で未読の本文を復活させない。 */
	if (!receiver->cancelling) {
		receiver->cancelling = !pending_current(receiver) ||
			!policy->authorize(policy->context, IpmReceiveDisclosure, sent) ||
			!pending_current(receiver) || !ipm_time_permits(policy->limit);
	}

	ipm_receive_grant_t receipt = {0};
	const ipm_receive_receipt_t result = policy->poll(policy->context, receiver->cancelling, &receipt);
	if ((result != IpmReceiveDelivered && result != IpmReceiveWithdrawn) ||
	    !same_disclosure(sent, &receipt)) return false;

	record->result = result == IpmReceiveDelivered ?
		(ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone} :
		(ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	receiver->pending = (ipm_receive_grant_t){0};
	receiver->pending_limit = NULL;
	receiver->record = NULL;
	receiver->cancelling = false;
	return true;
}

bool ipm_network_poll_receive(ipm_network_receiver_t *receiver) {
	if (!receiver || !receiver->bound || !ipm_ea01_begin_observation(&receiver->scope)) return false;
	const bool settled = settle_receive(receiver);
	ipm_ea01_finish_receive(&receiver->scope);
	return settled;
}

static bool close_receiver(void *context, ipm_ea01_ref_t endpoint) {
	ipm_network_receiver_t *receiver = context;
	if (!same_ref(endpoint, receiver->policy.endpoint)) return false;
	receiver->closed = true;
	discard(receiver);
	settle_receive(receiver);
	return true;
}

static ipm_ea01_control_phase_t stopped(void *context, ipm_ea01_ref_t endpoint) {
	ipm_network_receiver_t *receiver = context;
	if (!same_ref(endpoint, receiver->policy.endpoint) || !receiver->closed || receiver->length)
		return IpmEa01ControlBlocked;

	/* 受付を閉じた後でも、停止照会で遅れて届いた受領票を回収する。 */
	if (receiver->record && !settle_receive(receiver)) return IpmEa01ControlDraining;
	return IpmEa01ControlStopped;
}

static ipm_ea01_ref_t created(void *context, const ipm_ea01_submit_t *request, ipm_ea01_source_t source) {
	ipm_network_receiver_t *receiver = context;
	return ipm_network_created(&receiver->registration, &receiver->scope, request, source);
}

static bool available(const ipm_network_receiver_t *receiver, size_t length) {
	const ipm_ea01_control_record_t *control = receiver->scope.config.controls.records;
	return !receiver->record && receiver->registration.active && receiver_current(receiver) &&
	       !control->closed && same_ref(control->target, receiver->policy.endpoint) &&
	       receiver->policy.packets && length && length <= IpmDatagramLimit && length <= receiver->policy.bytes;
}

static bool stage(ipm_network_receiver_t *receiver, ipm_ea01_ref_t adapter, const ipm_datagram_t *packet) {
	const ipm_receive_policy_t *policy = &receiver->policy;
	const ipm_ea01_scope_config_t *config = &receiver->scope.config;
	const ipm_region_t input = {packet->bytes.data, packet->bytes.len};
	const ipm_region_t state = {receiver, sizeof(*receiver)};
	if (receiver->length || !available(receiver, input.bytes) || packet->version <= receiver->version ||
	    !same_ref(adapter, policy->adapter) || !same_ref(packet->endpoint, policy->endpoint) ||
	    packet->epoch != config->reference_epoch || packet->protocol != IpmUdp || packet->port != policy->port ||
	    !ipm_network_address_equal(&packet->address, &policy->address) || !ipm_disjoint(input, &state, 1) ||
	    !separate(input, config, policy->limit) ||
	    (policy->close_limit && !separate(input, config, policy->close_limit)) ||
	    !ipm_time_permits(policy->limit)) return false;

	memcpy(receiver->snapshot, input.start, input.bytes);
	receiver->length = input.bytes;
	receiver->version = packet->version;
	return true;
}

/* 認証済みアダプターが固定した一件だけを預かる。到着時には開示しない。 */
bool ipm_network_arrive(ipm_network_receiver_t *receiver, ipm_ea01_ref_t adapter, const ipm_datagram_t *packet) {
	if (!receiver || !receiver->bound || !packet || !ipm_ea01_begin_observation(&receiver->scope)) return false;
	const bool accepted = stage(receiver, adapter, packet);
	ipm_ea01_finish_receive(&receiver->scope);
	return accepted;
}

static bool targets_receiver(const ipm_ea01_submit_t *request, ipm_ea01_ref_t endpoint, uint64_t epoch) {
	ipm_cbor_reader_t reader = {request->arguments.data, request->arguments.len, 0};
	ipm_ea01_ref_t target;
	uint64_t count;
	return request->version == 1 && ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 1 && read_ref(&reader, &target) &&
	       same_ref(target, wire_ref(endpoint, epoch)) && ipm_cbor_finish(&reader) == IpmCborOk;
}

static bool current(const ipm_network_receiver_t *receiver, const ipm_receive_grant_t *grant) {
	const ipm_ea01_scope_config_t *config = &receiver->scope.config;
	return available(receiver, receiver->length) && window_current(&receiver->policy, grant) &&
	       config->reference_epoch == grant->epoch && receiver->length == grant->length &&
	       receiver->version == grant->version && same_ref(receiver->policy.buffer, grant->buffer) &&
	       same_ref(receiver->policy.endpoint, grant->endpoint) && same_ref(config->owner, grant->principal) &&
	       same_ref(config->recipient, grant->recipient) && same_ref(config->scope, grant->scope);
}

static ipm_ea01_result_t request_close(ipm_network_receiver_t *receiver, const ipm_ea01_submit_t *request) {
	const ipm_receive_policy_t *policy = &receiver->policy;
	const ipm_ea01_ref_t endpoint = policy->endpoint;
	ipm_time_limit_t *limit = policy->close_limit;
	ipm_ea01_control_record_t *control = receiver->scope.config.controls.records;
	const ipm_ea01_scope_config_t *config = &receiver->scope.config;
	if (!policy->authorize_close || receiver->closed || !control || control->closed ||
	    !ipm_network_close_target(&receiver->registration, config, endpoint, IpmInbound) ||
	    !policy->authorize_close(policy->context, request, endpoint) ||
	    !ipm_network_close_target(&receiver->registration, config, policy->endpoint, IpmInbound) ||
	    !same_ref(request->principal, config->owner) || !same_ref(request->scope, config->scope) ||
	    !same_ref(endpoint, policy->endpoint) || receiver->closed ||
	    control != config->controls.records || control->closed ||
	    !same_ref(control->target, endpoint) || limit != policy->close_limit || !ipm_time_permits(limit) ||
	    !ipm_ea01_begin_handoff(&receiver->scope) || !close_receiver(receiver, endpoint)) return denied;

	control->closed = true;
	control->phase = stopped(receiver, endpoint);
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static ipm_ea01_result_t receive(void *context, const ipm_ea01_submit_t *request) {
	static const char read_name[] = "::ea::core::network_receive";
	static const char close_name[] = "::ea::core::network_close";
	ipm_network_receiver_t *receiver = context;
	ipm_receive_policy_t *policy = &receiver->policy;
	const ipm_ea01_scope_config_t *config = &receiver->scope.config;
	ipm_ea01_record_t *record = ipm_ea01_pending(&receiver->scope, request);
	if (!same_ref(request->principal, config->owner) || !same_ref(request->scope, config->scope) ||
	    !record) return denied;
	if (!receiver->registration.active)
		return ipm_network_open(&receiver->registration, &receiver->scope, request);
	if (!targets_receiver(request, policy->endpoint, config->reference_epoch)) return denied;

	const ipm_cbor_span_t name = request->operation;
	if (name.len == sizeof(close_name) - 1 && !memcmp(name.data, close_name, name.len))
		return request_close(receiver, request);
	if (name.len != sizeof(read_name) - 1 || memcmp(name.data, read_name, name.len)) return denied;

	const ipm_receive_grant_t grant = {
		.scope = request->scope, .principal = request->principal, .authority = request->authority,
		.recipient = config->recipient, .endpoint = policy->endpoint, .buffer = policy->buffer,
		.serial = request->serial, .version = receiver->version, .length = receiver->length,
		.epoch = config->reference_epoch,
		.deadline = policy->limit ? policy->limit->deadline : (ipm_eap1_deadline_t){0}};
	ipm_time_limit_t *limit = policy->limit;
	if (!current(receiver, &grant) || !policy->authorize(policy->context, IpmReceiveRequest, &grant))
		return denied;

	/* 受理後に権限を失った本文は再認可で復活させない。受付記録には結果だけを残す。 */
	if (policy->limit != limit || !current(receiver, &grant) ||
	    !policy->authorize(policy->context, IpmReceiveDisclosure, &grant) ||
	    policy->limit != limit || !current(receiver, &grant) || !ipm_time_permits(limit) ||
	    !ipm_ea01_begin_handoff(&receiver->scope)) {
		discard(receiver);
		return denied;
	}

	ipm_network_charge(&receiver->registration, &policy->packets, &policy->bytes, grant.length);
	const ipm_cbor_span_t bytes = {receiver->snapshot, receiver->length};
	if (policy->track) {
		receiver->pending = grant;
		receiver->pending_limit = limit;
		receiver->record = record;
		policy->track(policy->context, &grant, bytes);
		discard(receiver);
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	}
	policy->deliver(policy->context, &grant, bytes);
	discard(receiver);
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static bool bind_receiver(ipm_network_receiver_t *receiver, const ipm_receive_policy_t *policy,
				  const ipm_ea01_scope_config_t *registration, const ipm_network_open_policy_t *opening) {
	if (!receiver || receiver->bound || receiver->closed || receiver->version || receiver->length ||
	    !policy || !ipm_network_valid_open(opening, policy->endpoint) || !valid_ref(policy->adapter) || !valid_ref(policy->endpoint) || !valid_ref(policy->buffer) ||
	    !policy->port || !ipm_network_address_valid(&policy->address) || !policy->bytes || !policy->packets ||
	    !policy->authorize || !registration || registration->query || registration->delegation ||
	    receiver->record || receiver->cancelling || receiver->pending.serial ||
	    (policy->deliver ? (policy->track || policy->poll) :
	     (!policy->track || !policy->poll || !registration->reference_epoch)) ||
	    registration->controls.count != 1 || !registration->controls.records || registration->controls.records->closed ||
	    !same_ref(registration->controls.records->target, policy->endpoint) ||
	    !separate((ipm_region_t){receiver, sizeof(*receiver)}, registration, policy->limit) ||
	    (policy->close_limit && !separate((ipm_region_t){receiver, sizeof(*receiver)}, registration,
					      policy->close_limit))) return false;

	ipm_ea01_scope_config_t config = *registration;
	config.issue = receive;
	config.context = receiver;
	config.controls.close = close_receiver;
	config.controls.observe = stopped;
	config.controls.context = receiver;
	const ipm_receive_policy_t fixed = *policy;
	if (!ipm_ea01_bind(&receiver->scope, &config)) return false;
	receiver->scope.ordered_stop = true;
	receiver->policy = fixed;
	receiver->registered_buffer = fixed.buffer;
	ipm_network_registration_t *slot = &receiver->registration;
	slot->route = (ipm_network_route_t){
		.scope = config.scope, .owner = config.owner, .recipient = config.recipient,
		.reference_epoch = config.reference_epoch, .endpoint = fixed.endpoint, .adapter = fixed.adapter,
		.direction = IpmInbound, .port = fixed.port, .bytes = fixed.bytes, .packets = fixed.packets};
	slot->route.address = fixed.address;
	slot->charged_packets = slot->charged_bytes = 0;
	slot->current = receiver_current;
	slot->active = !opening;
	if (opening) {
		slot->policy = *opening;
		receiver->scope.created = created;
	}
	receiver->bound = true;
	return true;
}

bool ipm_network_bind_receiver(ipm_network_receiver_t *receiver, const ipm_receive_policy_t *policy,
			       const ipm_ea01_scope_config_t *registration) {
	return bind_receiver(receiver, policy, registration, NULL);
}

bool ipm_network_reserve_receiver(ipm_network_receiver_t *receiver, const ipm_receive_policy_t *policy,
				  const ipm_ea01_scope_config_t *registration, const ipm_network_open_policy_t *opening) {
	return opening && bind_receiver(receiver, policy, registration, opening);
}
