/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "service.h"
#include "boot_policy.h"
#include "ea01_gate.h"
#include "ea01_pending.h"
#include "ea01_ref.h"
#include "clock_page.h"
#include "region.h"
#include "memory.h"

#include <string.h>

bool ipm_service_register(ipm_service_t *service, uint64_t epoch, ipm_ea01_ref_t ref) {
	if (!service || service->active || service->channel || !epoch || !valid_ref(ref)) return false;

	if (!service->epoch) {
		if (service->ref.id || service->ref.generation || ref.generation != 1) return false;
	} else if (service->epoch != epoch || service->ref.id != ref.id ||
		   service->ref.generation == UINT64_MAX || ref.generation != service->ref.generation + 1) {
		return false;
	}

	service->ref = ref;
	service->epoch = epoch;
	service->active = true;
	return true;
}

bool ipm_service_unregister(ipm_service_t *service, ipm_ea01_ref_t ref) {
	if (!service || !service->active || !same_ref(service->ref, ref)) return false;

	/* 未確定の受領票は旧世代に残し、停止を確認するまで次の登録を禁止する。 */
	if (service->channel) {
		if (!ipm_ipc_retire(service->channel)) return false;
		service->channel->previous = service->retired;
		service->retired = service->channel;
		service->channel = NULL;
	}
	service->active = false;
	return true;
}

/* 登録権限の停止は、既に確定したサービスの寿命や通信権限を変更しない。 */
static bool close_renewal(void *context, ipm_ea01_ref_t target) {
	ipm_service_renewal_t *renewal = context;
	if (!same_ref(target, renewal->rule.authority)) return false;
	renewal->consumed = true;
	return true;
}

static ipm_ea01_control_phase_t renewal_status(void *context, ipm_ea01_ref_t target) {
	const ipm_service_renewal_t *renewal = context;
	return renewal->consumed && same_ref(target, renewal->rule.authority)
		? IpmEa01ControlStopped : IpmEa01ControlBlocked;
}

/* Requested は解除済みの同じ枠から直後の世代への遷移だけを許す。 */
static bool requested_renewal(const ipm_service_renewal_t *renewal, const ipm_ea01_submit_t *submit) {
	static const char operation[] = "::ipm::Service::renew";
	const ipm_service_t *service = renewal->service;
	const ipm_service_rule_t *rule = &renewal->rule;
	const ipm_ea01_scope_config_t *config = &renewal->scope.config;
	if (renewal->consumed || renewal->control.closed || submit->delegated || submit->version != 1 ||
	    !same_ref(submit->scope, rule->scope) || !same_ref(submit->principal, rule->requester.vm) ||
	    !same_ref(config->recipient, rule->requester.vm) || !same_ref(submit->authority, rule->authority) ||
	    !same_ref(renewal->control.target, rule->authority) || !same_ref(renewal->control.id, rule->control) ||
	    submit->operation.len != sizeof(operation) - 1 ||
	    memcmp(submit->operation.data, operation, sizeof(operation) - 1)) return false;

	if (service->epoch != rule->epoch || config->reference_epoch != rule->epoch ||
	    service->active || service->channel ||
	    !same_ref(service->ref, renewal->rule.previous) || service->ref.generation == UINT64_MAX) return false;

	ipm_cbor_reader_t reader = {.buf = submit->arguments.data, .len = submit->arguments.len};
	ipm_ea01_ref_t previous;
	uint64_t count;
	return ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 1 &&
	       read_ref(&reader, &previous) && ipm_cbor_finish(&reader) == IpmCborOk &&
	       same_ref(previous, wire_ref(renewal->rule.previous, service->epoch));
}

/* サービス世代は受付側で確定し、主体と資源は現在の台帳で検査する。 */
static ipm_ea01_reason_t check_renewal(const ipm_service_renewal_t *renewal, const ipm_ea01_submit_t *submit) {
	const ipm_memory_policy_t *policy = renewal->policy;
	if (!policy || policy->quarantined || !renewal->rules || policy->rules != renewal->rules)
		return IpmEa01ReasonDenied;

	const ipm_observation_t view = {.request = submit, .resources = policy};
	const ipm_certificates_t *state = &policy->registry;
	return ipm_policy_reason(ipm_boot_check_request(renewal->rules, state, state, &view));
}

static ipm_ea01_result_t issue_renewal(void *context, const ipm_ea01_submit_t *submit) {
	ipm_service_renewal_t *renewal = context;
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (!ipm_ea01_pending(&renewal->scope, submit) || !requested_renewal(renewal, submit)) return denied;

	const ipm_ea01_reason_t reason = check_renewal(renewal, submit);
	if (reason != IpmEa01ReasonNone)
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason};
	if (!ipm_ea01_begin_handoff(&renewal->scope)) return denied;

	const ipm_ea01_ref_t next = {renewal->rule.previous.id, renewal->rule.previous.generation + 1};
	if (!ipm_service_register(renewal->service, renewal->scope.config.reference_epoch, next)) return denied;
	renewal->consumed = true;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* mBoot が検証したモジュールと IPM の初期検査を通った読取り専用の宣言に限定する。 */
bool ipm_service_renewal_declared(const ipm_boot_rules_t *rules, const ipm_service_rule_t *rule) {
	if (!rule || !rule->epoch || !rule->requester.port ||
	    !valid_ref(rule->previous) || rule->previous.generation == UINT64_MAX ||
	    !valid_ref(rule->authority) || !valid_ref(rule->requester.vm) || !valid_ref(rule->scope) ||
	    !valid_ref(rule->control) || !valid_ref(rule->supervisor) ||
	    same_ref(rule->authority, rule->previous)) return false;

	if (!rules || !rules->count || rules->count > MaxBootRules ||
	    rules->initial.count > IpmInvariantCapacity || rules->external_count > IpmKindLimit - IpmExternal ||
	    rule->authority.generation != 1 || rule->requester.vm.generation != 1) return false;

	static const char name[] = "::renewal::Field";
	uint32_t kind = 0;
	for (size_t i = 0; i < rules->external_count; i++) {
		const ipm_cbor_span_t type = rules->external[i];
		if (!type.data || type.len != sizeof(name) - 1 || memcmp(type.data, name, type.len)) continue;
		if (kind) return false;
		kind = IpmExternal + i;
	}
	if (!kind) return false;

	/* 同じ型の四件を番号順に照合する。他の規則の値は使わない。 */
	enum { FirstRenewalField = 40 };
	const uint64_t values[] = {rule->previous.id, rule->previous.generation, rule->requester.vm.id, rule->authority.id};
	const size_t count = sizeof(values) / sizeof(values[0]);
	size_t index = 0;
	for (size_t i = 0; i < rules->initial.count; i++) {
		const ipm_fact_t *fact = &rules->initial.facts[i];
		if (fact->kind != kind) continue;
		if (index >= count || !ipm_external_fact(fact) || fact->ref.id != FirstRenewalField + index ||
		    fact->state != values[index]) return false;
		index++;
	}
	if (index != count) return false;

	const uint32_t required = 1u << kind;
	for (size_t i = 0; i < rules->count; i++) {
		if (rules->rules[i] && (rules->reads[i] & required) == required) return true;
	}
	return false;
}

bool ipm_service_bind_renewal(ipm_service_renewal_t *renewal, ipm_service_t *service,
			      const struct ipm_memory_policy *policy,
			      const ipm_service_rule_t *rule) {
	if (!renewal || renewal->service || !service || service->active || service->channel ||
	    !policy || policy->quarantined || !ipm_service_renewal_declared(policy->rules, rule) ||
	    service->epoch != rule->epoch || !same_ref(rule->previous, service->ref)) return false;

	for (const ipm_ipc_t *old = service->retired; old; old = old->previous) {
		if (same_ref(rule->authority, old->send_authority) || same_ref(rule->authority, old->receive_authority) ||
		    same_ref(rule->scope, old->sender.scope) || same_ref(rule->scope, old->receiver.scope) ||
		    same_ref(rule->control, old->sender.id) || same_ref(rule->control, old->receiver.id)) return false;
	}

	renewal->control = (ipm_ea01_control_record_t){
		.target = rule->authority, .id = rule->control, .stopper = rule->supervisor, .observer = rule->requester.vm};
	const ipm_ea01_scope_config_t config = {
		.scope = rule->scope, .owner = rule->requester.vm, .recipient = rule->requester.vm, .reference_epoch = rule->epoch,
		.records = renewal->records, .count = sizeof(renewal->records) / sizeof(renewal->records[0]),
		.envelopes = renewal->envelopes, .envelope_capacity = sizeof(renewal->envelopes),
		.issue = issue_renewal, .context = renewal,
		.controls = {&renewal->control, 1, close_renewal, renewal_status, renewal}};
	if (!ipm_ea01_bind(&renewal->scope, &config)) return false;
	renewal->scope.ordered_stop = true;
	renewal->policy = policy;
	renewal->rules = policy->rules;
	renewal->rule = *rule;
	renewal->service = service;
	return true;
}

/* 申請と再送は同じ起動世代・VM・ポートに限定する。確定後も元の受付で応答する。 */
size_t ipm_service_receive_renewal(ipm_service_renewal_t *renewal, uint64_t epoch,
				   ipm_ipc_peer_t peer, const uint8_t *frame, size_t size,
				   uint8_t *reply, size_t capacity) {
	if (!renewal || !renewal->service || !epoch || renewal->service->epoch != epoch) return 0;

	const ipm_service_rule_t *rule = &renewal->rule;
	const ipm_ea01_scope_config_t *config = &renewal->scope.config;
	if (rule->epoch != epoch || config->reference_epoch != epoch || config->context != renewal ||
	    rule->requester.port != peer.port || !same_ref(rule->requester.vm, peer.vm) ||
	    !same_ref(config->scope, rule->scope) || !same_ref(config->owner, peer.vm) ||
	    !same_ref(config->recipient, peer.vm)) return 0;

	const ipm_ea01_source_t source = {config->owner, config->recipient};
	return ipm_ea01_receive(&renewal->scope, source, frame, size, reply, capacity);
}

/* 固定枠では端点・受付・停止記録をサービスと同じ世代で発行する。 */
static bool fresh_side(const ipm_ea01_scope_config_t *side, uint64_t epoch, uint64_t generation) {
	return side && side->reference_epoch == epoch && side->scope.generation == generation &&
	       side->owner.generation == generation && side->recipient.generation == generation &&
	       side->controls.count == 1 &&
	       side->controls.records && side->controls.records->id.generation == generation &&
	       side->controls.records->stopper.generation == generation &&
	       side->controls.records->observer.generation == generation;
}

/* 旧世代の可変設定ではなく、登録時に固定した範囲を参照する。 */
static bool separate_channel(const ipm_region_t *regions, size_t count, const ipm_ipc_t *old) {
	const ipm_ipc_endpoint_t *from = &old->sender, *to = &old->receiver;
	const ipm_region_t reserved[] = {
		{old, sizeof(*old)}, {old->storage, old->capacity},
		{from->records, from->count * sizeof(*from->records)}, {from->envelopes, from->capacity},
		{from->control, sizeof(*from->control)},
		{to->records, to->count * sizeof(*to->records)}, {to->envelopes, to->capacity},
		{to->control, sizeof(*to->control)},
		{old->policy.limit, old->policy.limit ? sizeof(*old->policy.limit) : 0}};
	for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); ++i) {
		if (!ipm_disjoint(reserved[i], regions, count)) return false;
	}
	return true;
}

/* 受付の初期化は通番を消去する。両端とも書き込み前に全世代と照合する。 */
static bool fresh_storage(const ipm_service_t *service, const ipm_ipc_t *channel,
			  const ipm_ipc_policy_t *policy, const ipm_ea01_scope_config_t *source,
			  const ipm_ea01_scope_config_t *target) {
	if (source->count > SIZE_MAX / sizeof(*source->records) ||
	    target->count > SIZE_MAX / sizeof(*target->records)) return false;

	const ipm_region_t regions[] = {
		{service, sizeof(*service)}, {channel, sizeof(*channel)}, {policy->storage, policy->capacity},
		{source->records, source->count * sizeof(*source->records)},
		{source->envelopes, source->envelope_capacity},
		{source->controls.records, sizeof(*source->controls.records)},
		{target->records, target->count * sizeof(*target->records)},
		{target->envelopes, target->envelope_capacity},
		{target->controls.records, sizeof(*target->controls.records)},
		{policy->limit, policy->limit ? sizeof(*policy->limit) : 0}};
	const size_t count = sizeof(regions) / sizeof(regions[0]);
	for (size_t i = 1; i < count; ++i) {
		if (!ipm_disjoint(regions[i], regions, i)) return false;
	}

	for (const ipm_ipc_t *old = service->retired; old; old = old->previous) {
		if (!separate_channel(regions, count, old)) return false;
	}
	return true;
}

bool ipm_service_bind(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_ipc_t *channel,
		      const ipm_ipc_policy_t *policy, const ipm_ea01_scope_config_t *source,
		      const ipm_ea01_scope_config_t *target, ipm_ea01_ref_t send, ipm_ea01_ref_t receive) {
	if (!service || !service->active || service->channel || !same_ref(service->ref, ref)) return false;

	const uint64_t generation = ref.generation;
	if (!policy || policy->channel.generation != generation || policy->buffer.generation != generation ||
	    !valid_ref(send) || !valid_ref(receive) || same_ref(send, receive) ||
	    send.generation != generation || receive.generation != generation ||
	    !fresh_side(source, service->epoch, generation) || !fresh_side(target, service->epoch, generation)) return false;

	if (!fresh_storage(service, channel, policy, source, target) ||
	    !ipm_ipc_bind(channel, policy, source, target)) return false;
	channel->send_authority = send;
	channel->receive_authority = receive;
	service->channel = channel;
	return true;
}

static ipm_ipc_t *live_channel(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch) {
	if (!service || !service->active || !same_ref(ref, service->ref) || service->epoch != epoch)
		return NULL;

	ipm_ipc_t *ipc = service->channel;
	if (!ipc || !ipc->bound || ipc->retired || __atomic_load_n(&ipc->closed, __ATOMIC_ACQUIRE) ||
	    ipc->channel.generation != ref.generation || ipc->sender.epoch != epoch || ipc->receiver.epoch != epoch)
		return NULL;
	return ipc;
}

bool ipm_service_attach(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch,
			ipm_ipc_peer_t client, ipm_ipc_peer_t server) {
	ipm_ipc_t *ipc = live_channel(service, ref, epoch);
	return ipm_ipc_attach(ipc, client, server);
}

/* 主体と返信先は登録時の値に限る。要求の内容と権限は通常の IPC 受付で検査する。 */
size_t ipm_service_receive(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch,
			   ipm_ipc_peer_t peer, const uint8_t *frame, size_t size,
			   uint8_t *reply, size_t capacity) {
	ipm_ipc_t *ipc = live_channel(service, ref, epoch);
	const ipm_ipc_endpoint_t *side = ipm_ipc_resolve(ipc, epoch, peer);
	if (!side) return 0;

	const bool sender = side == &ipc->sender;
	const ipm_ea01_source_t source = {side->owner, side->recipient};
	if (!sender && ipc->awaiting) ipm_ipc_poll(ipc);
	return ipm_ipc_receive(ipc, sender ? &ipc->source : &ipc->target, source, frame, size, reply, capacity);
}

bool ipm_service_replace(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_ipc_peer_t peer,
			 ipm_ipc_update_t update) {
	ipm_ipc_t *ipc = live_channel(service, ref, update.epoch);
	if (!ipc || ipm_ipc_resolve(ipc, update.epoch, peer) != &ipc->sender) return false;

	const ipm_ea01_source_t source = {ipc->sender.owner, ipc->sender.recipient};
	return ipm_ipc_replace(ipc, source, update);
}
