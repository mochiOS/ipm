/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "service.h"
#include "ea01_ref.h"
#include "clock_page.h"
#include "region.h"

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
