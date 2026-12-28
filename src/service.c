/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "service.h"
#include "ea01_ref.h"

bool ipm_service_register(ipm_service_t *service, uint64_t epoch, ipm_ea01_ref_t ref) {
	if (!service || service->active || service->channel || !epoch || !valid_ref(ref)) return false;

	if (!service->epoch) {
		if (service->ref.id || service->ref.generation || ref.generation != 1) return false;
	} else if (service->epoch != epoch || service->ref.id != ref.id ||
		   service->ref.generation == UINT64_MAX || ref.generation != service->ref.generation + 1) {
		return false;
	}

	*service = (ipm_service_t){.ref = ref, .epoch = epoch, .active = true};
	return true;
}

bool ipm_service_unregister(ipm_service_t *service, ipm_ea01_ref_t ref) {
	if (!service || !service->active || !same_ref(service->ref, ref)) return false;

	/* 未確定の受領票は旧世代に残し、停止を確認するまで次の登録を禁止する。 */
	if (service->channel && !ipm_ipc_stop(service->channel)) return false;
	service->channel = NULL;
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

bool ipm_service_bind(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_ipc_t *channel,
		      const ipm_ipc_policy_t *policy, const ipm_ea01_scope_config_t *source,
		      const ipm_ea01_scope_config_t *target, ipm_ea01_ref_t send, ipm_ea01_ref_t receive) {
	if (!service || !service->active || service->channel || !same_ref(service->ref, ref)) return false;

	const uint64_t generation = ref.generation;
	if (!policy || policy->channel.generation != generation || policy->buffer.generation != generation ||
	    !valid_ref(send) || !valid_ref(receive) || same_ref(send, receive) ||
	    send.generation != generation || receive.generation != generation ||
	    !fresh_side(source, service->epoch, generation) || !fresh_side(target, service->epoch, generation)) return false;

	if (!ipm_ipc_bind(channel, policy, source, target)) return false;
	channel->send_authority = send;
	channel->receive_authority = receive;
	service->channel = channel;
	return true;
}
