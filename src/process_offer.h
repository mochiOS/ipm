/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_OFFER_H
#define IPM_PROCESS_OFFER_H

#include "ea01_pending.h"

enum { ApplicationRegion = 22, ApplicationTransfer = 27, ApplicationResource = 28 };

/* 申請の記録と実ページの公開は別の操作。ここでは System の割り当てを変更しない。 */
static ipm_ea01_result_t request_share(void *context, const ipm_ea01_submit_t *submit) {
	struct process_root *root = context;
	ipm_share_slot_t *slot = &root->share;
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (root->phase != ProcessRunning || root->control.closed || !process_pair(root, ThreadRunning) ||
	    slot->closed || slot->serial || !same_ref(submit->scope, slot->scope) ||
	    !same_ref(submit->principal, slot->grant.sender) ||
	    !same_ref(submit->authority, (ipm_ea01_ref_t){ApplicationTransfer, 1}) ||
	    !ipm_ea01_pending(&root->offer, submit) ||
	    !ipm_memory_share_arguments(submit, &slot->grant, root->epoch)) return denied;

	const ipm_observation_t view = {.request = submit};
	if (ipm_boot_check_request(root->rules, &root->state, &root->state, &view) != IpmPolicyPass ||
	    !ipm_ea01_begin_handoff(&root->offer)) return denied;

	/* 応答待ちの実行主体と予約時の物理ページを mBoot が確認してから確定する。 */
	if (call3(ReserveProcessShare, root->epoch, root->template.id, submit->serial) != 0) return denied;

	slot->claim = (ipm_share_candidate_t){
		.transfer = slot->grant, .lineage = {{submit->authority, 1}}, .count = 1};
	slot->serial = submit->serial;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static bool cancel_offer(void *context, ipm_ea01_ref_t target) {
	struct process_root *root = context;
	if (!same_ref(target, root->share.grant.region)) return false;
	root->share.closed = true;
	return true;
}

static ipm_ea01_control_phase_t observe_offer(void *context, ipm_ea01_ref_t target) {
	const struct process_root *root = context;
	if (!root->share.closed || !same_ref(target, root->share.grant.region))
		return IpmEa01ControlBlocked;
	if (!root->share.serial) return IpmEa01ControlStopped;

	if (call3(CloseProcessShare, root->epoch, root->template.id, root->share.serial) != 0)
		return IpmEa01ControlDraining;
	if (root->offer.retired_through >= root->share.serial) {
		static const char cancelled[] = "IPM application offer cancelled\n";
		call(Console, (uintptr_t)cancelled, sizeof(cancelled) - 1);
	}
	return IpmEa01ControlStopped;
}

static bool bind_process_offer(struct process_root *root) {
	static struct process_endpoint child;
	ipm_ea01_scope_config_t config = process_endpoint(&child, root->epoch, ChildPort);
	root->share = (ipm_share_slot_t){
		.scope = config.scope,
		.grant = {.sender = config.owner, .recipient = root->holder,
			  .region = {ApplicationRegion, 1}, .version = 1,
			  .extent = {{ApplicationResource, root->epoch}, 0, WindowSize}, .rights = IpmMemoryRead}};
	child.control.target = root->share.grant.region;
	config.issue = request_share;
	config.context = root;
	config.controls.context = root;
	config.controls.close = cancel_offer;
	config.controls.observe = observe_offer;
	if (!ipm_ea01_bind(&root->offer, &config) || !ipm_ea01_independent(&root->scope, &root->offer))
		return false;
	root->offer.ordered_stop = true;
	return true;
}

#endif
