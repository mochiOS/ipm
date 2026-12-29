/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_OFFER_H
#define IPM_PROCESS_OFFER_H

#include "ea01_pending.h"

enum {
	ApplicationRegion = 22, ApplicationTransfer = 27, ApplicationResource = 28,
	ApplicationMap = 29, ApplicationMapping = 30, SeparateRegion = 33
};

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

	memcpy(root->offer_digest, page, sizeof(root->offer_digest));
	slot->claim = (ipm_share_candidate_t){
		.transfer = slot->grant, .lineage = {{submit->authority, 1}}, .count = 1};
	slot->serial = submit->serial;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static bool matches_offer(const struct process_root *root, const ipm_ea01_submit_t *submit) {
	const ipm_share_slot_t *slot = &root->share;
	const ipm_memory_transfer_t *claim = &slot->claim.transfer;
	if (!submit->serial || submit->delegated || !ipm_memory_is_map(submit) ||
	    !same_ref(submit->scope, slot->recipient_scope) || !same_ref(submit->principal, root->holder) ||
	    !same_ref(submit->authority, (ipm_ea01_ref_t){ApplicationMap, 1})) return false;

	ipm_memory_mapping_t map = {0};
	return slot->claim.count == 1 && same_ref(claim->sender, slot->grant.sender) &&
	       same_ref(claim->recipient, root->holder) && same_ref(claim->region, slot->grant.region) &&
	       claim->version == slot->grant.version && claim->rights == IpmMemoryRead &&
	       claim->extent.resource.id == ApplicationResource && claim->extent.resource.generation == root->epoch &&
	       claim->extent.start == 0 && claim->extent.length == WindowSize &&
	       ipm_read_mapping(submit->arguments, &map) &&
	       same_ref(map.space, (ipm_ea01_ref_t){3, root->epoch}) &&
	       same_ref(map.region, wire_ref(claim->region, root->epoch)) &&
	       map.gpa == 0x32000 && !map.offset && map.length == WindowSize && map.rights == IpmMemoryRead;
}

static ipm_ea01_result_t accept_offer(void *context, const ipm_ea01_submit_t *submit) {
	struct process_root *root = context;
	const uint64_t serial = root->share.serial;
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (!serial || root->share.closed || root->map_serial || root->control.closed ||
	    root->phase != ProcessRunning || !process_pair(root, ThreadRunning) ||
	    !ipm_ea01_pending(&root->acceptance, submit) || !matches_offer(root, submit)) return denied;

	/* 凍結した全ページと受信要求の両方が一致してから公開する。 */
	const ipm_observation_t view = {.request = submit};
	if (call3(InspectProcessShare, root->epoch, root->template.id, serial) != 0 ||
	    memcmp(page, root->offer_digest, sizeof(root->offer_digest)) ||
	    ipm_boot_check_request(root->rules, &root->state, &root->state, &view) != IpmPolicyPass ||
	    !ipm_ea01_begin_handoff(&root->acceptance) ||
	    call3(PublishProcessShare, root->epoch, root->template.id, serial) != 0) return denied;

	root->map_serial = submit->serial;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* 領域の提供と System への割り当ては別の寿命を持つ。参照は受信側にだけ返す。 */
static ipm_ea01_ref_t created_application_mapping(void *context, const ipm_ea01_submit_t *submit,
						 ipm_ea01_source_t source) {
	struct process_root *root = context;
	const ipm_ea01_ref_t hidden = {0};
	if (!same_ref(source.principal, root->holder) ||
	    !same_ref(source.reply_endpoint, root->acceptance.config.recipient) ||
	    !submit->serial || root->map_serial != submit->serial) return hidden;

	ipm_ea01_end_handoff(&root->acceptance);
	if (!ipm_ea01_begin_observation(&root->scope)) return hidden;
	if (!ipm_ea01_begin_observation(&root->offer)) {
		ipm_ea01_finish_receive(&root->scope);
		return hidden;
	}

	const bool disclose = !root->control.closed && root->phase == ProcessRunning &&
		process_pair(root, ThreadRunning) && root->share.serial && !root->share.closed &&
		ipm_ea01_begin_handoff(&root->scope) && ipm_ea01_begin_handoff(&root->offer) &&
		ipm_ea01_begin_handoff(&root->acceptance);
	ipm_ea01_finish_receive(&root->offer);
	ipm_ea01_finish_receive(&root->scope);
	return disclose ? (ipm_ea01_ref_t){ApplicationMapping, 1} : hidden;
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

static bool bind_share_side(struct process_root *root, ipm_ea01_scope_t *scope,
			    ipm_ea01_scope_config_t config, ipm_ea01_issue_fn issue) {
	config.controls.records->target = root->share.grant.region;
	config.issue = issue;
	config.context = root;
	config.controls.context = root;
	config.controls.close = cancel_offer;
	config.controls.observe = observe_offer;
	if (!ipm_ea01_bind(scope, &config) || !ipm_ea01_independent(&root->scope, scope)) return false;
	scope->ordered_stop = true;
	return true;
}

static bool bind_process_offer(struct process_root *root) {
	static struct process_endpoint child, parent;
	const bool separate = process_ipc.bound;
	ipm_ea01_scope_config_t receiver = process_endpoint(&parent, root->epoch, separate ? ParentSharePort : ParentPort);
	ipm_ea01_scope_config_t config = process_endpoint(&child, root->epoch, separate ? ChildSharePort : ChildPort);
	if (separate) {
		child.control.id = (ipm_ea01_ref_t){34, 1};
		parent.control.id = (ipm_ea01_ref_t){35, 1};
	}

	root->share = (ipm_share_slot_t){
		.scope = config.scope, .recipient_scope = receiver.scope,
		.grant = {.sender = config.owner, .recipient = root->holder,
			  .region = {separate ? SeparateRegion : ApplicationRegion, 1}, .version = 1,
			  .extent = {{ApplicationResource, root->epoch}, 0, WindowSize}, .rights = IpmMemoryRead}};
	if (!bind_share_side(root, &root->offer, config, request_share) ||
	    !bind_share_side(root, &root->acceptance, receiver, accept_offer) ||
	    !ipm_ea01_independent(&root->offer, &root->acceptance)) return false;

	/* 通信路ごとに要求台帳と停止記録を分離する。 */
	if (separate && (!ipm_ea01_independent(&root->offer, &process_ipc.source) ||
			 !ipm_ea01_independent(&root->offer, &process_ipc.target) ||
			 !ipm_ea01_independent(&root->acceptance, &process_ipc.source) ||
			 !ipm_ea01_independent(&root->acceptance, &process_ipc.target))) return false;

	root->acceptance.created = created_application_mapping;
	return true;
}

#endif
