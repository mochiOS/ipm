/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory_internal.h"
#include "clock_page.h"
#include "ea01.h"
#include "ea01_ref.h"
#include "region.h"

static bool close_directory(void *context, ipm_ea01_ref_t target) {
	ipm_directory_t *directory = context;
	if (!same_ref(directory->slot->policy.directory, target)) return false;
	__atomic_store_n(&directory->closed, true, __ATOMIC_RELEASE);
	return true;
}

static ipm_ea01_control_phase_t stop_status(void *context, ipm_ea01_ref_t target) {
	const ipm_directory_t *directory = context;
	if (!directory->closed || !same_ref(directory->slot->policy.directory, target)) return IpmEa01ControlBlocked;

	/* 受付の遮断だけでは、保存先での変更が止まったことを証明できない。 */
	const ipm_directory_slot_t *slot = directory->slot;
	for (size_t i = 0; i < slot->count; ++i) {
		const ipm_ea01_record_t *record = &slot->records[i];
		if (record->serial && record->result.phase == IpmEa01IssuedUnknown)
			return IpmEa01ControlQuarantined;
	}
	return IpmEa01ControlStopped;
}

/* 停止要求の振り分け中も件数の上限を検査する。行そのものは受付側だけで参照する。 */
bool ipm_directory_registered(const ipm_directory_t *directory) {
	const ipm_directory_slot_t *slot = directory->slot;
	const ipm_ea01_scope_config_t *receiver = &directory->scope.config;
	if (!slot || !slot->count || slot->directory != directory || !directory->scope.ordered_stop)
		return false;
	if (__atomic_load_n(&directory->count, __ATOMIC_RELAXED) > slot->capacity) return false;
	if (receiver->query || receiver->delegation || receiver->disclosure) return false;
	if (slot->policy.rule != (slot->rule.parent.id ? &slot->rule : NULL)) return false;

	return slot->reference_epoch == receiver->reference_epoch &&
	       same_ref(slot->scope, receiver->scope) && same_ref(slot->owner, receiver->owner) &&
	       same_ref(slot->recipient, receiver->recipient) && receiver->context == directory &&
	       directory->scope.created == (slot->policy.disclose ? ipm_directory_created : NULL) &&
	       receiver->issue == ipm_directory_issue && receiver->controls.context == directory &&
	       receiver->controls.close == close_directory && receiver->controls.observe == stop_status &&
	       slot->records == receiver->records && slot->count == receiver->count &&
	       slot->envelopes == receiver->envelopes && slot->bytes == receiver->envelope_capacity &&
	       directory->scope.envelope_stride == slot->bytes / slot->count &&
	       receiver->controls.count == 1 && slot->stop == receiver->controls.records &&
	       same_ref(slot->control, slot->stop->id) && same_ref(slot->policy.directory, slot->stop->target) &&
	       same_ref(slot->stopper, slot->stop->stopper) && same_ref(slot->observer, slot->stop->observer);
}

enum { RegionCount = 6 };

static void regions(const ipm_directory_slot_t *slot, ipm_region_t out[RegionCount]) {
	out[0] = (ipm_region_t){slot->directory, sizeof(*slot->directory)};
	out[1] = (ipm_region_t){slot->entries, slot->capacity * sizeof(*slot->entries)};
	out[2] = (ipm_region_t){slot->records, slot->count * sizeof(*slot->records)};
	out[3] = (ipm_region_t){slot->envelopes, slot->bytes};
	out[4] = (ipm_region_t){slot->stop, sizeof(*slot->stop)};
	/* 時刻ページは共有できるが、読み取り履歴と失効状態は親ごとに分ける。 */
	out[5] = (ipm_region_t){slot->policy.limit, slot->policy.limit ? sizeof(*slot->policy.limit) : 0};
}

static bool independent(const ipm_directory_slot_t *saved, const ipm_directory_slot_t *slot,
			const ipm_region_t *incoming) {
	if (saved->policy.directory.id == slot->policy.directory.id || saved->scope.id == slot->scope.id ||
	    saved->control.id == slot->control.id ||
	    !ipm_separate(saved->policy.first_file, saved->capacity, slot->policy.first_file, slot->capacity))
		return false;

	ipm_region_t reserved[RegionCount];
	regions(saved, reserved);
	for (size_t i = 0; i < RegionCount; ++i) {
		if (!ipm_disjoint(incoming[i], reserved, RegionCount)) return false;
	}
	return true;
}

/* 受付の初期化は台帳を消去するため、領域の競合は初期化前にすべて調べる。 */
static bool available(const ipm_directory_catalog_t *catalog, const ipm_directory_slot_t *slot) {
	if (catalog->capacity > SIZE_MAX / sizeof(*catalog->slots)) return false;
	const ipm_region_t table[] = {
		{catalog, sizeof(*catalog)}, {catalog->slots, catalog->capacity * sizeof(*catalog->slots)}};
	if (!ipm_disjoint(table[1], table, 1)) return false;

	ipm_region_t incoming[RegionCount];
	regions(slot, incoming);
	for (size_t i = 0; i < RegionCount; ++i) {
		if (!ipm_disjoint(incoming[i], incoming, i) || !ipm_disjoint(incoming[i], table, 2)) return false;
	}
	for (size_t i = 0; i < catalog->count; ++i) {
		if (!independent(&catalog->slots[i], slot, incoming)) return false;
	}
	return true;
}

bool ipm_directory_bind(ipm_directory_catalog_t *catalog, ipm_directory_t *directory,
			const ipm_directory_policy_t *policy, ipm_directory_entry_t *entries,
			size_t capacity, const ipm_ea01_scope_config_t *receiver) {
	if (!catalog || !catalog->slots || catalog->count >= catalog->capacity ||
	    !directory || directory->slot || directory->count || directory->version || directory->closed ||
	    !policy || !valid_ref(policy->directory) ||
	    !policy->authorize || !policy->can_unlink || !entries || !capacity || !policy->first_file ||
	    capacity - 1 > UINT64_MAX - policy->first_file || !receiver || receiver->query ||
	    receiver->delegation || !receiver->records || !receiver->count || !receiver->envelopes ||
	    receiver->envelope_capacity < receiver->count ||
	    receiver->controls.count != 1 || !receiver->controls.records || receiver->controls.records->closed ||
	    capacity > SIZE_MAX / sizeof(*entries) || receiver->count > SIZE_MAX / sizeof(*receiver->records) ||
	    !same_ref(receiver->controls.records->target, policy->directory))
		return false;

	ipm_directory_slot_t slot = {
		.directory = directory, .policy = *policy, .scope = receiver->scope,
		.owner = receiver->owner, .recipient = receiver->recipient,
		.reference_epoch = receiver->reference_epoch,
		.stopper = receiver->controls.records->stopper, .observer = receiver->controls.records->observer,
		.control = receiver->controls.records->id, .stop = receiver->controls.records,
		.capacity = capacity, .entries = entries,
		.records = receiver->records, .count = receiver->count,
		.envelopes = receiver->envelopes, .bytes = receiver->envelope_capacity};
	if (!available(catalog, &slot)) return false;

	if (policy->rule && (!policy->handoff || !same_ref(policy->rule->parent, policy->directory) ||
			     !same_ref(policy->rule->system, receiver->owner) ||
			     policy->rule->file.id < policy->first_file ||
			     policy->rule->file.id - policy->first_file >= capacity))
		return false;

	if (policy->rule) slot.rule = *policy->rule;
	ipm_ea01_scope_config_t config = *receiver;
	config.issue = ipm_directory_issue;
	config.context = directory;
	config.controls.close = close_directory;
	config.controls.observe = stop_status;
	config.controls.context = directory;
	if (!ipm_ea01_bind(&directory->scope, &config)) return false;

	directory->scope.ordered_stop = true;
	if (policy->disclose) directory->scope.created = ipm_directory_created;
	directory->slot = &catalog->slots[catalog->count];
	ipm_directory_slot_t *stored = &catalog->slots[catalog->count];
	*stored = slot;
	if (slot.policy.rule) stored->policy.rule = &stored->rule;
	catalog->count++;
	return true;
}

size_t ipm_directory_receive(const ipm_directory_catalog_t *catalog, ipm_ea01_source_t source,
			     const uint8_t *frame, size_t size, uint8_t *reply, size_t capacity) {
	ipm_frame_header_t header;
	ipm_ea01_ref_t ref;
	if (!catalog || !catalog->slots || catalog->count > catalog->capacity ||
	    !request_reference(frame, size, &header, &ref))
		return 0;

	/* 停止は親、停止状態の照会は制御番号、それ以外は受付番号で選択する。 */
	for (size_t i = 0; i < catalog->count; ++i) {
		const ipm_directory_slot_t *slot = &catalog->slots[i];
		ipm_ea01_ref_t target = slot->scope;
		if (header.kind == IpmEa01ControlStop) target = slot->policy.directory;
		if (header.kind == IpmEa01ControlStatus) target = slot->control;
		if (!same_ref(wire_ref(target, slot->reference_epoch), ref)) continue;
		if (slot->directory->slot != slot || !ipm_directory_registered(slot->directory)) return 0;
		return ipm_ea01_receive(&slot->directory->scope, source, frame, size, reply, capacity);
	}
	return 0;
}
