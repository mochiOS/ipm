/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device_review.h"
#include "input.h"
#include "display.h"
#include "ipm_endian.h"
#include "memory_claim.h"
#include "ea01_ref.h"

/* mBoot の検査開始時刻の差。前回の応答にかかった時間は加算しない。 */
enum { ReviewIntervalMs = 5000, ReviewTimeoutMs = 2 * ReviewIntervalMs };

/* 表示は System が書き、入力は System が読む。両端の世代も一致させる。 */
static bool same_parties(const ipm_frame_slot_t *slot, const ipm_device_contract_t *contract) {
	const ipm_ea01_ref_t system = {1, 1};
	const ipm_ea01_ref_t driver = {contract->driver.id, contract->driver.generation};
	if (!valid_ref(driver) || driver.id == system.id || contract->profile.generation != 1)
		return false;

	if (contract->profile.id == IpmDisplayProfile)
		return same_ref(slot->writer, system) && same_ref(slot->reader, driver);

	return contract->profile.id == IpmInputProfile &&
	       same_ref(slot->writer, driver) && same_ref(slot->reader, system);
}

/* 公開時の検査窓は既に解除されている。予約の同一性だけを検査し、内容は読まない。 */
static bool same_share(const ipm_device_share_t *share, const ipm_device_lease_t *lease, size_t bytes) {
	const ipm_memory_policy_t *memory = share->memory;
	const ipm_frame_slot_t *slot = share->slot;
	if (!memory || !slot || !lease || !bytes || memory->gate_closed ||
	    memory->allocation != slot || slot->owner != memory || slot->closing ||
	    slot->mode != IpmFixedRegion || !ipm_current_backings(memory)) return false;

	const ipm_frame_ticket_t ticket = share->ticket;
	if (!ticket.sequence || ticket.sequence != slot->ticket.sequence ||
	    !same_ref(ticket.domain, slot->ticket.domain) || ticket.epoch != slot->ticket.epoch ||
	    !ipm_device_unchanged(&share->lease, lease) || !same_parties(slot, &lease->contract)) return false;

	const ipm_memory_range_t claim = memory->fixed_claim;
	ipm_physical_range_t range;
	return memory->backing_count == 1 && memory->backings[0].size == bytes &&
	       claim.resource.id == share->resource.id && claim.resource.generation == share->resource.generation &&
	       claim.length == bytes && ipm_physical_range(memory, claim, &range) &&
	       range.start == share->base && (uintptr_t)slot->window == range.start &&
	       slot->first == range.start >> 12 && slot->last == (range.end - 1) >> 12;
}

bool ipm_device_record_share(ipm_device_share_t *share, const ipm_memory_policy_t *memory,
			     const ipm_device_lease_t *lease, size_t bytes) {
	if (!share || share->memory || !memory || !memory->allocation || !lease) return false;
	const ipm_frame_slot_t *slot = memory->allocation;
	const ipm_device_share_t initial = {
		.memory = memory, .slot = slot, .ticket = slot->ticket, .resource = memory->fixed_claim.resource,
		.lease = *lease, .base = (uintptr_t)slot->window};
	if (!same_share(&initial, lease, bytes)) return false;

	*share = initial;
	return true;
}

/* 両機器と共有先を一括で検査する。どれか一つでも拒否したら前回の記録を保つ。 */
bool ipm_device_review(ipm_device_review_t *last, const uint8_t *page, size_t size,
		       const ipm_device_lease_t *display, const ipm_device_lease_t *input,
		       size_t display_bytes) {
	const size_t body = ipm_review_bytes(display, input) - 8;
	_Static_assert(16 + 5 * IpmDeviceWindowBytes == IpmDeviceReviewBody, "device review size");
	if (!last || !page || size != body + 8 || (!display && !input) ||
	    !last->boot_epoch || ipm_read_le64(page + body) != last->boot_epoch ||
	    (display && display->contract.profile.id != IpmDisplayProfile) || last->serial == UINT64_MAX)
		return false;

	const uint64_t serial = ipm_read_le64(page);
	const uint64_t elapsed = ipm_read_le64(page + 8);
	if (serial != last->serial + 1 || elapsed <= last->elapsed_ms) return false;

	const uint64_t interval = elapsed - last->elapsed_ms;
	if (interval < ReviewIntervalMs || interval >= ReviewTimeoutMs) return false;

	const uint8_t *policy = page + 16;
	const ipm_device_lease_t *leases[] = {display, input};
	const ipm_device_share_t *shares[] = {&last->display, &last->input};
	const size_t sizes[] = {display_bytes, IpmInputBytes};
	if ((!display && display_bytes) || (display && input &&
	    display->contract.expires != input->contract.expires)) return false;

	for (size_t i = 0; i < 2; ++i) {
		if (!leases[i]) {
			if (shares[i]->memory) return false;
			continue;
		}
		const size_t span = ipm_window_bytes(leases[i]->contract.window_version);
		if (!same_share(shares[i], leases[i], sizes[i]) ||
		    !ipm_device_recheck_window(leases[i], policy, policy + span, span, elapsed)) return false;
		policy += 2 * span;
	}

	/* 初回登録と同じ順序で共有設定を検証し、未使用の末尾は必ずゼロ。 */
	if (display) {
		if (!ipm_display_check_plan(policy, IpmDisplayPlanBytes, display, display_bytes)) return false;
		policy += IpmDisplayPlanBytes;
	}
	if (input) {
		if (!ipm_input_check_plan(policy, IpmInputPlanBytes, input)) return false;
		policy += IpmInputPlanBytes;
	}
	while (policy < page + body) if (*policy++) return false;

	last->serial = serial;
	last->elapsed_ms = elapsed;
	return true;
}
