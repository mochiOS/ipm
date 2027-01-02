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

/* 検査結果だけではマッピングを作らない。更新や停止をまたいで再利用しない。 */
bool ipm_display_buffer_check(const ipm_device_review_t *review, const ipm_device_lease_t *lease,
                              ipm_ea01_ref_t caller, const ipm_display_buffer_t *request,
                              const ipm_display_isolation_t *isolation, uint64_t now) {
	if (!review || !lease || !request || !isolation || !review->boot_epoch || !review->serial ||
	    now < review->elapsed_ms || now - review->elapsed_ms >= ReviewTimeoutMs ||
	    isolation->boot_epoch != review->boot_epoch || isolation->serial != review->serial ||
	    isolation->sequence != lease->sequence || !lease->window_requester ||
	    isolation->requester != lease->window_requester || !isolation->exclusive ||
	    !isolation->remapped || !isolation->interrupts_isolated)
		return false;

	const ipm_device_contract_t *contract = &lease->contract;
	const ipm_device_share_t *share = &review->display;
	if (contract->profile.id != IpmDisplayProfile || !valid_ref(caller) ||
	    caller.id != contract->driver.id || caller.generation != contract->driver.generation ||
	    !share->memory || share->memory->quarantined ||
	    !share->memory->backings || share->memory->backing_count != 1 ||
	    !same_share(share, lease, share->memory->backings[0].size))
		return false;

	const uint64_t limit = contract->access.dma_bytes;
	if (!request->bytes || ((request->offset | request->bytes) & 4095) ||
	    request->offset >= limit || request->bytes > limit - request->offset ||
	    request->expires <= now || request->expires > contract->expires ||
	    request->expires - review->elapsed_ms > ReviewTimeoutMs ||
	    request->offset != isolation->offset || request->bytes != isolation->bytes ||
	    request->expires != isolation->expires || request->purpose != isolation->purpose)
		return false;

	uint32_t rights;
	switch (request->purpose) {
	case IpmScanout: rights = IpmMemoryRead; break;
	case IpmRenderTarget: rights = IpmMemoryRead | IpmMemoryWrite; break;
	default: return false;
	}
	return isolation->permissions == rights && (contract->access.dma_permissions & rights) == rights;
}

/* 両機器と共有先を一括で検査する。どれか一つでも拒否したら前回の記録を保つ。 */
static bool review(ipm_device_review_t *last, const uint8_t *page, size_t size,
		   const ipm_device_lease_t *leases[2], const ipm_device_share_t *shares[2],
		   const size_t sizes[2]) {
	const ipm_device_lease_t *first = leases[0], *second = leases[1];
	const size_t body = ipm_review_bytes(first, second) - 8;
	_Static_assert(16 + 5 * IpmDeviceWindowBytes == IpmDeviceReviewBody, "device review size");
	if (!last || !page || size != body + 8 || (!first && !second) ||
	    !last->boot_epoch || ipm_read_le64(page + body) != last->boot_epoch ||
	    (first && second && first->contract.expires != second->contract.expires) || last->serial == UINT64_MAX)
		return false;

	const uint64_t serial = ipm_read_le64(page);
	const uint64_t elapsed = ipm_read_le64(page + 8);
	if (serial != last->serial + 1 || elapsed <= last->elapsed_ms) return false;

	const uint64_t interval = elapsed - last->elapsed_ms;
	if (interval < ReviewIntervalMs || interval >= ReviewTimeoutMs) return false;

	const uint8_t *policy = page + 16;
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

	/* 共有の方向は登録時の役割から決め、申請の並びには従わない。 */
	for (size_t i = 0; i < 2; ++i) {
		if (!leases[i]) continue;
		if (leases[i]->contract.profile.id == IpmDisplayProfile) {
			if (!ipm_display_check_plan(policy, IpmDisplayPlanBytes, leases[i], sizes[i])) return false;
			policy += IpmDisplayPlanBytes;
		} else {
			if (!ipm_input_check_plan(policy, IpmInputPlanBytes, leases[i])) return false;
			policy += IpmInputPlanBytes;
		}
	}
	while (policy < page + body) if (*policy++) return false;

	last->serial = serial;
	last->elapsed_ms = elapsed;
	return true;
}

bool ipm_device_review(ipm_device_review_t *last, const uint8_t *page, size_t size,
		       const ipm_device_lease_t *display, const ipm_device_lease_t *input,
		       size_t display_bytes) {
	if (!last || last->second_input.memory || (!display && display_bytes) ||
	    (display && display->contract.profile.id != IpmDisplayProfile) ||
	    (input && input->contract.profile.id != IpmInputProfile)) return false;

	const ipm_device_lease_t *leases[] = {display, input};
	const ipm_device_share_t *shares[] = {&last->display, &last->input};
	const size_t sizes[] = {display_bytes, IpmInputBytes};
	return review(last, page, size, leases, shares, sizes);
}

bool ipm_input_review_pair(ipm_device_review_t *last, const uint8_t *page, size_t size,
			   const ipm_device_lease_t *first, const ipm_device_lease_t *second) {
	if (!last || last->display.memory || !first || !second ||
	    first->contract.profile.id != IpmInputProfile || second->contract.profile.id != IpmInputProfile ||
	    first->contract.driver.id == second->contract.driver.id ||
	    first->contract.group.id == second->contract.group.id ||
	    last->input.resource.id == last->second_input.resource.id ||
	    last->input.base == last->second_input.base) return false;

	const ipm_device_lease_t *leases[] = {first, second};
	const ipm_device_share_t *shares[] = {&last->input, &last->second_input};
	const size_t sizes[] = {IpmInputBytes, IpmInputBytes};
	return review(last, page, size, leases, shares, sizes);
}
