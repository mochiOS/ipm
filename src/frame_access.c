/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "frame_access.h"
#include "memory_claim.h"
#include "ea01_ref.h"

#include <string.h>

static bool resolve_plan(const ipm_memory_policy_t *policy, const ipm_frame_plan_t *plan,
			 ipm_frame_slot_t *slot) {
	ipm_physical_range_t range;
	if (!valid_ref(plan->domain) || !plan->epoch ||
	    plan->mode < IpmCpuWrite || plan->mode > IpmMediatedWrite ||
	    !ipm_physical_range(policy, plan->range, &range))
		return false;
	if ((plan->mode == IpmCpuExecute || plan->mode == IpmCpuWrite) &&
	    ((range.start | range.end) & 4095u))
		return false;

	/* 部分的な DMA 書込みも、触れる全フレームに対して競合する。 */
	*slot = (ipm_frame_slot_t){
		.ticket = {1, plan->domain, plan->epoch}, .mode = plan->mode,
		.first = range.start >> 12, .last = (range.end - 1) >> 12};
	return true;
}

static bool verifying(const ipm_frame_slot_t *slot) {
	return __atomic_load_n(&slot->verifying, __ATOMIC_ACQUIRE) != 0;
}

static bool compatible(const ipm_frame_slot_t *slots, size_t count, const ipm_frame_slot_t *next) {
	for (size_t i = 0; i < count; i++) {
		const ipm_frame_slot_t *slot = &slots[i];
		if (!slot->ticket.sequence || slot->last < next->first || next->last < slot->first)
			continue;
		/* 停止証拠が揃うまで、同じアクセス種別でも新しい別名を作らない。 */
		if (slot->closing || next->closing) return false;
		if (verifying(slot) || verifying(next)) return false;
		if (slot->mode == IpmFixedRegion || next->mode == IpmFixedRegion) return false;
		if ((slot->mode == IpmCpuExecute) != (next->mode == IpmCpuExecute))
			return false;
	}
	return true;
}

/* 競合中は再試行を呼出側に戻す。未確定の停止で枠を解放しない。 */
static bool acquire(ipm_frame_table_t *table) {
	if (!table) return false;
	for (unsigned i = 0; i < 256; i++) {
		if (__atomic_load_n(&table->busy, __ATOMIC_RELAXED)) continue;
		if (!__atomic_exchange_n(&table->busy, 1, __ATOMIC_ACQUIRE)) return true;
	}
	return false;
}

static void unlock(ipm_frame_table_t *table) {
	__atomic_store_n(&table->busy, 0, __ATOMIC_RELEASE);
}

/* 起動時の固定領域だけを検査する。停止だけを理由に内容を破棄しない。 */
bool ipm_frame_zeroed(const ipm_frame_slot_t *slot) {
	if (!slot || slot->mode != IpmFixedRegion || !slot->window || slot->last < slot->first ||
	    slot->last >= (SIZE_MAX >> 12) || (slot->first << 12) != (uintptr_t)slot->window)
		return false;

	const size_t size = (slot->last - slot->first + 1) << 12;
	for (size_t i = 0; i < size; i++) {
		if (slot->window[i]) return false;
	}
	return true;
}

static bool available(ipm_frame_table_t *table, const ipm_frame_slot_t *pending, size_t count,
		      ipm_frame_slot_t **free_slots) {
	if (count > UINT64_MAX - table->sequence) return false;
	size_t found = 0;
	for (size_t i = 0; i < IpmFrameSlots; i++) {
		ipm_frame_slot_t *slot = &table->slots[i];
		if (slot->ticket.sequence && !compatible(pending, count, slot)) return false;
		if (!slot->ticket.sequence && found < count) free_slots[found++] = slot;
	}
	return found == count;
}

static bool install(ipm_frame_table_t *table, ipm_frame_slot_t *pending, size_t count,
		    ipm_frame_ticket_t *tickets, ipm_memory_policy_t *owner) {
	ipm_frame_slot_t *free_slots[IpmFrameSlots];
	if (owner && (owner->allocation || owner->creation)) return false;
	if (!available(table, pending, count, free_slots)) return false;

	/* 別名の停止確認から全範囲の検査、固定枠の確定まで予約を割り込ませない。 */
	if (owner && !ipm_frame_zeroed(pending)) return false;

	for (size_t i = 0; i < count; i++) {
		pending[i].ticket.sequence = ++table->sequence;
		*free_slots[i] = pending[i];
		if (tickets) tickets[i] = pending[i].ticket;
	}
	if (owner) owner->allocation = free_slots[0];
	return true;
}

/* 初回の固定枠だけは台帳の確定に先立って確保する。 */
static bool can_bind(const ipm_memory_policy_t *policy) {
	if (!policy || policy->quarantined) return false;
	const ipm_memory_registration_t *record = policy->registration;
	if (record && !record->initial_count)
		return !record->changed && !record->unknown &&
		       ipm_valid_backings(policy->backings, policy->backing_count);

	return ipm_current_backings(policy);
}

static bool bind_region(ipm_frame_table_t *table, ipm_memory_policy_t *policy,
		    const ipm_memory_object_t *region, ipm_ea01_ref_t writer,
		     const volatile void *window, size_t size) {
	ipm_physical_range_t range;
	if (!region || region->type != IpmMemoryRegion || region->state != IpmActive ||
	    !valid_ref(region->ref) || !region->version || !region->value.region.initialized ||
	    !valid_ref(region->value.region.reader) || !window || size != region->value.region.claim.length ||
	    !can_bind(policy) || !ipm_exclusive_range(policy, region, &range) ||
	    (uintptr_t)window != range.start || ((range.start | range.end) & 4095u))
		return false;

	ipm_frame_slot_t slot = {
		.ticket = {1, region->ref, region->version}, .mode = IpmFixedRegion,
		.first = range.start >> 12, .last = (range.end - 1) >> 12, .owner = policy,
		.reader = region->value.region.reader, .writer = writer, .window = window};
	if (!acquire(table)) return false;
	bool bound = install(table, &slot, 1, NULL, policy);
	if (bound) policy->fixed_claim = region->value.region.claim;
	unlock(table);
	return bound;
}

/* 確保の前に空き枠と別名を検査する。消去結果が不明な実ページは閉鎖したまま保持する。 */
static ipm_ea01_reason_t create_locked(ipm_memory_policy_t *policy, ipm_frame_slot_t *slot,
				       ipm_creation_charge_t charge, size_t count, ipm_memory_object_t *const *charges) {
	const ipm_creation_t *request = policy->creation;
	ipm_frame_table_t *table = request->frames;
	ipm_frame_slot_t *target;
	if (policy->allocation || policy->gate_closed || !available(table, slot, 1, &target))
		return IpmEa01ReasonConflict;

	const ipm_ea01_reason_t reason = charge(policy, count, charges);
	if (reason != IpmEa01ReasonNone) return reason;
	policy->gate_closed = true;
	slot->ticket.sequence = ++table->sequence;
	*target = *slot;
	target->closing = true;
	if (!request->initialize(policy->context, policy->backings[0].resource) || !ipm_frame_zeroed(target))
		return IpmEa01ReasonResultUnavailable;

	target->closing = false;
	policy->allocation = target;
	return IpmEa01ReasonNone;
}

ipm_ea01_reason_t ipm_frame_create(ipm_memory_policy_t *policy, const ipm_memory_object_t *region,
				   ipm_creation_charge_t charge, size_t count, ipm_memory_object_t *const *charges) {
	const ipm_creation_t *request = policy ? policy->creation : NULL;
	ipm_physical_range_t range;
	if (!request || !request->initialize || !charge || !charges || !count || count > IpmMemoryMaxLineage ||
	    !region || region->state != IpmActive || !valid_ref(region->ref) || !region->version ||
	    !valid_ref(region->value.region.reader) || !region->value.region.initialized ||
	    policy->backing_count != 1 || !ipm_current_backings(policy) ||
	    !ipm_exclusive_range(policy, region, &range) || range.start != (uintptr_t)request->window ||
	    range.end - range.start != request->size || ((range.start | range.end) & 4095u))
		return IpmEa01ReasonDenied;

	ipm_frame_slot_t slot = {
		.ticket = {1, region->ref, region->version}, .mode = IpmFixedRegion,
		.first = range.start >> 12, .last = (range.end - 1) >> 12, .owner = policy,
		.reader = region->value.region.reader, .window = request->window};
	if (!acquire(request->frames)) return IpmEa01ReasonConflict;
	const ipm_ea01_reason_t reason = create_locked(policy, &slot, charge, count, charges);
	if (reason == IpmEa01ReasonNone) policy->fixed_claim = region->value.region.claim;
	unlock(request->frames);
	return reason;
}

bool ipm_frame_bind(ipm_frame_table_t *table, ipm_memory_policy_t *policy,
		    const ipm_memory_object_t *region, const volatile void *window, size_t size) {
	return bind_region(table, policy, region, (ipm_ea01_ref_t){0}, window, size);
}

bool ipm_frame_share(ipm_frame_table_t *table, ipm_memory_policy_t *policy,
		    const ipm_memory_object_t *region, ipm_ea01_ref_t writer,
		     const volatile void *window, size_t size) {
	if (!valid_ref(writer) || !region || region->type != IpmMemoryRegion ||
	    writer.id == region->value.region.reader.id) return false;

	return bind_region(table, policy, region, writer, window, size);
}

bool ipm_frame_reserve(ipm_frame_table_t *table, const ipm_memory_policy_t *policy,
		       const ipm_frame_plan_t *plans, size_t count, ipm_frame_ticket_t *tickets) {
	if (!plans || !tickets || !count || count > IpmFrameSlots || !ipm_current_backings(policy))
		return false;

	ipm_frame_slot_t pending[IpmFrameSlots];
	for (size_t i = 0; i < count; i++) {
		if (!resolve_plan(policy, &plans[i], &pending[i]) ||
		    !compatible(pending, i, &pending[i]))
			return false;
	}

	if (!acquire(table)) return false;
	bool reserved = install(table, pending, count, tickets, NULL);
	unlock(table);
	return reserved;
}

static ipm_frame_slot_t *lookup(ipm_frame_table_t *table, ipm_frame_ticket_t ticket) {
	if (!table || !ticket.sequence) return NULL;
	for (size_t i = 0; i < IpmFrameSlots; i++) {
		ipm_frame_ticket_t actual = table->slots[i].ticket;
		if (ticket.sequence == actual.sequence && ticket.epoch == actual.epoch &&
		    same_ref(ticket.domain, actual.domain))
			return &table->slots[i];
	}
	return NULL;
}

/* 旧枠を解放せず、停止と全範囲の初期化を確認してから所有者を切り替える。 */
bool ipm_frame_transfer(ipm_memory_policy_t *policy, ipm_memory_object_t *region) {
	if (!policy || !region || !policy->ownership || !policy->release ||
	    policy->release->phase != IpmMappingStopped || !policy->gate_closed || policy->quarantined ||
	    !policy->allocation || !same_ref(policy->release->single.region, region->ref)) return false;

	ipm_ownership_t *next = policy->ownership;
	ipm_frame_table_t *table = next->frames;
	if (!table || !next->clear || !valid_ref(next->recipient) || next->successor.ref.id ||
	    region->ref.generation == UINT64_MAX || !next->clear(policy->context, region->ref))
		return false;

	if (!acquire(table)) return false;
	ipm_frame_slot_t *slot = lookup(table, policy->allocation->ticket);
	const bool ready = slot && slot == policy->allocation && table->sequence < UINT64_MAX &&
		slot->owner == policy && slot->mode == IpmFixedRegion && !slot->writer.id &&
		same_ref(slot->reader, region->value.region.reader) && same_ref(slot->ticket.domain, region->ref) &&
		slot->ticket.epoch == region->version && ipm_frame_zeroed(slot);
	if (ready) {
		ipm_memory_object_t successor = *region;
		successor.ref.generation++;
		successor.version = 1;
		successor.value.region.reader = next->recipient;

		slot->ticket = (ipm_frame_ticket_t){++table->sequence, successor.ref, successor.version};
		slot->reader = next->recipient;
		next->successor = successor;
		*region = successor;
	}
	unlock(table);
	return ready;
}

bool ipm_frame_close(ipm_frame_table_t *table, ipm_frame_ticket_t ticket) {
	if (!acquire(table)) return false;
	ipm_frame_slot_t *slot = lookup(table, ticket);
	bool allowed = slot && slot->mode != IpmFixedRegion;
	if (allowed) slot->closing = true;
	unlock(table);
	return allowed;
}

static ipm_frame_slot_t *stopped(ipm_frame_table_t *table, const ipm_frame_stop_t *stop) {
	if (!stop || !stop->drained || !stop->invalidated || !stop->coherent) return NULL;
	ipm_frame_slot_t *slot = lookup(table, stop->ticket);
	if (!slot || !slot->closing || verifying(slot) || slot->mode != stop->mode ||
	    slot->first != stop->first || slot->last != stop->last)
		return NULL;

	return slot;
}

bool ipm_frame_release(ipm_frame_table_t *table, const ipm_frame_stop_t *stop) {
	if (!acquire(table)) return false;
	ipm_frame_slot_t *slot = stopped(table, stop);
	if (slot) *slot = (ipm_frame_slot_t){0};
	unlock(table);
	return slot != NULL;
}

static bool same_request(const ipm_frame_plan_t *plan, const ipm_frame_plan_t *first,
			 const ipm_frame_stop_t *stop) {
	return same_ref(first->domain, plan->domain) && first->epoch == plan->epoch &&
	       first->mode == plan->mode && same_ref(plan->domain, stop->ticket.domain) &&
	       plan->epoch == stop->ticket.epoch;
}

static bool verified_page(const ipm_frame_code_t *code, const ipm_frame_stop_t *stop) {
	return code->frame == stop->first && stop->first == stop->last &&
	       code->ticket.sequence == stop->ticket.sequence &&
	       code->ticket.epoch == stop->ticket.epoch &&
	       same_ref(code->ticket.domain, stop->ticket.domain) &&
	       code->page.domain == stop->ticket.domain.id &&
	       ipm_code_matches(&code->page, code->rule, code->size);
}

/* 実行ページは同じイメージ・CPU 構成に限定し、ゲスト物理アドレス順に受け取る。 */
static bool ordered_page(const ipm_frame_code_t *code, size_t index) {
	if (!index) return true;
	const ipm_code_page_t *page = &code[index].page;
	return page->guest_page > code[index - 1].page.guest_page &&
	       memcmp(page->image, code->page.image, sizeof(page->image)) == 0 &&
	       memcmp(page->profile, code->page.profile, sizeof(page->profile)) == 0;
}

static bool collect_targets(ipm_frame_table_t *table, const ipm_frame_slot_t *pending,
			    const ipm_frame_stop_t *stops, size_t count, ipm_frame_slot_t **targets) {
	if (count > UINT64_MAX - table->sequence) return false;

	bool replacing[IpmFrameSlots] = {false};
	for (size_t i = 0; i < count; i++) {
		targets[i] = stopped(table, &stops[i]);
		if (!targets[i]) return false;
		size_t index = (size_t)(targets[i] - table->slots);
		if (replacing[index]) return false;
		replacing[index] = true;
	}

	/* 同時に停止する枠だけを除外する。DMA や仲介書込みの残存も検査する。 */
	for (size_t i = 0; i < IpmFrameSlots; i++) {
		const ipm_frame_slot_t *slot = &table->slots[i];
		if (!slot->ticket.sequence || replacing[i]) continue;
		if (!compatible(pending, count, slot)) return false;
	}

	return true;
}

/* 検査対象だけを保持する。失敗時には表のロックを再取得できなくても保持を解除する。 */
static void mark_verification(ipm_frame_slot_t **targets, size_t count, unsigned active) {
	for (size_t i = 0; i < count; i++)
		__atomic_store_n(&targets[i]->verifying, active, __ATOMIC_RELEASE);
}

static bool verify_pages(const ipm_frame_code_t *code, const ipm_frame_stop_t *stops, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (!ordered_page(code, i) || !verified_page(&code[i], &stops[i])) return false;
	}
	return true;
}

static bool commit_switch(ipm_frame_table_t *table, ipm_frame_slot_t **targets,
			  ipm_frame_slot_t *pending, size_t count, ipm_frame_ticket_t *tickets) {
	/* 別の予約が検査中に番号を消費する場合がある。 */
	if (count > UINT64_MAX - table->sequence) return false;

	for (size_t i = 0; i < count; i++) {
		pending[i].ticket.sequence = ++table->sequence;
		*targets[i] = pending[i];
		tickets[i] = pending[i].ticket;
	}
	return true;
}

bool ipm_frame_switch(ipm_frame_table_t *table, const ipm_memory_policy_t *policy,
		      const ipm_frame_plan_t *plans, const ipm_frame_stop_t *stops,
		      const ipm_frame_code_t *code, size_t count, ipm_frame_ticket_t *tickets) {
	if (!table || !policy || !plans || !stops || !tickets || !count ||
	    count > IpmFrameSlots)
		return false;
	if (plans[0].mode != IpmCpuWrite && plans[0].mode != IpmCpuExecute)
		return false;

	if ((plans[0].mode == IpmCpuExecute) != (code != NULL) || !ipm_current_backings(policy))
		return false;

	/* 規則の検査中も他の枠を停止できるようにする。 */
	ipm_frame_slot_t pending[IpmFrameSlots];
	ipm_frame_mode_t previous = plans[0].mode == IpmCpuExecute ? IpmCpuWrite : IpmCpuExecute;
	for (size_t i = 0; i < count; i++) {
		if (stops[i].mode != previous ||
		    !same_request(&plans[i], plans, &stops[i]) ||
		    !resolve_plan(policy, &plans[i], &pending[i]) ||
		    pending[i].first != stops[i].first || pending[i].last != stops[i].last)
			return false;
	}

	ipm_frame_slot_t *targets[IpmFrameSlots];
	if (!acquire(table)) return false;
	if (!collect_targets(table, pending, stops, count, targets)) {
		unlock(table);
		return false;
	}

	if (code) {
		mark_verification(targets, count, 1);
		unlock(table);

		bool valid = verify_pages(code, stops, count);
		bool locked = valid && acquire(table);
		mark_verification(targets, count, 0);
		if (!locked) return false;
	}

	/* コード照合中はロックを外すため、公開直前にも登録の失効を確認する。 */
	bool switched = (!code || ipm_current_backings(policy)) &&
			commit_switch(table, targets, pending, count, tickets);
	unlock(table);
	return switched;
}
