/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory_claim.h"
#include "frame_access.h"
#include "boot_policy.h"
#include "ea01_ref.h"

#include <string.h>

static bool same_range(ipm_memory_range_t a, ipm_memory_range_t b) {
	return a.resource.id == b.resource.id && a.resource.generation == b.resource.generation &&
	       a.start == b.start && a.length == b.length;
}

static bool matches_contract(const ipm_memory_object_t *object, const ipm_memory_object_t *base) {
	if (!same_ref(object->ref, base->ref) || object->type != base->type ||
	    object->version < base->version)
		return false;

	const ipm_memory_capability_t *cap = &object->value.capability;
	const ipm_memory_capability_t *grant = &base->value.capability;
	switch (base->type) {
	case IpmPrincipal:
		return true;
	case IpmAddressSpace:
		return same_ref(object->value.space.principal, base->value.space.principal) &&
		       object->value.space.gpa == base->value.space.gpa &&
		       object->value.space.length == base->value.space.length;
	case IpmMemoryRoot:
		return same_ref(object->value.root.owner, base->value.root.owner) &&
		       same_range(object->value.root.extent, base->value.root.extent);
	case IpmMemoryRegion:
		return same_ref(object->value.region.reader, base->value.region.reader) &&
		       same_range(object->value.region.claim, base->value.region.claim) &&
		       object->value.region.initialized == base->value.region.initialized;
	case IpmCapability:
		return same_ref(cap->holder, grant->holder) && same_ref(cap->target, grant->target) &&
		       same_ref(cap->parent, grant->parent) && same_range(cap->range, grant->range) &&
		       cap->rights == grant->rights && cap->limited == grant->limited &&
		       cap->deadline == grant->deadline &&
		       (!grant->time_restricted || cap->time_restricted) &&
		       (!grant->limited || cap->remaining <= grant->remaining) &&
		       !(cap->mask & ~grant->mask) &&
		       (!grant->narrowed || (cap->narrowed && cap->start >= grant->start &&
					     cap->end <= grant->end));
	default:
		return false;
	}
}

/* 通常は登録順のまま照合し、順序が変わった場合だけ識別子を探す。 */
static size_t registered_index(const ipm_memory_policy_t *policy, size_t index) {
	const uint64_t id = policy->objects[index].ref.id;
	if (id == policy->registered[index].ref.id) return index;
	for (size_t i = 0; i < policy->count; i++) {
		if (id == policy->registered[i].ref.id) return i;
	}
	return policy->count;
}

/* 固定表は一つの停止範囲を共有する。登録済みの計画は親の停止確認まで保持する。 */
static bool can_destroy(const ipm_memory_policy_t *policy) {
	if (!policy->plan_size) return true;
	const ipm_mapping_release_t *release = policy->release;
	const ipm_ea01_control_record_t *control = release ? release->control : NULL;
	return control && control->closed && control->phase == IpmEa01ControlStopped &&
	       same_ref(control->target, policy->fallback);
}

/* 起動時の原本は書き換えない。移転を確定した実枠に限り、次の世代を照合する。 */
static const ipm_memory_object_t *region_contract(const ipm_memory_policy_t *policy,
						  const ipm_memory_object_t *base) {
	const ipm_frame_slot_t *frame = policy->allocation;
	if (!frame || frame->ticket.domain.id != base->ref.id) return base;
	const ipm_ownership_t *move = policy->ownership;
	if (!move || !move->successor.ref.id)
		return same_ref(frame->ticket.domain, base->ref) ? base : NULL;

	const ipm_memory_object_t *next = &move->successor;
	if (!policy->gate_closed || frame->owner != policy || frame->mode != IpmFixedRegion ||
	    !same_ref(frame->ticket.domain, next->ref) || frame->ticket.epoch != next->version ||
	    !same_ref(frame->reader, move->recipient) || !same_ref(next->value.region.reader, move->recipient) ||
	    base->ref.generation == UINT64_MAX || next->ref.generation != base->ref.generation + 1 ||
	    next->type != IpmMemoryRegion || !next->value.region.initialized ||
	    !same_range(next->value.region.claim, base->value.region.claim)) return NULL;

	return next;
}

static bool registered_object(const ipm_memory_policy_t *policy, size_t index, uint8_t *lifecycle) {
	const size_t slot = registered_index(policy, index);
	if (slot == policy->count) return false;

	const ipm_memory_object_t *object = &policy->objects[index];
	const ipm_memory_object_t *base = &policy->registered[slot];
	if (base->type == IpmMemoryRoot &&
	    (!policy->creation || !same_ref(policy->creation->root, base->ref))) return false;
	if (base->type == IpmMemoryRegion) base = region_contract(policy, base);
	if (!base) return false;
	const unsigned previous = policy->lifecycle_count ? policy->lifecycle[slot] : base->state;
	if (object->state < base->state || object->state < previous || object->state > previous + 1 ||
	    !matches_contract(object, base)) return false;
	if (object->state == IpmDestroyed && previous != IpmDestroyed && !can_destroy(policy))
		return false;

	lifecycle[slot] = (uint8_t)object->state;
	return true;
}

static bool project(const ipm_memory_object_t *object, ipm_fact_t *fact) {
	if (object->version == 0 || object->state < IpmActive || object->state > IpmDestroyed)
		return false;

	*fact = (ipm_fact_t){.ref = object->ref, .kind = object->type, .state = object->state};
	switch (object->type) {
	case IpmPrincipal:
		return true;
	case IpmAddressSpace:
		fact->links[0] = object->value.space.principal;
		return true;
	case IpmMemoryRoot:
		fact->links[0] = object->value.root.owner;
		return true;
	case IpmMemoryRegion:
		fact->links[0] = object->value.region.reader;
		return true;
	case IpmCapability:
		fact->exhausted = object->value.capability.limited &&
				  object->value.capability.remaining == 0;
		fact->links[0] = object->value.capability.holder;
		fact->links[1] = object->value.capability.target;
		fact->links[2] = object->value.capability.parent;
		return true;
	default:
		return false;
	}
}

static bool active_target(const ipm_fact_t *fact, ipm_object_type_t type) {
	return fact != NULL && fact->kind == type && fact->state == IpmActive;
}

static bool valid_parents(ipm_observation_t *view, const ipm_fact_t *cap) {
	const ipm_ea01_ref_t target = cap->links[1];
	for (size_t depth = 0; depth < IpmMemoryMaxLineage; depth++) {
		const ipm_ea01_ref_t parent = cap->links[2];
		if (parent.id == 0 && parent.generation == 0) return true;

		cap = ipm_observe(view, parent);
		if (!active_target(cap, IpmCapability) || !same_ref(cap->links[1], target))
			return false;
	}
	return false;
}

/* 参照の整合性だけを証明する。権限・残回数・範囲は発行ごとに判定する。 */
static bool consistent(ipm_observation_t *view, const ipm_fact_t *fact) {
	/* 論理値は寿命を表す状態番号ではなく、実資源への参照も持たない。 */
	if (ipm_projected_kind(fact->kind))
		return logical_bit(fact->ref.id) && fact->ref.generation == 1 &&
		       logical_bit(fact->links[0].id) && fact->links[0].generation == 1;
	if (ipm_edge_kind(fact->kind))
		return fact->ref.id >= EdgeFirst && fact->ref.generation == 1 && !fact->exhausted &&
		       !fact->links[2].id && !fact->links[2].generation;
	if (ipm_external_kind(fact->kind)) return ipm_external_fact(fact);
	if (fact->kind == IpmLogical)
		return fact->ref.id >= LogicalFirst && fact->ref.id <= LogicalLast &&
		       fact->ref.generation == 1 && !fact->exhausted &&
		       !fact->links[0].id && !fact->links[1].id && !fact->links[2].id;
	/* 実行を停止して終了を要求した主体だけが、停止済みのスレッドを保持できる。 */
	if (fact->kind == IpmExecutionContext) {
		const ipm_fact_t *owner = ipm_observe(view, fact->links[0]);
		if (!owner || owner->kind != IpmPrincipal) return false;
		if (fact->state == ThreadStopped) return owner->state == IpmRetiring;
		return owner->state == IpmActive &&
		       (fact->state == ThreadRunning || fact->state == ThreadSuspended);
	}

	/* 退役で利用を止めても、空間の破棄が完了するまで所有者の論理情報を保持する。 */
	if (fact->kind == IpmAddressSpace && fact->state == IpmRetiring) {
		const ipm_fact_t *owner = ipm_observe(view, fact->links[0]);
		return owner && owner->kind == IpmPrincipal &&
		       (owner->state == IpmActive || owner->state == IpmRetiring);
	}

	if (fact->state != IpmActive || fact->kind == IpmPrincipal) return true;
	if (!active_target(ipm_observe(view, fact->links[0]), IpmPrincipal)) return false;
	if (fact->kind != IpmCapability) return true;

	const ipm_fact_t *target = ipm_observe(view, fact->links[1]);
	return (active_target(target, IpmMemoryRegion) || active_target(target, IpmMemoryRoot)) &&
	       valid_parents(view, fact);
}

/* 格納順の変更は許すが、別世代の権限に確定済みの制限を付け替えない。 */
static const ipm_memory_object_t *limited_object(const ipm_memory_policy_t *policy,
						 const ipm_memory_limit_t *limit) {
	if (limit->index < policy->count && same_ref(policy->objects[limit->index].ref, limit->ref))
		return &policy->objects[limit->index];

	for (size_t i = 0; i < policy->count; i++) {
		if (same_ref(policy->objects[i].ref, limit->ref)) return &policy->objects[i];
	}
	return NULL;
}

static bool preserves_limits(const ipm_memory_policy_t *policy) {
	if (policy->limit_count > policy->count) return false;
	for (size_t i = 0; i < policy->limit_count; i++) {
		const ipm_memory_limit_t *limit = &policy->limits[i];
		const ipm_memory_object_t *object = limited_object(policy, limit);
		if (!object || object->type != IpmCapability || object->version < limit->version)
			return false;

		const ipm_memory_capability_t *cap = &object->value.capability;
		if (cap->mask & ~limit->mask) return false;
		if (limit->closing && !cap->closing) return false;
		if (limit->window.clock_epoch && !cap->time_restricted) return false;
		if (limit->limited && (!cap->limited || cap->remaining > limit->remaining)) return false;
		if (limit->narrowed && (!cap->narrowed || cap->start < limit->start ||
					cap->end > limit->end)) return false;
	}
	return true;
}

static bool certify_current(ipm_memory_policy_t *policy) {
	if (policy == NULL || policy->objects == NULL || policy->count == 0 ||
	    policy->count > IpmInvariantCapacity || !preserves_limits(policy))
		return false;

	if (policy->lifecycle_count && policy->registered_count != policy->lifecycle_count) return false;
	if (policy->registered_count != (policy->registered ? policy->count : 0) ||
	    policy->registered == policy->objects) return false;

	ipm_fact_t facts[IpmInvariantCapacity];
	uint8_t lifecycle[IpmInvariantCapacity] = {0};
	for (size_t i = 0; i < policy->count; i++) {
		if (!project(&policy->objects[i], &facts[i])) return false;
		if (policy->registered && !registered_object(policy, i, lifecycle)) return false;
	}

	/* 全対象の参照を検査してから、登録時の世代ごとに退役・破棄を記録する。 */
	size_t count = policy->count;
	if (policy->rules && policy->rules->external_count) {
		const ipm_certificates_t *initial = &policy->rules->initial;
		if (initial->count > IpmInvariantCapacity) return false;
		for (size_t i = 0; i < initial->count; i++) {
			if (!ipm_external_kind(initial->facts[i].kind)) continue;
			if (count == IpmInvariantCapacity) return false;
			facts[count++] = initial->facts[i];
		}
	}
	if (!ipm_certify(&policy->registry, facts, count, consistent)) return false;
	if (policy->registered) {
		memcpy(policy->lifecycle, lifecycle, sizeof(lifecycle));
		policy->lifecycle_count = (uint8_t)policy->count;
	}
	return true;
}

static bool quarantine(ipm_memory_policy_t *policy) {
	/* 検査対象は現在の事実。候補の棄却と異なり、以前の証票へ戻せない。 */
	if (!policy->registration && !valid_ref(policy->fallback)) {
		ipm_invalidate(&policy->registry);
		return false;
	}

	policy->quarantined = true;
	ipm_memory_confirm_quarantine(policy);
	return false;
}

bool ipm_memory_confirm_quarantine(ipm_memory_policy_t *policy) {
	if (!policy || !policy->quarantined) return false;

	ipm_invalidate(&policy->registry);
	if (policy->batch) policy->batch->closed = true;
	if (policy->share) policy->share->closed = true;
	ipm_mapping_closing(policy);
	if (!policy->gate_closed && policy->close && valid_ref(policy->fallback))
		policy->gate_closed = policy->close(policy->context, policy->fallback);
	return policy->gate_closed;
}

static bool same_backings(const ipm_memory_backing_t *left, const ipm_memory_backing_t *right, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (left[i].resource.id != right[i].resource.id ||
		    left[i].resource.generation != right[i].resource.generation ||
		    left[i].base != right[i].base || left[i].size != right[i].size) return false;
	}
	return true;
}

/* 規則からは検査済みの登録だけを参照し、未確定の訂正を初期値にしない。 */
bool ipm_registered_backings(const ipm_memory_policy_t *policy) {
	if (!policy || policy->quarantined || !policy->registration) return false;
	const ipm_memory_registration_t *record = policy->registration;
	if (record->changed || record->unknown || !record->initial_count ||
	    record->initial_count != policy->backing_count || !policy->backings) return false;

	return ipm_valid_backings(policy->backings, policy->backing_count) &&
	       same_backings(policy->backings, record->initial, record->initial_count);
}

/* 固定の機器用台帳は直接検査し、登録記録がある場合は初回の対応も照合する。 */
bool ipm_current_backings(const ipm_memory_policy_t *policy) {
	if (!policy || policy->quarantined) return false;
	if (policy->registration) return ipm_registered_backings(policy);
	return ipm_valid_backings(policy->backings, policy->backing_count);
}

bool ipm_memory_observe_backings(ipm_memory_policy_t *policy, const ipm_memory_backing_t *entries,
				 size_t count) {
	if (!policy || !policy->registration) return false;
	ipm_memory_registration_t *record = policy->registration;
	const bool readable = entries && count && count <= IpmMemoryBackingCapacity;
	if (!record->changed && readable && count == record->initial_count &&
	    same_backings(entries, record->initial, count)) {
		if (policy->quarantined) return quarantine(policy);
		return true;
	}

	/* 範囲の計算ができない登録も、読み取れた事実は停止前に保存する。 */
	if (!readable) {
		record->unknown = true;
	} else if (!record->changed) {
		memcpy(record->conflict, entries, count * sizeof(*entries));
		record->conflict_count = count;
		record->unknown = !ipm_valid_backings(record->conflict, count);
	} else if (count != record->conflict_count || !same_backings(entries, record->conflict, count)) {
		/* 最初の矛盾を上書きせず、追加の訂正があれば全範囲を不明とする。 */
		record->unknown = true;
	}

	record->changed = true;
	return quarantine(policy);
}

bool ipm_memory_certify(ipm_memory_policy_t *policy) {
	if (!policy) return false;
	ipm_memory_registration_t *record = policy->registration;
	if (policy->quarantined || (record && record->changed)) return quarantine(policy);
	if (record && record->initial_count &&
	    !ipm_memory_observe_backings(policy, policy->backings, policy->backing_count)) return false;
	if (!certify_current(policy)) return quarantine(policy);

	/* 初回の検査が通った台帳だけを固定する。再認可で基準を更新しない。 */
	if (record && !record->initial_count) {
		if (!policy->backing_count || !ipm_valid_backings(policy->backings, policy->backing_count))
			return quarantine(policy);
		memcpy(record->initial, policy->backings, policy->backing_count * sizeof(*policy->backings));
		record->initial_count = policy->backing_count;
	}
	return true;
}
