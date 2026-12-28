/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory.h"
#include "memory_claim.h"
#include "frame_access.h"
#include "ea01_ref.h"
#include "ea01_gate.h"
#include "ea01_result.h"
#include "transition.h"
#include "boot_policy.h"

#include <string.h>

#define PageSize UINT64_C(4096)
#define MemoryRights (IpmMemoryRead | IpmMemoryWrite | IpmMemoryExecute | \
		      IpmMemoryUnlink | IpmMemoryMap | IpmMemoryDelegate)

static ipm_memory_object_t *lookup(const ipm_memory_policy_t *policy,
				   ipm_ea01_ref_t ref, ipm_object_type_t type) {
	if (!valid_ref(ref)) return NULL;

	ipm_memory_object_t *found = NULL;
	for (size_t i = 0; i < policy->count; i++) {
		ipm_memory_object_t *object = &policy->objects[i];
		if (object->ref.id != ref.id) continue;
		if (found != NULL || !same_ref(ref, object->ref) ||
		    object->version == 0 || object->type != type)
			return NULL;
		found = object;
	}
	return found;
}

static ipm_memory_object_t *active(const ipm_memory_policy_t *policy,
				   ipm_ea01_ref_t ref, ipm_object_type_t type) {
	ipm_memory_object_t *object = lookup(policy, ref, type);
	return object != NULL && object->state == IpmActive ? object : NULL;
}

static bool contains(uint64_t base, uint64_t size, uint64_t start, uint64_t length) {
	return size <= UINT64_MAX - base && length != 0 && length <= size &&
	       start >= base && start - base <= size - length;
}

static bool covers(ipm_memory_range_t outer, ipm_memory_range_t inner) {
	return outer.resource.id == inner.resource.id &&
	       outer.resource.generation == inner.resource.generation &&
	       contains(outer.start, outer.length, inner.start, inner.length);
}

bool ipm_read_mapping(ipm_cbor_span_t args, ipm_memory_mapping_t *mapping) {
	ipm_cbor_reader_t reader = {.buf = args.data, .len = args.len};
	uint64_t fields;
	return args.data != NULL &&
	       ipm_cbor_read_array(&reader, &fields) == IpmCborOk && fields == 6 &&
	       read_ref(&reader, &mapping->space) && read_ref(&reader, &mapping->region) &&
	       ipm_cbor_read_uint(&reader, &mapping->gpa) == IpmCborOk &&
	       ipm_cbor_read_uint(&reader, &mapping->offset) == IpmCborOk &&
	       ipm_cbor_read_uint(&reader, &mapping->length) == IpmCborOk &&
	       ipm_cbor_read_uint(&reader, &mapping->rights) == IpmCborOk &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

/* 共有の受理と受信者の割り当ては別の要求。固定した原本と確定記録の両方を照合する。 */
static bool permits_reader(const ipm_memory_policy_t *policy, const ipm_memory_object_t *region,
			   ipm_ea01_ref_t principal) {
	const ipm_share_slot_t *slot = policy->share;
	if (!slot) return same_ref(principal, region->value.region.reader);
	if (!slot->serial || slot->closed || policy->gate_closed || !policy->registered ||
	    !active(policy, principal, IpmPrincipal)) return false;

	const ipm_memory_transfer_t *grant = &slot->grant;
	const ipm_memory_transfer_t *accepted = &slot->claim.transfer;
	const ipm_memory_range_t extent = region->value.region.claim;
	return same_ref(grant->recipient, principal) && same_ref(accepted->recipient, principal) &&
	       same_ref(grant->sender, region->value.region.reader) && same_ref(accepted->sender, grant->sender) &&
	       same_ref(grant->region, region->ref) && same_ref(accepted->region, region->ref) &&
	       grant->version == region->version && accepted->version == region->version &&
	       grant->rights == IpmMemoryRead && accepted->rights == IpmMemoryRead &&
	       grant->extent.length == extent.length && accepted->extent.length == extent.length &&
	       covers(extent, grant->extent) && covers(extent, accepted->extent);
}

/* 起動時に固定した読取り専用の窓だけを対象に、受信者と要求範囲を照合する。 */
static bool resolve_mapping(ipm_memory_policy_t *policy, ipm_ea01_ref_t principal,
			    ipm_memory_mapping_t *mapping) {
	const ipm_memory_object_t *space = active(policy, mapping->space, IpmAddressSpace);
	const ipm_memory_object_t *region = active(policy, mapping->region, IpmMemoryRegion);
	if (space == NULL || region == NULL ||
	    !same_ref(principal, space->value.space.principal) ||
	    !permits_reader(policy, region, principal) ||
	    mapping->rights != IpmMemoryRead ||
	    !contains(space->value.space.gpa, space->value.space.length,
		      mapping->gpa, mapping->length))
		return false;

	const ipm_memory_range_t claim = region->value.region.claim;
	if (!contains(0, claim.length, mapping->offset, mapping->length) ||
	    (claim.start | mapping->gpa | mapping->offset | mapping->length) % PageSize != 0 ||
	    !ipm_memory_check_window(policy, region))
		return false;

	mapping->extent = (ipm_memory_range_t){
		claim.resource, claim.start + mapping->offset, mapping->length};
	return true;
}

static bool add_authority(ipm_memory_mapping_t *mapping, const ipm_memory_object_t *object) {
	if (mapping->count == IpmMemoryMaxLineage) return false;

	size_t at = mapping->count;
	while (at > 0 && mapping->lineage[at - 1].ref.id > object->ref.id) {
		mapping->lineage[at] = mapping->lineage[at - 1];
		at--;
	}
	if (at > 0 && mapping->lineage[at - 1].ref.id == object->ref.id) return false;
	mapping->lineage[at] = (ipm_authority_version_t){object->ref, object->version};
	mapping->count++;
	return true;
}

static bool permits_extent(const ipm_memory_capability_t *cap, ipm_memory_range_t extent) {
	if (!covers(cap->range, extent)) return false;
	if (!cap->narrowed) return true;

	return cap->end > cap->start &&
	       contains(cap->start, cap->end - cap->start, extent.start, extent.length);
}

static bool authorize(const ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit,
		      ipm_memory_mapping_t *mapping, ipm_memory_object_t **charges,
		      uint64_t operation) {
	ipm_ea01_ref_t current = submit->authority;
	const ipm_memory_capability_t *child = NULL;
	uint64_t required = operation | mapping->rights;
	const uint64_t allowed = MemoryRights | operation | ((policy->share || policy->ownership) ? IpmMemoryTransfer : 0);

	for (;;) {
		ipm_memory_object_t *object = active(policy, current, IpmCapability);
		if (object == NULL || !add_authority(mapping, object)) return false;

		ipm_memory_capability_t *cap = &object->value.capability;
		if (cap->closing || !same_ref(cap->target, mapping->region) ||
		    active(policy, cap->holder, IpmPrincipal) == NULL ||
		    (cap->rights & ~allowed) != 0 ||
		    (cap->rights & cap->mask & required) != required ||
		    (cap->limited && cap->remaining == 0) ||
		    !permits_extent(cap, mapping->extent))
			return false;

		if (child == NULL) {
			if (!same_ref(cap->holder, submit->principal)) return false;
		} else if ((child->rights & ~cap->rights) != 0 || !covers(cap->range, child->range)) {
			return false;
		}

		charges[mapping->count - 1] = object;
		if (cap->parent.id == 0 && cap->parent.generation == 0) return true;
		current = cap->parent;
		child = cap;
		required |= IpmMemoryDelegate;
	}
}

/* 全 vCPU の停止と変換無効化の最悪時間を保証できない構成では、
 * 期限付きの権限を無期限の CPU 割り当てに変換しない。 */
static bool requires_timed_cpu(const ipm_memory_policy_t *policy,
			       ipm_memory_object_t *const *charges, size_t count) {
	if (policy->permit && policy->permit->deadline) return true;
	for (size_t i = 0; i < count; i++) {
		const ipm_memory_capability_t *cap = &charges[i]->value.capability;
		if (cap->deadline || cap->time_restricted) return true;
	}
	return false;
}

bool ipm_memory_share_arguments(const ipm_ea01_submit_t *submit, const ipm_memory_transfer_t *grant,
				uint64_t epoch) {
	static const char name[] = "::ea::core::memory_share";
	if (!grant || !submit || !submit->serial || submit->delegated || submit->version != 1 ||
	    !submit->operation.data || submit->operation.len != sizeof(name) - 1 ||
	    memcmp(submit->operation.data, name, sizeof(name) - 1) || !submit->arguments.data)
		return false;

	ipm_cbor_reader_t reader = {.buf = submit->arguments.data, .len = submit->arguments.len};
	ipm_ea01_ref_t region, recipient;
	uint64_t fields, rights;
	return ipm_cbor_read_array(&reader, &fields) == IpmCborOk && fields == 3 &&
	       read_ref(&reader, &region) && same_ref(region, wire_ref(grant->region, epoch)) &&
	       read_ref(&reader, &recipient) && same_ref(recipient, wire_ref(grant->recipient, epoch)) &&
	       ipm_cbor_read_uint(&reader, &rights) == IpmCborOk && rights == grant->rights &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

/* 共有候補の作成だけを行う。受信者のアドレス空間への公開や残高の消費は行わない。 */
static bool inspect_share(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit,
			  const ipm_memory_transfer_t *grant, ipm_memory_mapping_t *access,
			  ipm_memory_object_t **charges) {
	if (!policy || !grant || !policy->registered || policy->gate_closed ||
	    grant->rights != IpmMemoryRead || grant->sender.id == grant->recipient.id ||
	    !ipm_memory_share_arguments(submit, grant, 0) || !same_ref(submit->principal, grant->sender) ||
	    !ipm_memory_certify(policy) || !active(policy, grant->recipient, IpmPrincipal))
		return false;

	const ipm_memory_object_t *region = active(policy, grant->region, IpmMemoryRegion);
	if (!region || region->version != grant->version ||
	    !same_ref(region->value.region.reader, grant->sender) ||
	    region->value.region.claim.length != grant->extent.length ||
	    !covers(region->value.region.claim, grant->extent)) return false;

	*access = (ipm_memory_mapping_t){
		.principal = grant->sender, .region = grant->region,
		.extent = grant->extent, .rights = grant->rights};
	return authorize(policy, submit, access, charges, IpmMemoryTransfer | IpmMemoryDelegate) &&
	       !requires_timed_cpu(policy, charges, access->count) && ipm_memory_check_window(policy, region);
}

static void record_share(ipm_share_candidate_t *candidate, const ipm_memory_transfer_t *grant,
			 const ipm_memory_mapping_t *access) {
	*candidate = (ipm_share_candidate_t){.transfer = *grant, .count = access->count};
	memcpy(candidate->lineage, access->lineage, access->count * sizeof(access->lineage[0]));
}

bool ipm_memory_prepare_share(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit,
			      const ipm_memory_transfer_t *grant, ipm_share_candidate_t *candidate) {
	ipm_memory_mapping_t access;
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	if (!candidate || !inspect_share(policy, submit, grant, &access, charges)) return false;

	record_share(candidate, grant, &access);
	return true;
}

static ipm_ea01_result_t refuse(ipm_ea01_reason_t reason) {
	return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason};
}

static bool valid_balance(const ipm_change_t *changes, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (changes[i].after == UINT64_MAX) return false;
	}
	return true;
}

static bool no_credit(const ipm_change_t *changes, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (changes[i].after > changes[i].before) return false;
	}
	return true;
}

static bool spends_once(const ipm_change_t *changes, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (changes[i].before == 0 || changes[i].after != changes[i].before - 1)
			return false;
	}
	return true;
}

/* 認可済みの各世代を候補上でのみ消費する。親と子を同時に検査する。 */
static bool project_charge(ipm_certificates_t *candidate, const ipm_memory_object_t *object) {
	const ipm_memory_capability_t *cap = &object->value.capability;
	if (!cap->limited || cap->remaining != 1) return true;

	for (size_t i = 0; i < candidate->count; i++) {
		ipm_fact_t *fact = &candidate->facts[i];
		if (!same_ref(fact->ref, object->ref)) continue;
		if (fact->kind != IpmCapability || fact->exhausted) return false;
		fact->exhausted = true;
		return true;
	}
	return false;
}

static ipm_ea01_reason_t policy_reason(ipm_policy_result_t result) {
	switch (result) {
	case IpmPolicyPass: return IpmEa01ReasonNone;
	case IpmPolicyReject: return IpmEa01ReasonDenied;
	case IpmPolicyLimit: return IpmEa01ReasonEvaluationLimit;
	default: return IpmEa01ReasonEvaluationError;
	}
}

/* 新所有者への付け替えを権限には適用しない。旧世代を指す権限はすべて退役する。 */
static bool transfer_candidate(ipm_certificates_t *candidate, ipm_ea01_ref_t source,
			       ipm_ea01_ref_t recipient) {
	bool found = false;
	for (size_t i = 0; i < candidate->count; i++) {
		ipm_fact_t *fact = &candidate->facts[i];
		if (fact->kind == IpmMemoryRegion && same_ref(fact->ref, source)) {
			fact->ref.generation++;
			fact->links[0] = recipient;
			found = true;
		}
		if (fact->kind == IpmCapability && same_ref(fact->links[1], source) && fact->state == IpmActive)
			fact->state = IpmRetiring;
	}

	/* 旧世代を参照した証票は流用しない。 */
	ipm_certificates_t verified = {0};
	if (!found || !ipm_certify(&verified, candidate->facts, candidate->count, candidate->rule)) return false;
	*candidate = verified;
	return true;
}

static ipm_ea01_reason_t check_candidate(const ipm_memory_policy_t *policy,
					 const ipm_ea01_submit_t *submit, const ipm_memory_mapping_t *mapping,
					 ipm_memory_object_t *const *charges, uint64_t operation, bool resume) {
	ipm_certificates_t candidate = policy->registry;
	for (size_t i = 0; i < mapping->count; i++) {
		if (!project_charge(&candidate, charges[i])) return IpmEa01ReasonEvaluationError;
	}

	if (operation == IpmMemoryCreate) {
		const ipm_memory_object_t *region = &policy->registered[policy->count];
		if (candidate.count >= IpmInvariantCapacity) return IpmEa01ReasonResourceLimit;
		candidate.facts[candidate.count++] = (ipm_fact_t){
			.ref = region->ref, .kind = IpmMemoryRegion, .state = IpmActive,
			.links = {region->value.region.reader}};
		ipm_certificates_t verified = {0};
		if (!ipm_certify(&verified, candidate.facts, candidate.count, candidate.rule))
			return IpmEa01ReasonDenied;
		candidate = verified;
	}
	if (operation == IpmMemoryTransfer && policy->ownership &&
	    !transfer_candidate(&candidate, mapping->region, policy->ownership->recipient))
		return IpmEa01ReasonDenied;
	if (!policy->rules) return IpmEa01ReasonNone;

	const ipm_observation_t context = {
		.request = submit, .mapping = mapping, .resources = policy,
		.memory_rights = operation | mapping->rights};
	const ipm_policy_result_t result = resume
		? ipm_boot_check_reissue(policy->rules, &policy->registry, &candidate, &context)
		: ipm_boot_check_request(policy->rules, &policy->registry, &candidate, &context);
	return policy_reason(result);
}

/* 旧計画の写しからアクセス条件を再構築する。再発行や残高の復元は行わない。 */
bool ipm_memory_reauthorize(ipm_memory_policy_t *policy, const ipm_memory_mapping_t *previous,
			    ipm_ea01_ref_t authority) {
	if (!policy || policy->share || (policy->ownership && policy->gate_closed) || !previous || !policy->plan_size || policy->quarantined ||
	    !previous->count || previous->count > IpmMemoryMaxLineage) return false;

	/* 解除を開始した表から旧計画を再認可しない。発行準備中の親権限の再検査は維持する。 */
	const ipm_mapping_release_t *release = policy->release;
	if (release && (release->released || (release->phase != IpmMappingUnused && release->phase != IpmMappingLive)))
		return false;

	ipm_invalidate(&policy->registry);
	if (!ipm_memory_certify(policy)) return false;

	ipm_memory_mapping_t current = *previous;
	current.count = 0;
	const ipm_ea01_submit_t request = {.authority = authority, .principal = previous->principal};
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	const bool permitted = resolve_mapping(policy, current.principal, &current) &&
		authorize(policy, &request, &current, charges, IpmMemoryMap) &&
		!requires_timed_cpu(policy, charges, current.count) &&
		current.count == previous->count && previous->extent.length == current.extent.length &&
		covers(previous->extent, current.extent) &&
		(!policy->rules || check_candidate(policy, &request, &current, charges, IpmMemoryMap, true) == IpmEa01ReasonNone);
	ipm_invalidate(&policy->registry);
	if (!permitted) return false;

	for (size_t i = 0; i < current.count; i++) {
		if (!same_ref(current.lineage[i].ref, previous->lineage[i].ref) ||
		    current.lineage[i].version != previous->lineage[i].version) return false;
	}
	return true;
}

/* 検査済みの登録数まで固定枠を確保済み。停止経路では既存の制限を緩めない。 */
static ipm_memory_limit_t *remember_limit(ipm_memory_policy_t *policy,
					  const ipm_memory_object_t *object) {
	const ipm_memory_capability_t *cap = &object->value.capability;
	size_t i = 0;
	while (i < policy->limit_count && i < IpmInvariantCapacity &&
	       !same_ref(policy->limits[i].ref, object->ref)) i++;
	if (i >= IpmInvariantCapacity) {
		policy->quarantined = true;
		return NULL;
	}

	ipm_memory_limit_t *limit = &policy->limits[i];
	if (i == policy->limit_count) {
		*limit = (ipm_memory_limit_t){.ref = object->ref, .mask = UINT64_MAX,
					     .end = UINT64_MAX, .remaining = UINT64_MAX};
		policy->limit_count++;
	}
	limit->index = (size_t)(object - policy->objects);
	if (object->version > limit->version) limit->version = object->version;
	limit->mask &= cap->mask;
	if (cap->limited) {
		limit->limited = true;
		if (cap->remaining < limit->remaining) limit->remaining = cap->remaining;
	}
	if (cap->narrowed) {
		limit->narrowed = true;
		if (cap->start > limit->start) limit->start = cap->start;
		if (cap->end < limit->end) limit->end = cap->end;
	}
	return limit;
}

static bool can_append(const ipm_memory_batch_t *batch, const ipm_memory_mapping_t *mapping) {
	if (batch->closed || batch->limit > IpmMemoryMaxMappings || batch->count >= batch->limit)
		return false;

	for (size_t i = 0; i < batch->count; i++) {
		const ipm_memory_mapping_t *old = &batch->rows[i].mapping;
		if (!same_ref(old->space, mapping->space) || !same_ref(old->region, mapping->region) ||
		    !same_ref(old->principal, mapping->principal) || old->count != mapping->count ||
		    memcmp(old->lineage, mapping->lineage, mapping->count * sizeof(mapping->lineage[0])) ||
		    (old->gpa < mapping->gpa + mapping->length && mapping->gpa < old->gpa + old->length) ||
		    (old->offset < mapping->offset + mapping->length && mapping->offset < old->offset + old->length))
			return false;
	}
	return true;
}

static ipm_ea01_reason_t spend_budget(ipm_memory_policy_t *policy, size_t count,
				       ipm_memory_object_t *const *charges) {
	ipm_transition_t budget = {.invariant = valid_balance, .constraint = no_credit};
	ipm_change_t changes[IpmTransitionCapacity];
	ipm_memory_limit_t *limits[IpmTransitionCapacity];

	/* 消費の前に、回数制限を持つ祖先の記録枠をすべて確保する。 */
	for (size_t i = 0; i < count; i++) {
		if (!charges[i]->value.capability.limited) continue;
		const size_t at = budget.count;
		if (at == IpmTransitionCapacity) return IpmEa01ReasonResourceLimit;

		limits[at] = remember_limit(policy, charges[i]);
		if (!limits[at]) return IpmEa01ReasonResourceLimit;

		uint64_t *remaining = &charges[i]->value.capability.remaining;
		budget.fields[at] = remaining;
		changes[at] = (ipm_change_t){*remaining, *remaining - 1};
		budget.count++;
	}
	if (!budget.count) return IpmEa01ReasonNone;
	if (!ipm_transition_commit(&budget, changes, budget.count, spends_once))
		return IpmEa01ReasonDenied;

	for (size_t i = 0; i < budget.count; i++) limits[i]->remaining = changes[i].after;
	ipm_invalidate(&policy->registry);
	return IpmEa01ReasonNone;
}

/* 窓ごとに受理と停止を直列化する。候補を外から受け取らず、確定時に作り直す。 */
static ipm_ea01_result_t accept_share(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit) {
	ipm_share_slot_t *slot = policy->share;
	if (!valid_ref(slot->scope) || !same_ref(submit->scope, slot->scope) ||
	    !submit->serial || submit->delegated || slot->closed) return refuse(IpmEa01ReasonDenied);
	if (slot->serial || slot->claim.count || policy->plan_size || policy->batch)
		return refuse(IpmEa01ReasonConflict);

	ipm_memory_mapping_t access = {0};
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	if (!inspect_share(policy, submit, &slot->grant, &access, charges))
		return refuse(IpmEa01ReasonDenied);

	if (policy->rules) {
		const ipm_ea01_reason_t reason = check_candidate(policy, submit, &access, charges,
							       IpmMemoryTransfer | IpmMemoryDelegate, false);
		if (reason != IpmEa01ReasonNone) return refuse(reason);
	}

	const ipm_ea01_reason_t reason = spend_budget(policy, access.count, charges);
	if (reason != IpmEa01ReasonNone) return refuse(reason);

	/* ここから先は固定枠への記録だけで、外部への呼び出しはない。 */
	record_share(&slot->claim, &slot->grant, &access);
	slot->serial = submit->serial;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* 停止資格は割り当ての親系統に対する既存の制御記録からのみ得る。 */
static bool binds_release(const ipm_mapping_release_t *release, const ipm_ea01_submit_t *submit,
			  const ipm_memory_mapping_t *mapping) {
	const ipm_ea01_control_record_t *control = release->control;
	if (!control || !release->observe || control->closed || release->released ||
	    (release->phase != IpmMappingUnused && release->phase != IpmMappingLive) ||
	    !valid_ref(release->mapping) || !valid_ref(release->scope) || submit->delegated ||
	    !same_ref(release->scope, submit->scope) || !same_ref(control->stopper, mapping->principal) ||
	    !same_ref(control->observer, mapping->principal)) return false;

	for (size_t i = 0; i < mapping->count; ++i) {
		if (same_ref(mapping->lineage[i].ref, control->target)) return true;
	}
	return false;
}

static ipm_ea01_result_t publish_reserved(ipm_memory_policy_t *policy,
					  const ipm_ea01_submit_t *submit,
					  const ipm_memory_mapping_t *mapping,
					  ipm_memory_object_t *const *charges) {
	if (policy->rules) {
		const ipm_ea01_reason_t reason = check_candidate(policy, submit, mapping, charges, IpmMemoryMap,
							       policy->permit && policy->permit->epoch > 1);
		if (reason != IpmEa01ReasonNone) return refuse(reason);
	}

	ipm_memory_batch_t *batch = policy->batch;
	if (policy->release && ((batch && !policy->release->release_row) ||
				!binds_release(policy->release, submit, mapping)))
		return refuse(IpmEa01ReasonDenied);
	if (!batch && policy->plan_size) return refuse(IpmEa01ReasonConflict);
	if (!policy->permit) return refuse(IpmEa01ReasonResourceLimit);
	ipm_memory_permit_t next = *policy->permit;
	if (batch) {
		if (!can_append(batch, mapping) || submit->arguments.len > IpmMemoryArgumentCapacity ||
		    next.operation.id > UINT64_MAX - batch->count) return refuse(IpmEa01ReasonConflict);
		next.operation.id += batch->count;
	}

	/* 追加要求の確定までは、最後に発行した計画を照会用に保持する。 */
	uint8_t pending[sizeof(policy->plan)];
	uint8_t *destination = policy->plan_size ? pending : policy->plan;
	const size_t length = ipm_memory_plan(mapping, &next, destination, sizeof(policy->plan));
	if (!length || !ipm_memory_publication_fits(mapping, &next, submit->arguments.len))
		return refuse(IpmEa01ReasonResourceLimit);

	if (policy->release && policy->release->receiver && !ipm_ea01_begin_handoff(policy->release->receiver))
		return refuse(IpmEa01ReasonDenied);
	const ipm_ea01_reason_t reason = spend_budget(policy, mapping->count, charges);
	if (reason != IpmEa01ReasonNone) return refuse(reason);

	if (destination == pending) memcpy(policy->plan, pending, length);
	policy->plan_size = length;

	if (batch) {
		ipm_memory_row_t *row = &batch->rows[batch->count++];
		row->mapping = *mapping;
		row->length = submit->arguments.len;
		memcpy(row->arguments, submit->arguments.data, row->length);
	}

	const ipm_cbor_span_t plan = {policy->plan, length};
	const ipm_ea01_result_t result = ipm_accepted_result(policy->publish(policy->context, submit, mapping, plan));
	if (batch && (result.phase != IpmEa01Completed || result.outcome != IpmEa01OutcomeSuccess))
		batch->closed = true;
	if (policy->release && result.phase == IpmEa01Completed && result.outcome == IpmEa01OutcomeSuccess) {
		if (!batch) policy->release->single = *mapping;
		policy->release->phase = IpmMappingLive;
	}
	return result;
}

/* 共有を認可した系統を割り当ての祖先に限定し、全件を同じ停止ゲートに含める。
 * charges は子から根の順、記録の lineage は識別子の昇順。 */
static bool shared_ancestors(const ipm_share_candidate_t *claim, ipm_memory_object_t *const *charges,
			     size_t count) {
	if (!claim->count || claim->count >= count) return false;

	const size_t first = count - claim->count;
	if (!same_ref(charges[first]->value.capability.holder, claim->transfer.sender)) return false;

	const uint64_t required = IpmMemoryRead | IpmMemoryDelegate | IpmMemoryTransfer;
	for (size_t i = first; i < count; i++) {
		const ipm_memory_object_t *object = charges[i];
		const ipm_memory_capability_t *cap = &object->value.capability;
		if ((cap->rights & cap->mask & required) != required ||
		    !permits_extent(cap, claim->transfer.extent)) return false;

		size_t at = 0;
		while (at < claim->count && !same_ref(claim->lineage[at].ref, object->ref)) at++;
		if (at == claim->count || claim->lineage[at].version != object->version) return false;
	}
	return true;
}

static bool select_mapping(const ipm_memory_policy_t *policy, ipm_ea01_ref_t mapping, size_t *index) {
	const ipm_mapping_release_t *release = policy->release;
	const ipm_memory_batch_t *batch = policy->batch;
	if (!batch) return same_ref(mapping, release->mapping);
	if (!release->release_row || batch->closed || batch->count > batch->limit ||
	    batch->limit > IpmMemoryMaxMappings || !policy->permit ||
	    mapping.generation != release->mapping.generation || mapping.id < release->mapping.id)
		return false;

	const uint64_t offset = mapping.id - release->mapping.id;
	if (offset >= batch->count || (release->released & (1u << offset))) return false;
	*index = (size_t)offset;
	return true;
}

static bool release_selected(ipm_memory_policy_t *policy, size_t index) {
	ipm_mapping_release_t *release = policy->release;
	const ipm_ea01_ref_t target = release->control->target;
	release->phase = IpmMappingClosing;
	if (!policy->batch) {
		if (!policy->close(policy->context, target) ||
		    release->observe(policy, target) != IpmEa01ControlStopped) return false;
		release->phase = IpmMappingStopped;
		return true;
	}

	if (!release->release_row(policy->context, index, policy->permit->epoch)) return false;
	release->released |= 1u << index;
	const unsigned all = (1u << policy->batch->count) - 1;
	release->phase = release->released == all ? IpmMappingStopped : IpmMappingLive;
	return true;
}

/* 通常の解除には発行時と同じ権限系統を要求する。停止資格とは残高を区別する。 */
static ipm_ea01_reason_t authorize_unmap(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit,
					size_t index) {
	const ipm_memory_mapping_t *issued = policy->batch
		? &policy->batch->rows[index].mapping : &policy->release->single;
	ipm_memory_mapping_t current = *issued;
	if (!same_ref(issued->principal, submit->principal) || !resolve_mapping(policy, submit->principal, &current) ||
	    current.extent.length != issued->extent.length || !covers(issued->extent, current.extent))
		return IpmEa01ReasonDenied;

	/* 解除は読み取りを新たに許可しない。規則にも解除に使う権限だけを渡す。 */
	const uint64_t required = IpmMemoryUnlink | IpmMemoryMap;
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	current.rights = 0;
	current.count = 0;
	if (!authorize(policy, submit, &current, charges, required) || requires_timed_cpu(policy, charges, current.count) ||
	    current.count != issued->count ||
	    memcmp(current.lineage, issued->lineage, current.count * sizeof(current.lineage[0])))
		return IpmEa01ReasonDenied;

	if (policy->rules) {
		const ipm_ea01_reason_t reason = check_candidate(policy, submit, &current, charges, required, false);
		if (reason != IpmEa01ReasonNone) return reason;
	}
	return spend_budget(policy, current.count, charges);
}

static ipm_ea01_result_t unmap(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit) {
	ipm_mapping_release_t *release = policy->release;
	const ipm_ea01_control_record_t *control = release->control;
	if (!control || !release->observe || control->closed || policy->gate_closed ||
	    !policy->plan_size || release->phase != IpmMappingLive || !submit->serial || submit->delegated ||
	    !same_ref(release->scope, submit->scope) ||
	    !same_ref(control->stopper, submit->principal) || !same_ref(control->observer, submit->principal))
		return refuse(IpmEa01ReasonDenied);

	ipm_cbor_reader_t reader = {.buf = submit->arguments.data, .len = submit->arguments.len};
	ipm_ea01_ref_t mapping;
	uint64_t fields;
	if (!reader.buf || ipm_cbor_read_array(&reader, &fields) != IpmCborOk || fields != 1 ||
	    !read_ref(&reader, &mapping) || ipm_cbor_finish(&reader) != IpmCborOk)
		return refuse(IpmEa01ReasonInvalid);
	size_t index = 0;
	if (!select_mapping(policy, mapping, &index) || !ipm_memory_certify(policy) ||
	    !active(policy, submit->principal, IpmPrincipal))
		return refuse(IpmEa01ReasonDenied);

	/* 強制停止は独立した制御経路で受ける。停止資格による解除では残高を消費しない。 */
	if (!same_ref(control->target, submit->authority)) {
		const ipm_ea01_reason_t reason = authorize_unmap(policy, submit, index);
		if (reason != IpmEa01ReasonNone) return refuse(reason);
	} else if (policy->rules) {
		const ipm_observation_t view = {.request = submit, .resources = policy};
		const ipm_policy_result_t result = ipm_boot_check_request(
			policy->rules, &policy->registry, &policy->registry, &view);
		if (result != IpmPolicyPass) return refuse(policy_reason(result));
	}

	if (!release_selected(policy, index)) {
		/* 個別解除の結果が不明なら、応答を返す前に親の停止も開始する。 */
		policy->quarantined = true;
		ipm_memory_confirm_quarantine(policy);
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	}

	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static void retire_region_grants(ipm_memory_policy_t *policy, ipm_ea01_ref_t source) {
	for (size_t i = 0; i < policy->count; i++) {
		ipm_memory_object_t *grant = &policy->objects[i];
		if (grant->type != IpmCapability || !same_ref(grant->value.capability.target, source)) continue;
		if (grant->state == IpmActive) grant->state = IpmRetiring;
		grant->value.capability.mask = 0;
		if (grant->version != UINT64_MAX) grant->version++;
	}
}

/* 旧所有者が解除した専有領域を、起動時に指定された主体へ一度だけ渡す。 */
static ipm_ea01_result_t transfer_region(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit) {
	ipm_ownership_t *next = policy->ownership;
	const ipm_mapping_release_t *release = policy->release;
	if (!next || !next->clear || !next->frames || next->successor.ref.id || !policy->registered ||
	    policy->gate_closed || policy->quarantined || policy->batch || policy->share || !policy->plan_size ||
	    !release || !release->control || release->control->closed || release->phase != IpmMappingStopped ||
	    !same_ref(release->scope, submit->scope) || !same_ref(release->single.principal, submit->principal) ||
	    !submit->serial || submit->delegated || !policy->permit || policy->permit->stop)
		return refuse(IpmEa01ReasonDenied);

	ipm_cbor_reader_t reader = {.buf = submit->arguments.data, .len = submit->arguments.len};
	ipm_ea01_ref_t source, recipient;
	uint64_t fields;
	if (!reader.buf || ipm_cbor_read_array(&reader, &fields) != IpmCborOk || fields != 2 ||
	    !read_ref(&reader, &source) || !read_ref(&reader, &recipient) || ipm_cbor_finish(&reader) != IpmCborOk)
		return refuse(IpmEa01ReasonInvalid);
	if (!same_ref(source, release->single.region) || source.generation == UINT64_MAX ||
	    !same_ref(recipient, next->recipient) || recipient.id == submit->principal.id ||
	    !ipm_memory_certify(policy) || !active(policy, recipient, IpmPrincipal))
		return refuse(IpmEa01ReasonDenied);

	ipm_memory_object_t *region = active(policy, source, IpmMemoryRegion);
	if (!region || !same_ref(region->value.region.reader, submit->principal) ||
	    !ipm_memory_check_window(policy, region)) return refuse(IpmEa01ReasonDenied);

	/* 移転には割り当てた部分だけでなく、領域全体に対する権限が必要。 */
	ipm_memory_mapping_t access = {
		.principal = submit->principal, .region = source, .extent = region->value.region.claim};
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	if (!authorize(policy, submit, &access, charges, IpmMemoryTransfer) ||
	    requires_timed_cpu(policy, charges, access.count)) return refuse(IpmEa01ReasonDenied);
	const ipm_ea01_reason_t check = check_candidate(policy, submit, &access, charges, IpmMemoryTransfer, false);
	if (check != IpmEa01ReasonNone) return refuse(check);
	const ipm_ea01_reason_t reason = spend_budget(policy, access.count, charges);
	if (reason != IpmEa01ReasonNone) return refuse(reason);

	policy->gate_closed = true;
	ipm_invalidate(&policy->registry);
	/* 消去結果が不明でも旧権限は再開しない。 */
	retire_region_grants(policy, source);
	if (!ipm_frame_transfer(policy, region) || !ipm_memory_certify(policy)) {
		policy->quarantined = true;
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	}
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static bool allocation_args(ipm_cbor_span_t args, ipm_ea01_ref_t owner, ipm_memory_range_t extent) {
	ipm_cbor_reader_t input = {.buf = args.data, .len = args.len};
	ipm_ea01_ref_t principal, resource;
	uint64_t count, offset, length;
	int exclusive;
	return args.data && ipm_cbor_read_array(&input, &count) == IpmCborOk && count == 5 &&
	       read_ref(&input, &principal) && same_ref(principal, owner) &&
	       read_ref(&input, &resource) && resource.id == extent.resource.id &&
	       resource.generation == extent.resource.generation &&
	       ipm_cbor_read_uint(&input, &offset) == IpmCborOk && offset == extent.start &&
	       ipm_cbor_read_uint(&input, &length) == IpmCborOk && length == extent.length &&
	       ipm_cbor_read_bool(&input, &exclusive) == IpmCborOk && exclusive &&
	       ipm_cbor_finish(&input) == IpmCborOk;
}

/* 署名済みの管理原本が指定する単一の専有領域だけを生成する。 */
static ipm_ea01_result_t allocate_region(ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit) {
	const ipm_creation_t *creation = policy->creation;
	if (policy->gate_closed || policy->allocation || policy->ownership || policy->share ||
	    policy->batch || policy->backing_count != 1 || !policy->registered ||
	    !policy->rules || !policy->rules->resource_count || submit->delegated || !submit->serial ||
	    policy->count >= IpmInvariantCapacity || creation->capacity != policy->count + 1 ||
	    !ipm_memory_certify(policy)) return refuse(IpmEa01ReasonDenied);

	const ipm_memory_object_t *root = active(policy, creation->root, IpmMemoryRoot);
	const ipm_memory_object_t *region = &policy->registered[policy->count];
	const ipm_memory_range_t extent = region->value.region.claim;
	if (!root || !same_ref(root->value.root.owner, submit->principal) ||
	    !same_ref(region->value.region.reader, submit->principal) ||
	    !covers(root->value.root.extent, extent) || !allocation_args(submit->arguments, submit->principal, extent))
		return refuse(IpmEa01ReasonDenied);

	ipm_memory_mapping_t access = {.principal = submit->principal, .region = root->ref, .extent = extent};
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	if (!authorize(policy, submit, &access, charges, IpmMemoryCreate) ||
	    requires_timed_cpu(policy, charges, access.count)) return refuse(IpmEa01ReasonDenied);
	const ipm_ea01_reason_t check = check_candidate(policy, submit, &access, charges, IpmMemoryCreate, false);
	if (check != IpmEa01ReasonNone) return refuse(check);
	/* 停止が先なら、回数の消費と実ページの初期化には進まない。 */
	if (!creation->scope || !ipm_ea01_begin_handoff(creation->scope)) return refuse(IpmEa01ReasonDenied);
	const ipm_ea01_reason_t reason = ipm_frame_create(policy, region, spend_budget, access.count, charges);
	if (reason != IpmEa01ReasonNone && reason != IpmEa01ReasonResultUnavailable) return refuse(reason);

	if (reason == IpmEa01ReasonNone) {
		policy->objects[policy->count++] = *region;
		policy->registered_count++;
		policy->lifecycle[policy->lifecycle_count++] = IpmActive;
		if (ipm_memory_certify(policy))
			return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	}
	policy->quarantined = true;
	ipm_invalidate(&policy->registry);
	return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
}

bool ipm_memory_is_map(const ipm_ea01_submit_t *submit) {
	static const char name[] = "::ea::core::memory_map";
	return submit && submit->version == 1 && submit->operation.data &&
	       submit->operation.len == sizeof(name) - 1 && !memcmp(submit->operation.data, name, sizeof(name) - 1);
}

bool ipm_memory_is_unmap(const ipm_ea01_submit_t *submit) {
	static const char name[] = "::ea::core::memory_unmap";
	return submit && submit->version == 1 && submit->operation.data &&
	       submit->operation.len == sizeof(name) - 1 && !memcmp(submit->operation.data, name, sizeof(name) - 1);
}

ipm_ea01_result_t ipm_memory_issue(void *context, const ipm_ea01_submit_t *submit) {
	ipm_memory_policy_t *policy = context;
	if (policy == NULL || policy->objects == NULL ||
	    policy->close == NULL || submit == NULL || submit->operation.data == NULL)
		return refuse(IpmEa01ReasonInvalid);

	if (policy->creation) {
		static const char allocate[] = "::ea::core::memory_allocate";
		if (submit->version != 1 || submit->operation.len != sizeof(allocate) - 1 ||
		    memcmp(submit->operation.data, allocate, sizeof(allocate) - 1))
			return refuse(IpmEa01ReasonUnsupported);
		return allocate_region(policy, submit);
	}
	if (policy->ownership) {
		static const char transfer[] = "::ea::core::memory_transfer";
		if (policy->gate_closed) return refuse(IpmEa01ReasonDenied);
		if (submit->version == 1 && submit->operation.len == sizeof(transfer) - 1 &&
		    !memcmp(submit->operation.data, transfer, sizeof(transfer) - 1))
			return transfer_region(policy, submit);
	}
	if (policy->release && ipm_memory_is_unmap(submit)) return unmap(policy, submit);

	if (policy->share) {
		const ipm_share_slot_t *slot = policy->share;
		if (same_ref(submit->scope, slot->scope)) return accept_share(policy, submit);
		if (!valid_ref(slot->recipient_scope) || !same_ref(submit->scope, slot->recipient_scope) ||
		    submit->delegated || !submit->serial || policy->batch)
			return refuse(IpmEa01ReasonDenied);
	}
	if (!policy->publish) return refuse(IpmEa01ReasonInvalid);
	if (!ipm_memory_is_map(submit))
		return refuse(IpmEa01ReasonUnsupported);

	ipm_memory_mapping_t mapping = {.principal = submit->principal};
	ipm_memory_object_t *charges[IpmMemoryMaxLineage];
	if (!ipm_read_mapping(submit->arguments, &mapping))
		return refuse(IpmEa01ReasonInvalid);
	if (!ipm_memory_certify(policy) ||
	    !resolve_mapping(policy, submit->principal, &mapping) ||
	    !authorize(policy, submit, &mapping, charges, IpmMemoryMap) ||
	    (policy->share && !shared_ancestors(&policy->share->claim, charges, mapping.count)))
		return refuse(IpmEa01ReasonDenied);

	if (requires_timed_cpu(policy, charges, mapping.count))
		return refuse(IpmEa01ReasonUnsupported);

	return publish_reserved(policy, submit, &mapping, charges);
}

static void restrict_grant(ipm_memory_object_t *object, uint64_t mask,
			   uint64_t start, uint64_t end) {
	ipm_memory_capability_t *cap = &object->value.capability;
	const uint64_t previous_start = cap->narrowed ? cap->start : cap->range.start;
	const uint64_t previous_end = cap->narrowed ? cap->end : cap->range.start + cap->range.length;

	if (start < previous_start) start = previous_start;
	if (end > previous_end) end = previous_end;
	mask &= cap->mask;
	if (end <= start) mask = 0;
	if (mask == cap->mask && (mask == 0 || (start == previous_start && end == previous_end)))
		return;

	/* 新しい版を表せないときも停止処理を継続する。 */
	if (object->version == UINT64_MAX) {
		cap->mask = 0;
		return;
	}

	object->version++;
	cap->mask = mask;
	if (mask == 0 || (start == previous_start && end == previous_end)) return;
	cap->narrowed = true;
	cap->start = start;
	cap->end = end;
}

static bool close_grant(ipm_memory_policy_t *policy, ipm_memory_object_t *object,
			ipm_memory_limit_t *limit) {
	ipm_memory_capability_t *cap = &object->value.capability;
	ipm_invalidate(&policy->registry);
	/* 停止応答を待つ間も発行済みの行を残し、旧許可表の再出力を止める。 */
	if (policy->batch) policy->batch->closed = true;
	if (policy->share) policy->share->closed = true;
	ipm_mapping_closing(policy);
	cap->closing = true;
	if (limit) limit->closing = true;
	if (!policy->close(policy->context, object->ref)) return false;

	if (limit) limit->closing = false;
	cap->closing = false;
	return true;
}

static bool cutoff(ipm_memory_policy_t *policy, ipm_ea01_ref_t target, uint64_t mask,
		   const ipm_memory_range_t *range) {
	if (policy == NULL || policy->objects == NULL || policy->close == NULL) return false;
	ipm_memory_object_t *object = lookup(policy, target, IpmCapability);
	if (object == NULL) return false;

	ipm_memory_capability_t *cap = &object->value.capability;
	if (range != NULL && !covers(cap->range, *range)) return false;

	/* 応答を失っても縮小前の条件で発行できないよう、先に制限を確定する。 */
	restrict_grant(object, mask, range ? range->start : 0,
		       range ? range->start + range->length : UINT64_MAX);
	return close_grant(policy, object, remember_limit(policy, object));
}

bool ipm_memory_restrict(ipm_memory_policy_t *policy, ipm_ea01_ref_t target, uint64_t keep) {
	return cutoff(policy, target, keep, NULL);
}

bool ipm_memory_narrow(ipm_memory_policy_t *policy, ipm_ea01_ref_t target,
		       ipm_memory_range_t keep) {
	return cutoff(policy, target, UINT64_MAX, &keep);
}

bool ipm_memory_shorten(ipm_memory_policy_t *policy, ipm_ea01_ref_t target,
			ipm_eap1_deadline_t keep) {
	if (!policy || !policy->objects || !policy->close ||
	    !keep.clock_epoch || keep.not_before >= keep.expires_at) return false;
	ipm_memory_object_t *object = lookup(policy, target, IpmCapability);
	if (!object) return false;

	ipm_memory_capability_t *cap = &object->value.capability;
	ipm_memory_limit_t *limit = remember_limit(policy, object);
	if (!limit || !cap->mask) return ipm_memory_revoke(policy, target);

	/* 登録時の期限は変更せず、同じ時計世代で重なる期間だけを残す。 */
	const ipm_eap1_deadline_t *old = limit->window.clock_epoch ? &limit->window : cap->deadline;
	if (old) {
		if (old->clock_epoch != keep.clock_epoch) return ipm_memory_revoke(policy, target);
		if (keep.not_before < old->not_before) keep.not_before = old->not_before;
		if (keep.expires_at > old->expires_at) keep.expires_at = old->expires_at;
		if (keep.not_before == old->not_before && keep.expires_at == old->expires_at)
			return close_grant(policy, object, limit);
	}

	if (keep.not_before >= keep.expires_at || object->version == UINT64_MAX ||
	    object->version < limit->version) return ipm_memory_revoke(policy, target);

	limit->window = keep;
	limit->version = ++object->version;
	cap->time_restricted = true;
	return close_grant(policy, object, limit);
}

bool ipm_memory_revoke(void *context, ipm_ea01_ref_t target) {
	return ipm_memory_restrict(context, target, 0);
}
