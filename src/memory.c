/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory.h"
#include "ea01_ref.h"

#include <string.h>

#define PageSize UINT64_C(4096)
#define MemoryRights (IpmMemoryRead | IpmMemoryWrite | IpmMemoryExecute | \
		      IpmMemoryMap | IpmMemoryDelegate)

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

static bool read_mapping(ipm_cbor_span_t args, ipm_memory_mapping_t *mapping) {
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

/* The boot profile reserves a read-only GPA window and an initialized claim.
 * Neither the resource identity nor the sharing decision comes from the caller. */
static bool resolve_mapping(const ipm_memory_policy_t *policy, ipm_ea01_ref_t principal,
			    ipm_memory_mapping_t *mapping) {
	const ipm_memory_object_t *space = active(policy, mapping->space, IpmAddressSpace);
	const ipm_memory_object_t *region = active(policy, mapping->region, IpmMemoryRegion);
	if (space == NULL || region == NULL || !region->value.region.initialized ||
	    !same_ref(principal, space->value.space.principal) ||
	    !same_ref(principal, region->value.region.reader) ||
	    mapping->rights != IpmMemoryRead ||
	    !contains(space->value.space.gpa, space->value.space.length,
		      mapping->gpa, mapping->length))
		return false;

	const ipm_memory_range_t claim = region->value.region.claim;
	if (claim.resource.id == 0 || claim.resource.generation == 0 ||
	    claim.start > UINT64_MAX - claim.length ||
	    !contains(0, claim.length, mapping->offset, mapping->length) ||
	    (claim.start | mapping->gpa | mapping->offset | mapping->length) % PageSize != 0)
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

static bool authorize(const ipm_memory_policy_t *policy, const ipm_ea01_submit_t *submit,
		      ipm_memory_mapping_t *mapping, ipm_memory_capability_t **charges) {
	ipm_ea01_ref_t current = submit->authority;
	const ipm_memory_capability_t *child = NULL;
	uint64_t required = IpmMemoryMap | mapping->rights;

	for (;;) {
		ipm_memory_object_t *object = active(policy, current, IpmCapability);
		if (object == NULL || !add_authority(mapping, object)) return false;

		ipm_memory_capability_t *cap = &object->value.capability;
		if (cap->closing || !same_ref(cap->target, mapping->region) ||
		    active(policy, cap->holder, IpmPrincipal) == NULL ||
		    (cap->rights & ~(uint64_t)MemoryRights) != 0 ||
		    (cap->rights & cap->mask & required) != required ||
		    (cap->limited && cap->remaining == 0) ||
		    !covers(cap->range, mapping->extent))
			return false;

		if (child == NULL) {
			if (!same_ref(cap->holder, submit->principal)) return false;
		} else if ((child->rights & ~cap->rights) != 0 || !covers(cap->range, child->range)) {
			return false;
		}

		charges[mapping->count - 1] = cap;
		if (cap->parent.id == 0 && cap->parent.generation == 0) return true;
		current = cap->parent;
		child = cap;
		required |= IpmMemoryDelegate;
	}
}

static ipm_ea01_result_t refuse(ipm_ea01_reason_t reason) {
	return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason};
}

ipm_ea01_result_t ipm_memory_issue(void *context, const ipm_ea01_submit_t *submit) {
	static const char name[] = "::ea::core::memory_map";
	ipm_memory_policy_t *policy = context;
	if (policy == NULL || policy->objects == NULL || policy->publish == NULL ||
	    policy->close == NULL || submit == NULL || submit->operation.data == NULL)
		return refuse(IpmEa01ReasonInvalid);
	if (submit->version != 1 || submit->operation.len != sizeof(name) - 1 ||
	    memcmp(submit->operation.data, name, sizeof(name) - 1) != 0)
		return refuse(IpmEa01ReasonUnsupported);

	ipm_memory_mapping_t mapping = {.principal = submit->principal};
	ipm_memory_capability_t *charges[IpmMemoryMaxLineage];
	if (!read_mapping(submit->arguments, &mapping))
		return refuse(IpmEa01ReasonInvalid);
	if (!resolve_mapping(policy, submit->principal, &mapping) ||
	    !authorize(policy, submit, &mapping, charges))
		return refuse(IpmEa01ReasonDenied);

	/* Reserve shared budgets before publication. A lost reply keeps the
	 * reservation, so a sibling cannot spend it a second time. */
	for (size_t i = 0; i < mapping.count; i++) {
		if (charges[i]->limited) charges[i]->remaining--;
	}
	const ipm_ea01_result_t result = policy->publish(policy->context, submit, &mapping);
	if (result.phase == IpmEa01NotIssued && result.outcome == IpmEa01OutcomeFailure) {
		for (size_t i = 0; i < mapping.count; i++) {
			if (charges[i]->limited) charges[i]->remaining++;
		}
	}
	return result;
}

bool ipm_memory_restrict(ipm_memory_policy_t *policy, ipm_ea01_ref_t target, uint64_t keep) {
	if (policy == NULL || policy->objects == NULL || policy->close == NULL) return false;
	ipm_memory_object_t *object = lookup(policy, target, IpmCapability);
	if (object == NULL) return false;

	/* Even if the close reply is lost, do not admit new work under the old mask.
	 * Retrying the fixed control is independent of lifecycle and budget. */
	ipm_memory_capability_t *cap = &object->value.capability;
	const uint64_t next = cap->mask & keep;
	if (next != cap->mask) {
		if (object->version == UINT64_MAX) {
			/* No fresh version can describe a residual grant. */
			cap->mask = 0;
		} else {
			cap->mask = next;
			object->version++;
		}
	}

	cap->closing = true;
	if (!policy->close(policy->context, target)) return false;
	cap->closing = false;
	return true;
}

bool ipm_memory_revoke(void *context, ipm_ea01_ref_t target) {
	return ipm_memory_restrict(context, target, 0);
}
