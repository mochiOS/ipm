/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory.h"
#include "../src/frame_access.h"
#include "../src/ea01_gate.h"
#include "../src/memory_claim.h"
#include "../src/process_share.h"
#include "../src/boot_policy.h"
#include "ea01.h"
#include "../src/wire_write.h"
#include "framework/test.h"

#include <string.h>

static uint8_t ram[16384] __attribute__((aligned(4096)));

static const uint8_t operation[] = "::ea::core::memory_map";
static const uint8_t arguments[] = {
	0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3, 0x20, 0, 0, 0x19, 0x10, 0, 1};
static const ipm_ea01_submit_t request = {
	.serial = 7, .principal = {1, 1}, .authority = {8, 1}, .version = 1,
	.operation = {operation, sizeof(operation) - 1},
	.arguments = {arguments, sizeof(arguments)}};

static const ipm_memory_gate_t gates[] = {
	{{11, 1}, 0}, {{12, 1}, 1}, {{13, 1}, 2}, {{14, 1}, 2},
	{{15, 1}, 3}, {{16, 1}, 4}, {{17, 1}, 5}, {{18, 1}, 6}};
static const ipm_memory_permit_t permit = {
	.operation = {7, 1}, .step = 1, .epoch = 1, .reservation = {9, 1},
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

struct fixture {
	ipm_frame_table_t frames;
	ipm_memory_policy_t policy;
	ipm_memory_object_t objects[7];
	ipm_memory_backing_t backings[2];
	ipm_ea01_result_t result;
	ipm_memory_mapping_t mapping;
	uint64_t expected_remaining;
	unsigned issued;
	unsigned closes;
};

static ipm_ea01_result_t publish(void *context, const ipm_ea01_submit_t *submit,
				 const ipm_memory_mapping_t *mapping, ipm_cbor_span_t plan) {
	struct fixture *test = context;
	Assert(plan.len && plan.len == test->policy.plan_size && plan.data == test->policy.plan);
	Assert(mapping->count == 2);
	Assert(mapping->lineage[0].ref.id == 5 && mapping->lineage[0].version == test->objects[4].version);
	Assert(mapping->lineage[1].ref.id == submit->authority.id);
	Assert(mapping->extent.start == 4096 && mapping->extent.length == 4096);
	Assert(mapping->extent.resource.id == 17 && mapping->extent.resource.generation == 2);
	Assert(test->objects[4].value.capability.remaining == test->expected_remaining);
	test->mapping = *mapping;
	test->issued++;
	return test->result;
}

static bool close_gate(void *context, ipm_ea01_ref_t target) {
	struct fixture *test = context;
	Assert(target.id == 5 && target.generation == 1);
	if (test->policy.batch) Assert(test->policy.batch->closed);
	return ++test->closes > 1;
}

static void setup_reader(struct fixture *test, ipm_ea01_ref_t reader) {
	const ipm_memory_capability_t child = {
		.holder = {1, 1}, .target = {2, 1}, .parent = {5, 1},
		.range = {{17, 2}, 4096, 4096},
		.rights = IpmMemoryMap | IpmMemoryRead, .mask = UINT64_MAX};
	*test = (struct fixture){
		.policy = {test->objects, 7, publish, close_gate, test, test->backings, 1, .permit = &permit},
		.backings = {{{17, 2}, (uintptr_t)ram, sizeof(ram)}, {{19, 1}, (uintptr_t)(ram + 8192), 8192}},
		.objects = {
			{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
			{{2, 1}, 1, IpmMemoryRegion, IpmActive,
			 {.region = {{{17, 2}, 4096, 8192}, reader, true}}},
			{{3, 1}, 1, IpmAddressSpace, IpmActive,
			 {.space = {{1, 1}, 0x32000, 4096}}},
			{.ref = {4, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
			{{5, 1}, 3, IpmCapability, IpmActive,
			 {.capability = {.holder = {4, 1}, .target = {2, 1},
					 .range = {{17, 2}, 4096, 8192},
					 .rights = IpmMemoryMap | IpmMemoryRead | IpmMemoryDelegate,
					 .mask = UINT64_MAX, .limited = true, .remaining = 1}}},
			{{8, 1}, 1, IpmCapability, IpmActive, {.capability = child}},
			{{9, 1}, 1, IpmCapability, IpmActive, {.capability = child}}},
		.result = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone}};
	Assert(ipm_frame_bind(&test->frames, &test->policy, &test->objects[1], ram + 4096, 8192));
}

static void setup(struct fixture *test) {
	setup_reader(test, (ipm_ea01_ref_t){1, 1});
}

static void denied(struct fixture *test) {
	Assert(ipm_memory_issue(&test->policy, &request).reason == IpmEa01ReasonDenied);
	Assert(test->issued == 0 && test->objects[4].value.capability.remaining == 1);
}

static void binds_the_full_window_until_shutdown(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_policy_t alias = test.policy;
	alias.allocation = NULL;
	alias.backing_count = 2;
	ipm_memory_object_t region = test.objects[1];
	region.ref.id++;
	region.value.region.claim = (ipm_memory_range_t){{19, 1}, 0, 4096};

	Assert(!ipm_frame_bind(&test.frames, &alias, &region, ram + 8192 + region.value.region.claim.start, 4096));
	Assert(!ipm_frame_close(&test.frames, test.policy.allocation->ticket));
	Assert(!ipm_frame_bind(&test.frames, &alias, &region, ram + 8192 + region.value.region.claim.start, 4096));
	region.value.region.claim.start = 4096;
	Assert(ipm_frame_bind(&test.frames, &alias, &region, ram + 8192 + region.value.region.claim.start, 4096));
	Assert(!ipm_frame_bind(&test.frames, &alias, &region, ram + 8192 + region.value.region.claim.start, 4096));

	test.backings[0].base += 4096;
	denied(&test);
	test.backings[0].base = (uintptr_t)ram;
	test.policy.allocation = alias.allocation;
	denied(&test);
	test.policy.allocation = NULL;
	denied(&test);
}

static void waits_for_dma_before_binding(void) {
	struct fixture test;
	setup(&test);
	ipm_frame_table_t frames = {0};
	ipm_memory_policy_t alias = test.policy;
	alias.allocation = NULL;
	alias.backing_count = 2;
	const ipm_frame_plan_t plan = {{3, 1}, 2, IpmDmaWrite, {{19, 1}, 4095, 2}};
	ipm_frame_ticket_t ticket;
	Assert(ipm_frame_reserve(&frames, &alias, &plan, 1, &ticket));
	Assert(ipm_frame_close(&frames, ticket));
	const uint64_t first = (uintptr_t)ram >> 12;
	ipm_frame_stop_t stop = {ticket, IpmDmaWrite, first + 2, first + 3, false, true, true};
	Assert(!ipm_frame_release(&frames, &stop));
	Assert(!ipm_frame_bind(&frames, &alias, &test.objects[1], ram + 4096, 8192));

	stop.drained = true;
	Assert(ipm_frame_release(&frames, &stop));
	Assert(ipm_frame_bind(&frames, &alias, &test.objects[1], ram + 4096, 8192));
	Assert(!ipm_frame_reserve(&frames, &alias, &plan, 1, &ticket));
}

static void changed_window_blocks_issue(void) {
	struct fixture test;
	setup(&test);
	ram[12287] = 1;
	denied(&test);
	ram[12287] = 0;
	denied(&test);
	Assert(test.policy.quarantined && !test.policy.registry.rule);
}

static void lost_initialization_stops_recovery(void) {
	for (unsigned i = 0; i < 2; i++) {
		struct fixture test;
		setup(&test);
		test.objects[4].value.capability.remaining = 2;
		test.expected_remaining = 1;
		ipm_memory_object_t original[7];
		memcpy(original, test.objects, sizeof(original));
		test.policy.registered = original;
		test.policy.registered_count = 7;
		test.policy.fallback = test.objects[4].ref;
		Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
		Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

		/* 公開した先頭ページの外側も同じ固定枠に含む。 */
		if (i) test.objects[1].value.region.initialized = false;
		else ram[12287] = 1;
		Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
		Assert(test.policy.quarantined && test.closes == 1 && !test.policy.gate_closed);
		Assert(!test.policy.registry.rule && test.policy.plan_size);

		ram[12287] = 0;
		test.objects[1].value.region.initialized = true;
		Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
		Assert(ipm_memory_confirm_quarantine(&test.policy));
		Assert(test.policy.gate_closed && test.closes == 2);
		Assert(test.issued == 1 && test.objects[4].value.capability.remaining == 1);
	}
}

static void checks_types_generations_and_holders(void) {
	struct fixture test;
	for (size_t i = 0; i < 6; i++) {
		setup(&test);
		test.objects[i].state = IpmRetiring;
		denied(&test);
		setup(&test);
		test.objects[i].ref.generation++;
		denied(&test);
		setup(&test);
		test.objects[i].version = 0;
		denied(&test);
	}
	setup(&test);
	test.objects[2].type = IpmPrincipal;
	denied(&test);
	setup(&test);
	test.objects[6].ref.id = 8;
	denied(&test);
	setup(&test);
	test.objects[5].value.capability.holder.id = 4;
	denied(&test);
	setup(&test);
	test.objects[1].value.region.reader.id = 4;
	denied(&test);
	setup(&test);
	test.objects[2].value.space.principal.id = 4;
	denied(&test);
}

static void checks_claim_and_lineage(void) {
	struct fixture test;
	setup(&test);
	test.objects[1].value.region.initialized = false;
	denied(&test);
	setup(&test);
	test.objects[1].value.region.claim.start = UINT64_MAX - 4095;
	denied(&test);
	setup(&test);
	test.objects[4].value.capability.range.resource.generation++;
	denied(&test);
	setup(&test);
	test.objects[4].value.capability.range.length = 4095;
	denied(&test);
	setup(&test);
	test.objects[4].value.capability.parent = test.objects[4].ref;
	denied(&test);
	setup(&test);
	test.objects[4].value.capability.rights = IpmMemoryRead | IpmMemoryMap;
	denied(&test);
	setup(&test);
	test.objects[5].value.capability.rights |= IpmMemoryWrite;
	denied(&test);
	setup(&test);
	test.objects[5].value.capability.rights = IpmMemoryRead;
	denied(&test);
}

static void resolves_exclusive_claims_before_charging(void) {
	struct fixture test;
	setup(&test);
	test.policy.backing_count = 2;
	test.objects[6] = (ipm_memory_object_t){
		{9, 1}, 1, IpmMemoryRegion, IpmActive,
		{.region = {{{19, 1}, 0, 4096}, {4, 1}, true}}};

	/* 要求範囲外でも、元の割当の後半が別名と重なる。 */
	denied(&test);
	test.objects[6].state = IpmRetiring;
	denied(&test);
	test.objects[6].value.region.claim.start = 4096;
	test.policy.backing_count = 1;
	denied(&test);
	test.policy.backing_count = 2;
	test.backings[1].resource.generation++;
	denied(&test);
	test.backings[1].resource.generation--;
	test.backings[1].base = UINT64_MAX - 4095;
	denied(&test);

	/* 隣り合う半開区間は競合しない。 */
	test.backings[1].base = (uintptr_t)(ram + 8192);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(test.issued == 1);
}

static void rejects_ambiguous_backing_registrations(void) {
	struct fixture test;
	setup(&test);
	test.policy.backing_count = 0;
	denied(&test);
	test.policy.backing_count = 2;
	test.backings[1] = test.backings[0];
	denied(&test);
	test.policy.backing_count = 1;
	test.backings[0].size = 8192;
	denied(&test);
}

static void prepares_authorized_share(void) {
	struct fixture test;
	setup(&test);
	const uint64_t rights = IpmMemoryRead | IpmMemoryTransfer | IpmMemoryDelegate;
	ipm_memory_capability_t *child = &test.objects[5].value.capability;
	ipm_memory_capability_t *parent = &test.objects[4].value.capability;
	child->range = parent->range;
	child->rights = parent->rights = rights;
	ipm_memory_object_t original[7];
	memcpy(original, test.objects, sizeof(original));
	test.policy.registered = original;
	test.policy.registered_count = 7;

	static const uint8_t name[] = "::ea::core::memory_share";
	uint8_t args[] = {0x83, 0x82, 2, 1, 0x82, 4, 1, IpmMemoryRead, 0};
	ipm_ea01_submit_t share = request;
	share.operation = (ipm_cbor_span_t){name, sizeof(name) - 1};
	share.arguments = (ipm_cbor_span_t){args, sizeof(args) - 1};
	ipm_memory_transfer_t grant = {
		.sender = {1, 1}, .recipient = {4, 1}, .region = {2, 1}, .version = 1,
		.extent = parent->range, .rights = IpmMemoryRead};
	ipm_share_candidate_t candidate = {0};

	Assert(!ipm_memory_prepare_share(&test.policy, &share, NULL, &candidate));
	share.serial = 0;
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	share.serial = request.serial;
	share.delegated = true;
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	share.delegated = false;
	for (size_t i = 0; i < share.arguments.len; i++) {
		args[i] ^= 1;
		Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
		args[i] ^= 1;
	}
	share.arguments.len++;
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	share.arguments.len--;
	grant.version++;
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	grant.version--;
	grant.extent.length -= 4096;
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	grant.extent.length += 4096;

	const uint64_t required[] = {IpmMemoryRead, IpmMemoryTransfer, IpmMemoryDelegate};
	for (size_t i = 0; i < 3; i++) {
		child->mask = ~required[i];
		Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
		child->mask = UINT64_MAX;
		parent->mask = ~required[i];
		Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
		parent->mask = UINT64_MAX;
	}
	parent->remaining = 0;
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	parent->remaining = 1;
	Assert(!candidate.count);
	Assert(ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	Assert(candidate.count == 2 && candidate.lineage[0].ref.id == 5 && candidate.lineage[1].ref.id == 8);
	Assert(candidate.transfer.recipient.id == 4 && candidate.transfer.extent.length == 8192);
	Assert(ipm_memory_issue(&test.policy, &share).reason == IpmEa01ReasonUnsupported);
	Assert(parent->remaining == 1 && !test.issued && !test.policy.plan_size);

	Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(!ipm_memory_prepare_share(&test.policy, &share, &grant, &candidate));
	Assert(!test.issued && !test.policy.plan_size);
}

static void checks_canonical_arguments(void) {
	struct fixture test;
	setup(&test);
	ipm_ea01_submit_t submit = request;
	uint8_t args[sizeof(arguments) + 1] = {0};
	memcpy(args, arguments, sizeof(arguments));
	submit.arguments.data = args;
	args[11] = 1;
	Assert(ipm_memory_issue(&test.policy, &submit).reason == IpmEa01ReasonDenied);
	args[11] = 0;
	args[16] = IpmMemoryWrite | IpmMemoryExecute;
	Assert(ipm_memory_issue(&test.policy, &submit).reason == IpmEa01ReasonDenied);
	args[16] = 1;
	submit.arguments.len++;
	Assert(ipm_memory_issue(&test.policy, &submit).reason == IpmEa01ReasonInvalid);
	submit.version++;
	Assert(ipm_memory_issue(&test.policy, &submit).reason == IpmEa01ReasonUnsupported);
	Assert(test.issued == 0);
}

static void shares_ancestor_budget_across_siblings(void) {
	struct fixture test;
	setup(&test);
	test.result = (ipm_ea01_result_t){
		IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01IssuedUnknown);
	ipm_ea01_submit_t sibling = request;
	sibling.authority.id = 9;
	Assert(ipm_memory_issue(&test.policy, &sibling).reason == IpmEa01ReasonDenied);
	Assert(test.issued == 1 && test.objects[4].value.capability.remaining == 0);
}

static void accepted_plan_survives_adapter_refusal(void) {
	struct fixture test;
	setup(&test);
	test.result = (ipm_ea01_result_t){
		IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonConflict};
	const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &request);
	Assert(result.phase == IpmEa01Completed && result.outcome == IpmEa01OutcomeFailure);
	Assert(result.reason == IpmEa01ReasonConflict && test.objects[4].value.capability.remaining == 0);

	uint8_t saved[sizeof(test.policy.plan)];
	memcpy(saved, test.policy.plan, sizeof(saved));
	const size_t length = test.policy.plan_size;
	Assert(length != 0 && test.issued == 1);

	/* 残回数だけが変わっても、確定済みの予約は再利用しない。 */
	test.objects[4].value.capability.remaining = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01NotIssued);
	Assert(test.issued == 1 && test.objects[4].value.capability.remaining == 1);
	Assert(test.policy.plan_size == length && memcmp(saved, test.policy.plan, length) == 0);
}

static void invalid_refusal_cannot_restore_a_budget(void) {
	struct fixture test;
	setup(&test);
	test.result = (ipm_ea01_result_t){
		IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonKeyConflict};

	const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &request);
	Assert(result.phase == IpmEa01IssuedUnknown);
	Assert(result.reason == IpmEa01ReasonResultUnavailable);
	Assert(test.objects[4].value.capability.remaining == 0);

	ipm_ea01_submit_t sibling = request;
	sibling.authority.id = 9;
	Assert(ipm_memory_issue(&test.policy, &sibling).reason == IpmEa01ReasonDenied);
	Assert(test.issued == 1);
}

static void reserves_the_entire_lineage_or_nothing(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_capability_t *child = &test.objects[5].value.capability;
	child->limited = true;
	child->remaining = 2;
	test.objects[4].value.capability.remaining = 0;
	Assert(ipm_memory_issue(&test.policy, &request).reason == IpmEa01ReasonDenied);
	Assert(child->remaining == 2 && test.issued == 0);

	test.objects[4].value.capability.remaining = 1;
	ipm_memory_permit_t incomplete = permit;
	incomplete.reservation.generation = 0;
	test.policy.permit = &incomplete;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01NotIssued);
	Assert(child->remaining == 2 && test.objects[4].value.capability.remaining == 1);
	Assert(!test.policy.plan_size && !test.issued);

	test.policy.permit = &permit;
	test.result = (ipm_ea01_result_t){
		IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(child->remaining == 1 && test.objects[4].value.capability.remaining == 0);
}

static void publication_capacity_precedes_charging(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_gate_t dependencies[sizeof(gates) / sizeof(gates[0])];
	memcpy(dependencies, gates, sizeof(gates));
	ipm_memory_permit_t candidate = permit;
	candidate.gates = dependencies;
	test.policy.permit = &candidate;
	ipm_memory_capability_t *parent = &test.objects[4].value.capability;
	ipm_memory_capability_t *child = &test.objects[5].value.capability;
	child->limited = true;
	child->remaining = 1;

	/* 計画単体の長さは同じでも、依存先の世代を含む射影は枠に収まらない。 */
	for (size_t i = 0; i < candidate.count; i++) dependencies[i].ref.generation = UINT64_MAX;
	Assert(ipm_memory_issue(&test.policy, &request).reason == IpmEa01ReasonResourceLimit);
	Assert(!test.issued && !test.policy.plan_size && parent->remaining == 1 && child->remaining == 1);

	memcpy(dependencies, gates, sizeof(gates));
	dependencies[candidate.count - 1].ref.generation = 0;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01NotIssued);
	Assert(!test.issued && !test.policy.plan_size && parent->remaining == 1 && child->remaining == 1);
	Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(parent->closing && !parent->mask);
	Assert(ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(!parent->closing && test.closes == 2 && !test.issued);
}

static void maximum_dependencies_preserve_the_stop_path(void) {
	struct fixture test;
	setup(&test);

	/* 主体、領域、アドレス空間、委任元に続けて最大深度の権限を並べる。 */
	ipm_memory_object_t objects[4 + IpmMemoryMaxLineage];
	memcpy(objects, test.objects, 4 * sizeof(*objects));
	ipm_memory_gate_t dependencies[6 + IpmMemoryMaxLineage];
	dependencies[0] = gates[0];
	dependencies[1] = gates[1];
	for (size_t i = 0; i < IpmMemoryMaxLineage; i++) {
		ipm_memory_object_t *object = &objects[4 + i];
		*object = test.objects[4];
		object->ref.id = 5 + i;
		if (i) object->value.capability.parent = objects[3 + i].ref;
		dependencies[2 + i] = (ipm_memory_gate_t){{13 + i, 1}, 2};
	}
	for (size_t i = 0; i < 4; i++)
		dependencies[2 + IpmMemoryMaxLineage + i] =
			(ipm_memory_gate_t){{13 + IpmMemoryMaxLineage + i, 1}, (uint8_t)(3 + i)};

	ipm_memory_object_t *leaf = &objects[3 + IpmMemoryMaxLineage];
	leaf->value.capability.holder = request.principal;
	ipm_ea01_submit_t submit = request;
	submit.authority = leaf->ref;
	ipm_memory_permit_t candidate = permit;
	candidate.gates = dependencies;
	candidate.count = sizeof(dependencies) / sizeof(dependencies[0]);
	test.policy.permit = &candidate;
	test.policy.objects = objects;
	test.policy.count = sizeof(objects) / sizeof(objects[0]);

	Assert(ipm_memory_certify(&test.policy));
	/* 全祖先の期限判定は、射影の容量不足や残回数の消費よりも前に行う。 */
	const ipm_eap1_deadline_t deadline = {.clock_epoch = 1, .expires_at = 100};
	for (size_t i = 4; i < test.policy.count; i++) {
		objects[i].value.capability.deadline = &deadline;
		Assert(ipm_memory_issue(&test.policy, &submit).reason == IpmEa01ReasonUnsupported);
		Assert(!test.policy.limit_count && !test.policy.plan_size && !test.issued);
		objects[i].value.capability.deadline = NULL;
	}

	Assert(ipm_memory_issue(&test.policy, &submit).reason == IpmEa01ReasonResourceLimit);
	Assert(!test.issued && !test.policy.plan_size);
	for (size_t i = 4; i < test.policy.count; i++)
		Assert(objects[i].value.capability.remaining == 1);
	Assert(!ipm_memory_revoke(&test.policy, objects[4].ref));
	Assert(ipm_memory_revoke(&test.policy, objects[4].ref));
	Assert(test.closes == 2 && !objects[4].value.capability.mask);
}

static void publication_size_matches_encoding(void) {
	struct fixture test;
	setup(&test);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	const uint8_t digest[32] = {0};
	uint8_t bytes[IpmMemoryPublicationCapacity];
	size_t size = ipm_memory_projection(&test.mapping, &permit, digest, bytes, sizeof(bytes));
	Assert(size && size < sizeof(bytes));
	const size_t available = sizeof(bytes) - size;
	Assert(ipm_memory_publication_fits(&test.mapping, &permit, available));
	Assert(!ipm_memory_publication_fits(&test.mapping, &permit, available + 1));
	Assert(!ipm_memory_publication_fits(&test.mapping, &permit, SIZE_MAX));
}

static void recovery_projection_requires_stop_evidence(void) {
	struct fixture test;
	setup(&test);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	ipm_memory_stop_t stop = {.control = permit.reservation, .epoch = permit.epoch, .digest = {7}};
	ipm_memory_permit_t next = permit;
	next.epoch++;
	next.operation.generation++;
	next.reservation.generation++;
	Assert(!ipm_memory_publication_fits(&test.mapping, &next, sizeof(arguments)));
	next.stop = &stop;
	Assert(ipm_memory_publication_fits(&test.mapping, &next, sizeof(arguments)));

	const uint8_t digest[32] = {1};
	uint8_t bytes[IpmMemoryResumeCapacity];
	size_t length = ipm_memory_projection(&test.mapping, &next, digest, bytes, sizeof(bytes));
	Assert(length > 8 * 43 && length <= sizeof(bytes) - sizeof(arguments));
	Assert(!ipm_memory_projection(&test.mapping, &next, digest, bytes, length - 1));
	Assert(ipm_memory_projection(&test.mapping, &next, digest, bytes, length) == length);

	const uint8_t *rows = bytes + length - 8 * 43;
	Assert(rows[-1] == 0x88);
	for (size_t i = 0; i < 8; i++) {
		const uint8_t prefix[] = {0x85, 0x82, (uint8_t)(11 + i), 1, 1, 2, 0x82, 9, 1, 0x58, 32};
		Assert(!memcmp(rows, prefix, sizeof(prefix)));
		Assert(!memcmp(rows + sizeof(prefix), stop.digest, sizeof(stop.digest)));
		rows += 43;
	}
	stop.control.generation++;
	Assert(!ipm_memory_publication_fits(&test.mapping, &next, sizeof(arguments)));
	stop.control.generation--;
	stop.epoch++;
	Assert(!ipm_memory_publication_fits(&test.mapping, &next, sizeof(arguments)));
}

static void ancestor_cutoff_precedes_reissue(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	parent->value.capability.rights |= IpmMemoryWrite;

	/* Read survives the restriction, but cannot reuse the old projection
	 * while the close is unconfirmed. Both siblings depend on this gate. */
	const uint64_t keep = ~(uint64_t)IpmMemoryWrite;
	Assert(!ipm_memory_restrict(&test.policy, parent->ref, keep));
	Assert(parent->version == 4);
	denied(&test);
	ipm_ea01_submit_t sibling = request;
	sibling.authority.id = 9;
	Assert(ipm_memory_issue(&test.policy, &sibling).reason == IpmEa01ReasonDenied);
	Assert(test.issued == 0 && parent->value.capability.remaining == 1);

	Assert(ipm_memory_restrict(&test.policy, parent->ref, keep));
	Assert(parent->version == 4);
	Assert(ipm_memory_issue(&test.policy, &sibling).phase == IpmEa01Completed);
	Assert(test.issued == 1 && test.closes == 2);
}

static void pending_cutoff_cannot_be_cleared_by_reloading_the_grant(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	test.policy.fallback = parent->ref;

	/* 読み取りは制限後も残る。終了の確認前に、変更のない権限を読み直しても使えない。 */
	const ipm_memory_object_t before = *parent;
	Assert(!ipm_memory_restrict(&test.policy, parent->ref, UINT64_MAX));
	Assert(parent->value.capability.closing && parent->version == before.version);
	*parent = before;
	denied(&test);
	Assert(test.policy.quarantined && !test.policy.registry.rule);
	Assert(test.closes == 2 && test.policy.gate_closed);
	Assert(!test.policy.plan_size);
}

static void pending_cutoff_survives_reordering_before_recovery(void) {
	struct fixture test;
	setup(&test);
	test.policy.fallback = test.objects[4].ref;
	test.objects[4].value.capability.remaining = 2;
	test.expected_remaining = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

	const ipm_memory_object_t parent = test.objects[4];
	Assert(!ipm_memory_restrict(&test.policy, parent.ref, UINT64_MAX));
	test.objects[4] = test.objects[5];
	test.objects[5] = parent;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.policy.quarantined && test.policy.gate_closed && test.closes == 2);
	Assert(test.objects[5].value.capability.remaining == 1);
	Assert(test.issued == 1 && test.policy.plan_size);
}

static void exhausted_version_still_allows_cutoff(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	parent->version = UINT64_MAX;
	Assert(!ipm_memory_restrict(&test.policy, parent->ref, ~(uint64_t)IpmMemoryWrite));
	Assert(ipm_memory_revoke(&test.policy, parent->ref));
	Assert(parent->version == UINT64_MAX && parent->value.capability.mask == 0);
	denied(&test);
}

static void cutoff_survives_lost_reply_and_retirement(void) {
	struct fixture test;
	setup(&test);
	const ipm_ea01_ref_t parent = test.objects[4].ref;
	Assert(!ipm_memory_restrict(&test.policy, parent, IpmMemoryRead));
	denied(&test);
	Assert(ipm_memory_restrict(&test.policy, parent, UINT64_MAX));
	denied(&test);

	test.objects[4].state = IpmRetiring;
	test.objects[4].value.capability.remaining = 0;
	Assert(ipm_memory_revoke(&test.policy, parent));
	Assert(test.objects[4].value.capability.mask == 0 && test.closes == 3);
	Assert(!ipm_memory_revoke(&test.policy, (ipm_ea01_ref_t){5, 2}));
	Assert(test.closes == 3);
}

/* アドレス空間の破棄が完了するまで、停止中の所有者の世代も保持する。 */
static void retiring_space_holds_owner(void) {
	ipm_memory_object_t objects[] = {
		{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{.ref = {3, 1}, .version = 1, .type = IpmAddressSpace, .state = IpmRetiring,
		 .value.space = {{1, 1}, 0x32000, 4096}}};
	ipm_memory_policy_t policy = {.objects = objects, .count = 2};
	Assert(ipm_memory_certify(&policy));
	Assert(policy.registry.dependencies[1] == 3);

	objects[0].state = IpmRetiring;
	Assert(ipm_memory_certify(&policy));
	Assert(policy.registry.dependencies[1] == 3);
	objects[0].state = IpmDestroyed;
	Assert(!ipm_memory_certify(&policy));
	Assert(!policy.registry.rule && !policy.registry.count);

	objects[0].state = IpmActive;
	objects[0].ref.generation++;
	Assert(!ipm_memory_certify(&policy));
	objects[0].ref.generation--;
	objects[0].type = IpmMemoryRegion;
	objects[0].state = IpmRetiring;
	Assert(!ipm_memory_certify(&policy));

	objects[0].type = IpmPrincipal;
	objects[1].state = IpmDestroyed;
	Assert(ipm_memory_certify(&policy));
	Assert(policy.registry.dependencies[1] == 2);
	objects[0].state = IpmDestroyed;
	Assert(ipm_memory_certify(&policy));
}

static void setup_registered(struct fixture *test, ipm_memory_object_t original[7]) {
	setup(test);
	memcpy(original, test->objects, sizeof(test->objects));
	test->policy.registered = original;
	test->policy.registered_count = test->policy.count;
	test->policy.fallback = test->objects[4].ref;
}

static void premature_owner_collection_closes_gate(void) {
	struct fixture test;
	ipm_memory_object_t original[7];
	setup_registered(&test, original);
	Assert(ipm_memory_certify(&test.policy));

	/* 全利用を停止しても、空間3から所有者1への保持は残る。 */
	for (size_t i = 0; i < test.policy.count; i++) test.objects[i].state = IpmRetiring;
	denied(&test);
	Assert(!test.policy.quarantined && test.policy.registry.dependencies[2] == 5);

	test.objects[0].state = IpmDestroyed;
	Assert(!ipm_memory_certify(&test.policy));
	Assert(test.policy.quarantined && !test.policy.registry.rule);
	Assert(test.closes == 1 && !test.policy.gate_closed);

	/* 早期回収の後で登録時の状態に戻っても、新規発行は再開しない。 */
	memcpy(test.objects, original, sizeof(original));
	Assert(ipm_memory_confirm_quarantine(&test.policy));
	Assert(test.closes == 2 && test.policy.gate_closed);
	denied(&test);
}

/* 証票の再作成と格納順の変更を挟んでも、固定した世代の寿命は巻き戻せない。 */
static void fixed_lifetime_is_monotonic(void) {
	for (size_t i = 0; i < 7; i++) {
		struct fixture test;
		ipm_memory_object_t original[7];
		setup_registered(&test, original);

		Assert(ipm_memory_certify(&test.policy));
		for (size_t j = 0; j < 7; j++) test.objects[j].state = IpmRetiring;
		Assert(ipm_memory_certify(&test.policy));
		ipm_invalidate(&test.policy.registry);

		const size_t next = (i + 1) % 7;
		test.objects[i] = test.objects[next];
		test.objects[next] = original[i];
		test.objects[next].state = IpmRetiring;
		Assert(ipm_memory_certify(&test.policy));

		test.objects[next].state = IpmActive;
		test.objects[next].version++;
		Assert(!ipm_memory_certify(&test.policy));
		Assert(test.policy.quarantined && !test.policy.registry.rule && test.closes == 1);
	}
}

static void retirement_follows_the_registered_object(void) {
	struct fixture test;
	ipm_memory_object_t original[7];
	setup_registered(&test, original);

	test.objects[2].state = IpmRetiring;
	Assert(ipm_memory_certify(&test.policy));
	ipm_invalidate(&test.policy.registry);
	const ipm_memory_object_t space = test.objects[2];
	test.objects[2] = test.objects[0];
	test.objects[0] = space;
	Assert(ipm_memory_certify(&test.policy));
	denied(&test);
	Assert(!test.policy.quarantined);

	test.objects[0] = original[2];
	denied(&test);
	Assert(test.policy.quarantined && !test.policy.registry.rule);
}

static void destruction_requires_retirement(void) {
	for (unsigned loaded = 0; loaded < 2; loaded++) {
		struct fixture test;
		ipm_memory_object_t original[7];
		setup_registered(&test, original);
		if (loaded) Assert(ipm_memory_certify(&test.policy));

		test.objects[2].state = IpmDestroyed;
		Assert(!ipm_memory_certify(&test.policy));
		Assert(test.policy.quarantined && test.closes == 1);
		Assert(test.policy.lifecycle[2] != IpmDestroyed);
	}
}

static void destruction_requires_parent_stop(void) {
	for (unsigned mode = 0; mode < 4; mode++) {
		struct fixture test;
		ipm_memory_object_t original[7];
		setup_registered(&test, original);
		Assert(ipm_memory_issue(&test.policy, &request).outcome == IpmEa01OutcomeSuccess);
		Assert(test.policy.plan_size);

		test.objects[2].state = IpmRetiring;
		Assert(ipm_memory_certify(&test.policy));
		ipm_ea01_control_record_t control = {
			.target = test.policy.fallback, .closed = true, .phase = IpmEa01ControlStopped};
		ipm_mapping_release_t release = {.control = &control, .phase = IpmMappingClosing};
		test.policy.release = &release;
		if (mode == 0) control.closed = false;
		if (mode == 1) control.phase = IpmEa01ControlDraining;
		if (mode == 2) control.target.generation++;

		test.objects[2].state = IpmDestroyed;
		Assert(ipm_memory_certify(&test.policy) == (mode == 3));
		Assert(test.policy.quarantined == (mode != 3));
		Assert(test.policy.lifecycle[2] == (mode == 3 ? IpmDestroyed : IpmRetiring));
	}
}

static void closed_space_rejects_reload(void) {
	struct fixture test;
	ipm_memory_object_t original[7];
	setup_registered(&test, original);

	ipm_memory_object_t *space = &test.objects[2];
	space->state = IpmRetiring;
	Assert(ipm_memory_certify(&test.policy));
	space->state = IpmDestroyed;
	Assert(ipm_memory_certify(&test.policy));
	ipm_invalidate(&test.policy.registry);
	space->state = IpmRetiring;
	Assert(!ipm_memory_certify(&test.policy));

	*space = original[2];
	denied(&test);
	Assert(test.policy.quarantined && !test.policy.registry.rule);
}

static void retirement_requires_original_registration(void) {
	struct fixture test;
	ipm_memory_object_t original[7];
	setup_registered(&test, original);
	test.objects[2].state = IpmRetiring;
	Assert(ipm_memory_certify(&test.policy));

	/* 証票と原本を外しても、未登録の台帳として再検査させない。 */
	ipm_invalidate(&test.policy.registry);
	test.policy.registered = NULL;
	test.policy.registered_count = 0;
	test.objects[2] = original[2];
	denied(&test);
	Assert(test.policy.quarantined && test.closes == 1);
}

static void registry_tracks_live_relations(void) {
	struct fixture test;
	setup(&test);
	Assert(ipm_memory_certify(&test.policy));
	ipm_memory_object_t *child = &test.objects[5];
	child->value.capability.holder.id = 4;
	Assert(ipm_memory_certify(&test.policy));

	test.objects[3].state = IpmRetiring;
	Assert(!ipm_memory_certify(&test.policy));
	denied(&test);
	test.objects[3].state = IpmActive;
	test.objects[6].value.capability.parent = test.objects[6].ref;
	Assert(!ipm_memory_certify(&test.policy));

	/* 別の対象に循環があっても、固定の停止経路は利用できる。 */
	Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(test.closes == 1 && test.policy.registry.rule == NULL);
	Assert(ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(test.closes == 2 && test.objects[4].value.capability.mask == 0);
}

static void parent_range_cannot_reopen_a_child(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	const ipm_memory_range_t original = parent->value.capability.range;
	const ipm_memory_range_t upper = {{17, 2}, 8192, 4096};
	const ipm_memory_range_t lower = {{17, 2}, 4096, 4096};

	Assert(!ipm_memory_narrow(&test.policy, parent->ref, upper));
	Assert(parent->version == 4 && parent->value.capability.closing);
	denied(&test);
	Assert(ipm_memory_narrow(&test.policy, parent->ref, original));
	Assert(parent->version == 4 && !parent->value.capability.closing);
	denied(&test);

	Assert(ipm_memory_narrow(&test.policy, parent->ref, lower));
	Assert(parent->version == 5 && parent->value.capability.mask == 0);
	Assert(ipm_memory_narrow(&test.policy, parent->ref, original));
	Assert(parent->version == 5);
	denied(&test);
}

static void child_can_use_the_surviving_intersection(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	test.objects[5].value.capability.range = parent->value.capability.range;
	ipm_memory_range_t keep = {{17, 1}, 4096, 4096};

	Assert(!ipm_memory_narrow(&test.policy, parent->ref, keep));
	Assert(test.closes == 0 && parent->version == 3);
	keep.resource.generation = 2;
	Assert(!ipm_memory_narrow(&test.policy, parent->ref, keep));
	denied(&test);
	Assert(ipm_memory_narrow(&test.policy, parent->ref, keep));
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(parent->version == 4 && test.issued == 1);
}

static ipm_ea01_control_phase_t draining(void *context, ipm_ea01_ref_t target) {
	const ipm_memory_policy_t *policy = context;
	Assert(target.id == 5 && policy->objects[4].value.capability.mask == 0);
	return IpmEa01ControlDraining;
}

static void send_request(ipm_ea01_scope_t *scope, uint16_t kind, uint64_t sequence,
			 const uint8_t *payload, size_t size, uint8_t *reply) {
	const ipm_ea01_source_t source = {{1, 1}, {1, 1}};
	uint8_t frame[IpmFrameHeaderSize + 80];
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	size_t n = ipm_ea01_receive(scope, source, frame, IpmFrameHeaderSize + size,
				    reply, IpmEa01ReplyCapacity);
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEa01Reply, reply, n, &header) == IpmFrameOk);
	Assert(header.sequence == sequence);
}

static void exercise_record(ipm_ea01_result_t expected, bool exhaust) {
	struct fixture test;
	setup(&test);
	const bool accepted = expected.phase != IpmEa01NotIssued;
	if (!accepted) test.policy.permit = NULL;
	else test.result = expected;

	ipm_ea01_record_t record = {0};
	uint8_t envelope[80], reply[IpmEa01ReplyCapacity];
	ipm_ea01_control_record_t control = {
		.target = {5, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	ipm_ea01_scope_t scope;
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {1, 1},
		.records = &record, .count = 1, .envelopes = envelope,
		.envelope_capacity = sizeof(envelope), .issue = ipm_memory_issue,
		.context = &test.policy,
		.controls = {&control, 1, ipm_memory_revoke, draining, &test.policy}};
	Assert(ipm_ea01_bind(&scope, &config));

	const uint8_t prefix[] = {0x8a, 0x82, 11, 1, 7, 0, 0x60 + sizeof(operation) - 1};
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1};
	uint8_t submit[sizeof(prefix) + sizeof(operation) - 1 + sizeof(refs) + sizeof(arguments)];
	memcpy(submit, prefix, sizeof(prefix));
	memcpy(submit + sizeof(prefix), operation, sizeof(operation) - 1);
	memcpy(submit + sizeof(submit) - sizeof(arguments) - sizeof(refs), refs, sizeof(refs));
	memcpy(submit + sizeof(submit) - sizeof(arguments), arguments, sizeof(arguments));
	send_request(&scope, IpmEa01Submit, 1, submit, sizeof(submit), reply);
	Assert(test.issued == (unsigned)accepted && record.result.phase == expected.phase);
	Assert(reply[32] == expected.phase && reply[33] == expected.outcome && reply[34] == expected.reason);

	if (!exhaust) {
		/* 予約不足が解消しても同じキーで受理をやり直さない。 */
		test.policy.permit = &permit;
		send_request(&scope, IpmEa01Submit, 2, submit, sizeof(submit), reply);
		Assert(reply[32] == expected.phase && reply[33] == expected.outcome && reply[34] == expected.reason);
		const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
		send_request(&scope, IpmEa01Status, 3, status, sizeof(status), reply);
		Assert(reply[32] == expected.phase && reply[33] == expected.outcome && reply[34] == IpmEa01ReasonNone);
		Assert(scope.config.records[0].result.reason == expected.reason);
		Assert(test.issued == (unsigned)accepted && (test.policy.plan_size != 0) == accepted);
		Assert(test.objects[4].value.capability.remaining == (uint64_t)!accepted);
		return;
	}

	/* 要求記録、祖先の予算、評価領域を同時に使い切る。 */
	ipm_memory_object_t full[IpmInvariantCapacity + 1] = {0};
	memcpy(full, test.objects, sizeof(test.objects));
	test.policy.objects = full;
	test.policy.count = IpmInvariantCapacity + 1;
	Assert(!ipm_memory_certify(&test.policy));
	submit[4]++;
	send_request(&scope, IpmEa01Submit, 2, submit, sizeof(submit), reply);
	Assert(reply[25] == 1 && record.serial == 7 && test.issued == 1);

	const uint8_t stop[] = {0x81, 0x82, 5, 1};
	send_request(&scope, IpmEa01ControlStop, 3, stop, sizeof(stop), reply);
	Assert(reply[25] == 1 && !control.closed && full[4].value.capability.mask == 0);
	send_request(&scope, IpmEa01ControlStop, 4, stop, sizeof(stop), reply);
	Assert(control.closed && control.phase == IpmEa01ControlDraining);
	Assert(test.closes == 2 && record.result.phase == IpmEa01IssuedUnknown);
	Assert(!test.policy.registry.rule && full[4].value.capability.remaining == 0);
}

static void stop_survives_exhaustion(void) {
	exercise_record((ipm_ea01_result_t){
		IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable}, true);
}

static void mapping_replay_keeps_each_outcome(void) {
	const ipm_ea01_result_t results[] = {
		{IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonResourceLimit},
		{IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone},
		{IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone},
		{IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure},
		{IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable}};
	for (size_t i = 0; i < sizeof(results) / sizeof(results[0]); i++)
		exercise_record(results[i], false);
}

static void fixed_registry_preserves_constraints(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t original[7];
	memcpy(original, test.objects, sizeof(original));
	test.policy.registered = original;
	test.policy.registered_count = 7;
	Assert(ipm_memory_certify(&test.policy));

	for (unsigned i = 0; i < 8; i++) {
		ipm_memory_capability_t *child = &test.objects[5].value.capability;
		switch (i) {
		case 0: test.policy.count--; break;
		case 1: test.objects[6].type = IpmPrincipal; break;
		case 2: child->parent = (ipm_ea01_ref_t){0}; break;
		case 3: child->holder.id = 4; break;
		case 4: test.objects[2].value.space.length *= 2; break;
		case 5: test.objects[4].value.capability.limited = false; break;
		case 6: test.objects[4].value.capability.rights |= IpmMemoryWrite; break;
		case 7: test.objects[1].value.region.claim.length *= 2; break;
		}
		Assert(!ipm_memory_certify(&test.policy));
		denied(&test);
		test.policy.count = 7;
		memcpy(test.objects, original, sizeof(original));
	}

	test.objects[5] = original[6];
	test.objects[6] = original[5];
	Assert(ipm_memory_certify(&test.policy));
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_certify(&test.policy));
	Assert(!ipm_memory_revoke(&test.policy, original[4].ref));
	Assert(ipm_memory_certify(&test.policy));
	Assert(original[4].value.capability.remaining == 1);
}

/* 親は使用可能でも子の使い切りだけを拒否する規則。参照は識別子順で2件目。 */
static bool check_budget_rule(ipm_boot_rules_t *rules, struct fixture *test, uint8_t failure) {
	const uint8_t bytes[] = {
		0x81, 14, 0x82, 16, 15, 7, 0x91,
		0x82, 2, 0, 0x83, 1, 12, 1, 0x83, 0x18, 0x34, 11, 0x81, 15,
		0x82, 3, 1, 0x81, 7,
		0x82, 2, 0, 0x82, 2, 1, 0x83, 0x18, 0x34, 13, 0x81, 15,
		0x82, 3, 2, 0x81, 7,
		0x82, 2, 2, 0x83, 9, 15, 1, 0x82, 0x18, 0x31, 15,
		0x83, 1, 7, failure, 0x81, 0x18, 0x33,
		0x83, 1, 7, 0, 0x81, 0x18, 0x33,
	};
	const ipm_boot_types_t types = {
		.kind = {[15] = IpmCapability}, .reference = {[15] = 16},
		.is_reference = {[16] = true}, .has_exhausted = {[15] = true},
	};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	rules->code.count = 0;
	if (!ipm_memory_certify(&test->policy) || !ipm_boot_declare(&reader, &function) ||
	    ipm_cbor_finish(&reader) != IpmCborOk ||
	    !ipm_boot_verify_typed(&function, 1, &rules->code, &types)) return false;

	rules->initial = test->policy.registry;
	rules->count = 1;
	rules->rules[0] = function.entry;
	if (function.reads != (UINT64_C(1) << IpmCapability)) return false;
	rules->reads[0] = (uint32_t)function.reads;
	test->policy.rules = rules;
	return ipm_boot_evaluate(function.entry, 1000, &rules->initial) == IpmPolicyPass;
}

/* 変更前の先頭の領域を取得し、指定した権限の照会結果をそのまま返す。 */
static bool mapping_rule(ipm_boot_rules_t *rules, struct fixture *test, uint64_t rights) {
	const uint8_t prefix[] = {
		0x81, 2, 0x81, 16, 7, 0x8b,
		0x82, 2, 0, 0x82, 2, 0, 0x83, 0x18, 0x34, 3, 0x80,
		0x83, 1, 12, 0, 0x83, 0x18, 0x34, 11, 0x81, 15,
		0x82, 3, 1, 0x81, 7, 0x82, 2, 1, 0x83, 1, 12,
	};
	const uint8_t suffix[] = {
		0x83, 0x18, 0x34, 5, 0x81, 15, 0x81, 0x18, 0x33,
	};
	const ipm_boot_types_t types = {
		.kind = {[15] = IpmMemoryRegion}, .reference = {[15] = 16},
		.is_reference = {[16] = true},
	};
	uint8_t bytes[sizeof(prefix) + 9 + sizeof(suffix)];
	memcpy(bytes, prefix, sizeof(prefix));
	size_t length = sizeof(prefix) + ipm_write_cbor_uint(bytes + sizeof(prefix), rights);
	memcpy(bytes + length, suffix, sizeof(suffix));
	ipm_cbor_reader_t reader = {bytes, length + sizeof(suffix), 0};
	ipm_boot_function_t function;
	if (!check_budget_rule(rules, test, IpmPolicyPass) || !ipm_boot_declare(&reader, &function) ||
	    ipm_cbor_finish(&reader) != IpmCborOk ||
	    !ipm_boot_verify_typed(&function, 1, &rules->code, &types)) return false;

	rules->constraints[0] = function.entry;
	rules->resource_count = 1;
	return true;
}

static ipm_ea01_submit_t setup_share(struct fixture *test, ipm_share_slot_t *slot,
				     ipm_memory_object_t *original) {
	setup(test);
	ipm_memory_capability_t *child = &test->objects[5].value.capability;
	ipm_memory_capability_t *parent = &test->objects[4].value.capability;
	child->range = parent->range;
	child->rights = parent->rights = IpmMemoryRead | IpmMemoryTransfer | IpmMemoryDelegate;
	child->limited = true;
	child->remaining = 1;
	memcpy(original, test->objects, sizeof(test->objects));
	test->policy.registered = original;
	test->policy.registered_count = test->policy.count;

	static const uint8_t name[] = "::ea::core::memory_share";
	static const uint8_t args[] = {0x83, 0x82, 2, 1, 0x82, 4, 1, IpmMemoryRead};
	ipm_ea01_submit_t share = request;
	share.scope = (ipm_ea01_ref_t){17, 2};
	share.operation = (ipm_cbor_span_t){name, sizeof(name) - 1};
	share.arguments = (ipm_cbor_span_t){args, sizeof(args)};
	*slot = (ipm_share_slot_t){
		.scope = share.scope,
		.grant = {.sender = {1, 1}, .recipient = {4, 1}, .region = {2, 1}, .version = 1,
			  .extent = parent->range, .rights = IpmMemoryRead}};
	test->policy.share = slot;
	test->policy.publish = NULL;
	return share;
}

struct share_endpoint {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t record;
	ipm_ea01_control_record_t control;
	uint8_t envelope[80];
};

static bool bind_share_endpoint(struct share_endpoint *endpoint, ipm_memory_policy_t *policy,
				ipm_ea01_ref_t scope) {
	endpoint->control = (ipm_ea01_control_record_t){
		.target = {5, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	const ipm_ea01_scope_config_t config = {
		.scope = scope, .owner = {1, 1}, .recipient = {1, 1},
		.records = &endpoint->record, .count = 1, .envelopes = endpoint->envelope,
		.envelope_capacity = sizeof(endpoint->envelope), .issue = ipm_memory_issue,
		.context = policy,
		.controls = {&endpoint->control, 1, ipm_memory_revoke, draining, policy}};
	return ipm_ea01_bind(&endpoint->scope, &config);
}

static void disconnect_waits_for_share_stop(void) {
	struct fixture test;
	ipm_share_slot_t slot;
	ipm_memory_object_t original[7];
	const ipm_ea01_submit_t share = setup_share(&test, &slot, original);
	struct share_endpoint endpoint = {0};
	Assert(bind_share_endpoint(&endpoint, &test.policy, share.scope));

	Assert(ipm_memory_issue(&test.policy, &share).outcome == IpmEa01OutcomeSuccess);

	/* 停止要求を再送しても、排出中は停止済みと報告しない。 */
	Assert(!ipm_ea01_disconnect(&endpoint.scope));
	Assert(slot.closed && !endpoint.control.closed && test.closes == 1);
	Assert(!ipm_ea01_disconnect(&endpoint.scope));
	Assert(endpoint.control.closed && endpoint.control.phase == IpmEa01ControlDraining && test.closes == 2);
	Assert(!ipm_ea01_disconnect(&endpoint.scope));
	Assert(test.closes == 2 && slot.serial == share.serial && slot.claim.count == 2);
}

static void replay_preserves_share_after_stop(void) {
	struct fixture test;
	ipm_share_slot_t slot;
	ipm_memory_object_t original[7];
	const ipm_ea01_submit_t share = setup_share(&test, &slot, original);
	struct share_endpoint endpoint = {0};
	Assert(bind_share_endpoint(&endpoint, &test.policy, share.scope));
	uint8_t reply[IpmEa01ReplyCapacity];


	uint8_t submit[80] = {0x8a, 0x82, 17, 2, 7, 0};
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1};
	size_t length = 6 + ipm_write_cbor_uint(submit + 6, share.operation.len);
	submit[6] |= 0x60;
	Assert(length + share.operation.len + sizeof(refs) + share.arguments.len <= sizeof(submit));
	memcpy(submit + length, share.operation.data, share.operation.len);
	length += share.operation.len;
	memcpy(submit + length, refs, sizeof(refs));
	length += sizeof(refs);
	memcpy(submit + length, share.arguments.data, share.arguments.len);
	length += share.arguments.len;

	send_request(&endpoint.scope, IpmEa01Submit, 1, submit, length, reply);
	Assert(endpoint.record.result.phase == IpmEa01Completed && endpoint.record.result.outcome == IpmEa01OutcomeSuccess);
	Assert(slot.serial == 7 && !slot.closed && slot.claim.count == 2);
	send_request(&endpoint.scope, IpmEa01Submit, 2, submit, length, reply);
	Assert(reply[32] == IpmEa01Completed && reply[33] == IpmEa01OutcomeSuccess);

	const uint8_t stop[] = {0x81, 0x82, 5, 1};
	send_request(&endpoint.scope, IpmEa01ControlStop, 3, stop, sizeof(stop), reply);
	Assert(slot.closed && !endpoint.control.closed);
	send_request(&endpoint.scope, IpmEa01ControlStop, 4, stop, sizeof(stop), reply);
	Assert(endpoint.control.closed && test.closes == 2);
	send_request(&endpoint.scope, IpmEa01Submit, 5, submit, length, reply);
	Assert(reply[32] == IpmEa01Completed && reply[33] == IpmEa01OutcomeSuccess);
	Assert(slot.closed && slot.serial == 7 && slot.claim.count == 2 && !test.issued);
	Assert(!test.objects[4].value.capability.remaining && !test.objects[5].value.capability.remaining);
}

static void maps_only_current_share(void) {
	struct fixture test;
	setup_reader(&test, (ipm_ea01_ref_t){4, 1});
	ipm_memory_capability_t *parent = &test.objects[4].value.capability;
	parent->rights |= IpmMemoryTransfer;
	parent->remaining = 2;
	ipm_memory_object_t original[7];
	memcpy(original, test.objects, sizeof(original));
	test.policy.registered = original;
	test.policy.registered_count = test.policy.count;

	ipm_share_slot_t slot = {
		.scope = {17, 1}, .recipient_scope = {11, 1},
		.grant = {.sender = {4, 1}, .recipient = {1, 1}, .region = {2, 1},
			  .version = 1, .extent = parent->range, .rights = IpmMemoryRead}};
	test.policy.share = &slot;
	ipm_ea01_submit_t map = request;
	map.scope = slot.recipient_scope;
	Assert(ipm_memory_issue(&test.policy, &map).phase == IpmEa01NotIssued);
	Assert(parent->remaining == 2 && !test.issued);

	static const uint8_t name[] = "::ea::core::memory_share";
	static const uint8_t args[] = {0x83, 0x82, 2, 1, 0x82, 1, 1, IpmMemoryRead};
	const ipm_ea01_submit_t share = {
		.scope = slot.scope, .serial = 1, .principal = slot.grant.sender,
		.authority = test.objects[4].ref, .version = 1,
		.operation = {name, sizeof(name) - 1}, .arguments = {args, sizeof(args)}};
	Assert(ipm_memory_issue(&test.policy, &share).outcome == IpmEa01OutcomeSuccess);
	Assert(parent->remaining == 1 && !test.issued);

	map.scope.generation++;
	Assert(ipm_memory_issue(&test.policy, &map).phase == IpmEa01NotIssued);
	map.scope = slot.recipient_scope;
	slot.claim.lineage[0].version++;
	Assert(ipm_memory_issue(&test.policy, &map).phase == IpmEa01NotIssued);
	slot.claim.lineage[0].version--;
	slot.claim.transfer.recipient.generation++;
	Assert(ipm_memory_issue(&test.policy, &map).phase == IpmEa01NotIssued);
	slot.claim.transfer.recipient.generation--;
	parent->mask &= ~(uint64_t)IpmMemoryTransfer;
	Assert(ipm_memory_issue(&test.policy, &map).phase == IpmEa01NotIssued);
	parent->mask = UINT64_MAX;
	Assert(parent->remaining == 1 && !test.issued);

	ipm_boot_rules_t rules = {0};
	Assert(mapping_rule(&rules, &test, IpmMemoryMap));
	Assert(ipm_memory_issue(&test.policy, &map).outcome == IpmEa01OutcomeSuccess);
	Assert(test.issued == 1 && !parent->remaining && test.mapping.principal.id == 1);
	Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(slot.closed && !ipm_memory_reauthorize(&test.policy, &test.mapping, map.authority));
	Assert(ipm_memory_issue(&test.policy, &map).phase == IpmEa01NotIssued);
	Assert(test.issued == 1);
}

static ipm_ea01_control_phase_t stopped_mapping(void *context, ipm_ea01_ref_t target) {
	const ipm_memory_policy_t *policy = context;
	Assert(target.id == 5 && policy->release->phase == IpmMappingClosing);
	Assert(policy->objects[4].value.capability.mask == UINT64_MAX);
	return IpmEa01ControlStopped;
}

static ipm_ea01_control_phase_t pending_mapping(void *context, ipm_ea01_ref_t target) {
	stopped_mapping(context, target);
	return IpmEa01ControlDraining;
}

static bool release_first_row(void *context, size_t index, uint64_t epoch) {
	struct fixture *test = context;
	Assert(index == 0 && epoch == permit.epoch);
	Assert(test->policy.release->phase == IpmMappingClosing);
	return ++test->closes > 1;
}

static ipm_ea01_submit_t setup_release_policy(struct fixture *test, ipm_mapping_release_t *release,
					    ipm_memory_batch_t *batch, bool unlink) {
	static const ipm_ea01_control_record_t control = {
		.target = {5, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	setup(test);
	*release = (ipm_mapping_release_t){
		.mapping = {21, 3}, .scope = {11, 1}, .control = &control, .observe = stopped_mapping};
	test->policy.release = release;
	if (unlink) {
		for (size_t i = 4; i < 7; ++i) {
			test->objects[i].value.capability.rights |= IpmMemoryUnlink;
		}
		test->objects[4].value.capability.remaining = 2;
		test->expected_remaining = 1;
	}
	if (batch) {
		test->policy.batch = batch;
		release->release_row = release_first_row;
		test->objects[4].value.capability.remaining = batch->limit;
		test->expected_remaining = batch->limit - 1;
	}

	ipm_ea01_submit_t map = request;
	map.scope = release->scope;
	Assert(ipm_memory_issue(&test->policy, &map).outcome == IpmEa01OutcomeSuccess);
	Assert(release->phase == IpmMappingLive && test->issued == 1);

	static const uint8_t name[] = "::ea::core::memory_unmap";
	static const uint8_t args[] = {0x81, 0x82, 21, 3};
	return (ipm_ea01_submit_t){
		.scope = release->scope, .serial = 8, .principal = control.stopper,
		.authority = control.target, .version = 1,
		.operation = {name, sizeof(name) - 1}, .arguments = {args, sizeof(args)}};
}

static ipm_ea01_submit_t setup_release(struct fixture *test, ipm_mapping_release_t *release) {
	return setup_release_policy(test, release, NULL, false);
}

static bool clear_owned_region(void *context, ipm_ea01_ref_t region) {
	struct fixture *test = context;
	Assert(test->policy.gate_closed && test->policy.release->phase == IpmMappingStopped);
	Assert(region.id == 2 && region.generation == 1);
	Assert(!test->objects[4].value.capability.remaining);
	return true;
}

static void transfer_requires_full_authority_after_stop(void) {
	static const uint8_t name[] = "::ea::core::memory_transfer";
	static const uint8_t args[] = {0x82, 0x82, 2, 1, 0x82, 4, 1};
	static const uint8_t unlink[] = "::ea::core::memory_unmap";
	static const uint8_t selected[] = {0x81, 0x82, 21, 3};
	const ipm_ea01_control_record_t control = {
		.target = {5, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};

	for (unsigned mode = 0; mode < 3; ++mode) {
		struct fixture test;
		setup(&test);
		ipm_memory_object_t original[7];
		test.objects[4].value.capability.remaining = 2;
		test.expected_remaining = 1;
		test.objects[4].value.capability.rights |= IpmMemoryTransfer;
		if (mode != 0) test.objects[5].value.capability.rights |= IpmMemoryTransfer;
		if (mode != 1) test.objects[5].value.capability.range.length = 8192;
		memcpy(original, test.objects, sizeof(original));
		test.policy.registered = original;
		test.policy.registered_count = test.policy.count;
		test.policy.fallback = control.target;

		ipm_mapping_release_t release = {
			.mapping = {21, 3}, .scope = {11, 1}, .control = &control, .observe = stopped_mapping};
		ipm_ownership_t ownership = {
			.frames = &test.frames, .recipient = {4, 1}, .clear = clear_owned_region};
		test.policy.release = &release;
		test.policy.ownership = &ownership;

		ipm_ea01_submit_t map = request;
		map.scope = release.scope;
		Assert(ipm_memory_issue(&test.policy, &map).outcome == IpmEa01OutcomeSuccess);
		ipm_ea01_submit_t move = map;
		move.serial = 8;
		move.operation = (ipm_cbor_span_t){name, sizeof(name) - 1};
		move.arguments = (ipm_cbor_span_t){args, sizeof(args)};
		Assert(ipm_memory_issue(&test.policy, &move).phase == IpmEa01NotIssued);

		ipm_ea01_submit_t stop = map;
		stop.serial = 9;
		stop.authority = control.target;
		stop.operation = (ipm_cbor_span_t){unlink, sizeof(unlink) - 1};
		stop.arguments = (ipm_cbor_span_t){selected, sizeof(selected)};
		test.closes = 1;
		Assert(ipm_memory_issue(&test.policy, &stop).outcome == IpmEa01OutcomeSuccess);
		move.serial = 10;
		const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &move);
		Assert(result.phase == (mode == 2 ? IpmEa01Completed : IpmEa01NotIssued));
		Assert(ownership.successor.ref.generation == (mode == 2 ? 2 : 0));
		Assert(test.objects[4].value.capability.remaining == (mode == 2 ? 0 : 1));
		Assert(ipm_memory_issue(&test.policy, &move).phase == IpmEa01NotIssued);
		if (mode != 2) continue;

		/* 未使用の兄弟権限も旧世代を指したまま退役する。 */
		for (size_t i = 4; i < 7; i++) {
			Assert(test.objects[i].state == IpmRetiring && !test.objects[i].value.capability.mask);
			Assert(test.objects[i].value.capability.target.generation == 1);
		}
		Assert(test.objects[1].ref.generation == 2 && test.objects[1].value.region.reader.id == 4);
		ipm_invalidate(&test.policy.registry);
		Assert(ipm_memory_certify(&test.policy));
		test.objects[6] = original[6];
		Assert(!ipm_memory_certify(&test.policy) && test.policy.quarantined);
	}
}

static void unmap_before_capacity_requires_a_confirmed_row(void) {
	for (unsigned confirmed = 0; confirmed < 2; ++confirmed) {
		struct fixture test;
		ipm_mapping_release_t release;
		ipm_memory_batch_t batch = {.limit = 3};
		const ipm_ea01_submit_t valid = setup_release_policy(&test, &release, &batch, false);
		const uint8_t absent[] = {0x81, 0x82, 22, 3};
		ipm_ea01_submit_t wrong = valid;
		wrong.arguments.data = absent;
		Assert(ipm_memory_issue(&test.policy, &wrong).phase == IpmEa01NotIssued);
		Assert(!test.closes && !release.released && release.phase == IpmMappingLive);
		Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

		test.closes = confirmed;
		const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &valid);
		Assert(result.phase == (confirmed ? IpmEa01Completed : IpmEa01IssuedUnknown));
		Assert(release.phase == (confirmed ? IpmMappingStopped : IpmMappingClosing));
		Assert(release.released == confirmed && test.policy.quarantined == !confirmed);
		Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
		Assert(ipm_memory_issue(&test.policy, &valid).phase == IpmEa01NotIssued);
		Assert(test.closes == confirmed + 1 && test.issued == 1);
		Assert(test.objects[4].value.capability.remaining == 2);
	}
}

static void unmap_loss_closes_parent_before_return(void) {
	struct fixture test;
	ipm_mapping_release_t release;
	ipm_memory_batch_t batch = {.limit = 3};
	const ipm_ea01_submit_t valid = setup_release_policy(&test, &release, &batch, false);
	test.policy.fallback = test.objects[4].ref;

	/* 個別解除の確認だけを失う。親の停止が成功しても個別の結果は不明のまま。 */
	const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &valid);
	Assert(result.phase == IpmEa01IssuedUnknown && result.reason == IpmEa01ReasonResultUnavailable);
	Assert(test.policy.quarantined && test.policy.gate_closed && batch.closed);
	Assert(!test.policy.registry.rule && !release.released && release.phase == IpmMappingClosing);
	Assert(test.closes == 2 && test.issued == 1);

	Assert(ipm_memory_confirm_quarantine(&test.policy));
	Assert(ipm_memory_issue(&test.policy, &valid).phase == IpmEa01NotIssued);
	Assert(test.closes == 2 && test.issued == 1);
}

static void unmap_checks_both_rights_and_original_lineage(void) {
	for (unsigned i = 0; i < 6; ++i) {
		struct fixture test;
		ipm_mapping_release_t release;
		ipm_ea01_submit_t unmap = setup_release_policy(&test, &release, NULL, true);
		unmap.authority = request.authority;
		ipm_memory_capability_t *child = &test.objects[5].value.capability;
		ipm_memory_capability_t *parent = &test.objects[4].value.capability;
		switch (i) {
		case 0: child->mask &= ~IpmMemoryUnlink; break;
		case 1: child->mask &= ~IpmMemoryMap; break;
		case 2: parent->mask &= ~IpmMemoryUnlink; break;
		case 3: parent->mask &= ~IpmMemoryDelegate; break;
		case 4: unmap.authority = test.objects[6].ref; break;
		case 5: test.objects[5].version++; break;
		}
		Assert(ipm_memory_issue(&test.policy, &unmap).phase == IpmEa01NotIssued);
		Assert(!test.closes && release.phase == IpmMappingLive && parent->remaining == 1);
	}
}

static void unmap_spends_once_even_when_confirmation_is_lost(void) {
	for (unsigned confirmed = 0; confirmed < 2; ++confirmed) {
		struct fixture test;
		ipm_mapping_release_t release;
		ipm_ea01_submit_t unmap = setup_release_policy(&test, &release, NULL, true);
		unmap.authority = request.authority;
		test.closes = confirmed;
		const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &unmap);
		Assert(result.phase == (confirmed ? IpmEa01Completed : IpmEa01IssuedUnknown));
		Assert(test.policy.quarantined == !confirmed);
		Assert(ipm_memory_issue(&test.policy, &unmap).phase == IpmEa01NotIssued);
		Assert(!test.objects[4].value.capability.remaining && test.closes == confirmed + 1);
	}
}

static void unmap_requires_current_stop_credential(void) {
	struct fixture test;
	ipm_mapping_release_t release;
	const ipm_ea01_submit_t valid = setup_release(&test, &release);
	const uint8_t stale[] = {0x81, 0x82, 21, 2};
	for (size_t i = 0; i < 6; i++) {
		ipm_ea01_submit_t wrong = valid;
		switch (i) {
		case 0: wrong.principal.id = 4; break;
		case 1: wrong.authority.id = 8; break;
		case 2: wrong.scope.generation++; break;
		case 3: wrong.arguments.data = stale; break;
		case 4: wrong.arguments.len--; break;
		case 5: wrong.delegated = true; break;
		}
		Assert(ipm_memory_issue(&test.policy, &wrong).phase == IpmEa01NotIssued);
		Assert(!test.closes && release.phase == IpmMappingLive);
	}

	test.closes = 1;
	Assert(ipm_memory_issue(&test.policy, &valid).outcome == IpmEa01OutcomeSuccess);
	Assert(release.phase == IpmMappingStopped && test.closes == 2);
	Assert(test.objects[4].value.capability.mask == UINT64_MAX);
	Assert(!test.objects[4].value.capability.remaining);
	Assert(ipm_memory_issue(&test.policy, &valid).phase == IpmEa01NotIssued);
	Assert(test.closes == 2 && test.issued == 1);
}

static void unmap_needs_stop_evidence(void) {
	for (unsigned i = 0; i < 2; ++i) {
		struct fixture test;
		ipm_mapping_release_t release;
		const ipm_ea01_submit_t valid = setup_release(&test, &release);
		test.closes = i;
		release.observe = pending_mapping;
		const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &valid);
		Assert(result.phase == IpmEa01IssuedUnknown && result.outcome == IpmEa01OutcomeNone);
		Assert(test.policy.quarantined && release.phase == IpmMappingClosing);
		Assert(ipm_memory_issue(&test.policy, &valid).phase == IpmEa01NotIssued);
		Assert(test.closes == i + 1 && test.issued == 1);
	}
}

static void unmap_constraint_cannot_block_forced_stop(void) {
	struct fixture test;
	ipm_mapping_release_t release;
	const ipm_ea01_submit_t valid = setup_release(&test, &release);
	ipm_boot_rules_t rules = {0};
	Assert(mapping_rule(&rules, &test, IpmMemoryMap));
	Assert(ipm_memory_issue(&test.policy, &valid).phase == IpmEa01NotIssued);
	Assert(release.phase == IpmMappingLive && !test.closes);
	Assert(!ipm_memory_revoke(&test.policy, valid.authority));
	Assert(test.closes == 1 && test.objects[4].value.capability.mask == 0);
	Assert(release.phase == IpmMappingClosing);
	Assert(ipm_memory_issue(&test.policy, &valid).phase == IpmEa01NotIssued);
	Assert(ipm_memory_revoke(&test.policy, valid.authority));
	Assert(test.closes == 2);
}

static void commits_share_once(void) {
	struct fixture test;
	ipm_share_slot_t slot;
	ipm_memory_object_t original[7];
	ipm_ea01_submit_t share = setup_share(&test, &slot, original);
	ipm_boot_rules_t rules = {0};
	Assert(mapping_rule(&rules, &test, IpmMemoryRead | IpmMemoryTransfer | IpmMemoryDelegate));
	share.scope.generation++;
	Assert(ipm_memory_issue(&test.policy, &share).phase == IpmEa01NotIssued);
	share.scope.generation--;
	share.delegated = true;
	Assert(ipm_memory_issue(&test.policy, &share).phase == IpmEa01NotIssued);
	share.delegated = false;
	Assert(!slot.serial && !slot.claim.count);

	Assert(ipm_memory_issue(&test.policy, &share).outcome == IpmEa01OutcomeSuccess);
	Assert(slot.serial == share.serial && slot.claim.count == 2 && !slot.closed);
	Assert(slot.claim.transfer.recipient.id == 4 && slot.claim.transfer.extent.length == 8192);
	Assert(!test.objects[4].value.capability.remaining && !test.objects[5].value.capability.remaining);
	Assert(!test.issued && !test.policy.plan_size && test.policy.limit_count == 2);
	share.serial++;
	Assert(ipm_memory_issue(&test.policy, &share).reason == IpmEa01ReasonConflict);
	Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref));
	Assert(slot.closed && slot.serial == request.serial && slot.claim.count == 2);
	Assert(ipm_memory_issue(&test.policy, &share).phase == IpmEa01NotIssued);
}

static void share_failure_preserves_budgets(void) {
	for (unsigned i = 0; i < 5; ++i) {
		struct fixture test;
		ipm_share_slot_t slot;
		ipm_memory_object_t original[7];
		ipm_ea01_submit_t share = setup_share(&test, &slot, original);
		ipm_boot_rules_t rules = {0};
		ipm_share_candidate_t prepared;
		Assert(ipm_memory_prepare_share(&test.policy, &share, &slot.grant, &prepared));

		switch (i) {
		case 0: Assert(mapping_rule(&rules, &test, IpmMemoryMap)); break;
		case 1: Assert(check_budget_rule(&rules, &test, IpmPolicyReject)); break;
		case 2: Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref)); break;
		case 3: test.objects[3].state = IpmRetiring; break;
		case 4: ram[4096] = 1; break;
		}
		Assert(ipm_memory_issue(&test.policy, &share).phase == IpmEa01NotIssued);
		ram[4096] = 0;
		Assert(!slot.serial && !slot.claim.count && !test.issued);
		Assert(test.objects[4].value.capability.remaining == 1);
		Assert(test.objects[5].value.capability.remaining == 1);
		if (i == 4) Assert(slot.closed && test.policy.quarantined);
	}
}

/* 読取り専用の実資源を列挙し、先頭の資源の長さが登録件数より大きいか検査する。 */
static void mapping_reads_resource_extent(void) {
	const uint8_t bytes[] = {
		0x81, 2, 0x83, 16, 15, 12, 7, 0x98, 26,
		0x82, 2, 0, 0x83, 0x18, 0x34, 3, 0x80,
		0x83, 0x18, 0x34, 10, 0x81, 15, 0x82, 3, 3, 0x81, 7,
		0x82, 2, 0, 0x83, 0x18, 0x34, 3, 0x80, 0x83, 1, 12, 0,
		0x83, 0x18, 0x34, 11, 0x81, 15, 0x82, 3, 1, 0x81, 7,
		0x82, 2, 0, 0x83, 0x18, 0x34, 4, 0x80, 0x82, 2, 1,
		0x83, 0x18, 0x34, 13, 0x81, 15, 0x82, 3, 2, 0x81, 7,
		0x82, 2, 3, 0x82, 2, 2, 0x83, 9, 15, 0, 0x82, 0x18, 0x21, 12,
		0x82, 0x18, 0x31, 0x18, 24,
		0x83, 1, 7, 0, 0x81, 0x18, 0x33,
		0x83, 1, 7, 1, 0x81, 0x18, 0x33,
	};
	const ipm_boot_types_t types = {
		.memory_resource = 15, .reference = {[15] = 16}, .is_reference = {[16] = true},
	};
	struct fixture test;
	setup(&test);
	ipm_boot_rules_t rules = {0};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	if (!check_budget_rule(&rules, &test, IpmPolicyPass) || !ipm_boot_declare(&reader, &function) ||
	    ipm_cbor_finish(&reader) != IpmCborOk ||
	    !ipm_boot_verify_typed(&function, 1, &rules.code, &types)) {
		Assert(false);
		return;
	}

	rules.constraints[0] = function.entry;
	rules.resource_count = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(test.issued == 1);
}

static void mapping_authority_charges_only_on_issue(void) {
	struct fixture test;
	setup(&test);
	ipm_boot_rules_t rules = {0};
	ipm_memory_capability_t *child = &test.objects[5].value.capability;
	ipm_memory_capability_t *parent = &test.objects[4].value.capability;
	child->limited = true;
	child->remaining = parent->remaining = 2;
	test.expected_remaining = 1;

	Assert(mapping_rule(&rules, &test, IpmMemoryRead));
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.issued == 1 && child->remaining == 1 && parent->remaining == 1);
}

static void mapping_authority_rejects_extra_rights(void) {
	const uint8_t denied[] = {0, IpmMemoryWrite, IpmMemoryRead | IpmMemoryExecute};
	for (size_t i = 0; i < sizeof(denied); i++) {
		struct fixture test;
		setup(&test);
		ipm_boot_rules_t rules = {0};
		ipm_memory_capability_t *child = &test.objects[5].value.capability;
		child->limited = true;
		child->remaining = 1;

		Assert(mapping_rule(&rules, &test, denied[i]));
		Assert(ipm_memory_issue(&test.policy, &request).reason == IpmEa01ReasonDenied);
		Assert(!test.issued && child->remaining == 1 && test.objects[4].value.capability.remaining == 1);
	}
}

static void candidate_failure_preserves_both_budgets(void) {
	const ipm_ea01_reason_t reasons[] = {
		IpmEa01ReasonDenied, IpmEa01ReasonEvaluationError, IpmEa01ReasonEvaluationLimit};
	ipm_boot_rules_t rules = {0};
	for (uint8_t failure = 1; failure <= 3; failure++) {
		struct fixture test;
		setup(&test);
		ipm_memory_capability_t *child = &test.objects[5].value.capability;
		ipm_memory_capability_t *parent = &test.objects[4].value.capability;
		child->limited = true;
		child->remaining = 1;
		if (!check_budget_rule(&rules, &test, failure)) {
			Assert(false);
			return;
		}

		const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &request);
		Assert(result.reason == reasons[failure - 1] && result.phase == IpmEa01NotIssued);
		Assert(!test.issued && parent->remaining == 1 && child->remaining == 1);
		Assert(!test.policy.registry.facts[4].exhausted && !test.policy.registry.facts[5].exhausted);
		Assert(!ipm_memory_revoke(&test.policy, test.objects[4].ref));
		Assert(test.closes == 1 && parent->mask == 0 && !test.policy.registry.rule);
	}
}

static void permits_exhausting_only_the_parent(void) {
	struct fixture test;
	setup(&test);
	ipm_boot_rules_t rules = {0};
	ipm_memory_capability_t *child = &test.objects[5].value.capability;
	child->limited = true;
	child->remaining = 2;
	if (!check_budget_rule(&rules, &test, IpmPolicyReject)) {
		Assert(false);
		return;
	}
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(test.issued == 1 && child->remaining == 1);
	Assert(!test.policy.registry.rule);
	Assert(ipm_memory_certify(&test.policy));
	Assert(test.policy.registry.facts[4].exhausted && !test.policy.registry.facts[5].exhausted);
}

static void changed_alias_preserves_first_observation(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_registration_t registration = {0};
	test.policy.registration = &registration;
	test.policy.fallback = test.objects[4].ref;
	test.policy.backing_count = 2;
	test.objects[4].value.capability.remaining = 2;
	test.expected_remaining = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_observe_backings(&test.policy, test.backings, 2));
	Assert(!test.closes && registration.initial_count == 2);

	/* 計画本体は変えず、別名だけを訂正する。初回の停止応答は失われる。 */
	test.backings[1].base--;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.policy.quarantined && !test.policy.gate_closed && test.closes == 1);
	Assert(registration.changed && !registration.unknown && registration.conflict_count == 2);
	Assert(registration.conflict[1].base == registration.initial[1].base - 1);
	Assert(!test.policy.registry.rule && test.policy.plan_size);

	/* 元に戻っても矛盾を消さず、停止だけを再試行する。 */
	test.backings[1].base++;
	Assert(!ipm_memory_observe_backings(&test.policy, test.backings, 2));
	Assert(registration.unknown && registration.conflict[1].base == test.backings[1].base - 1);
	Assert(test.policy.gate_closed && test.closes == 2);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01NotIssued);
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.issued == 1 && test.closes == 2 && test.objects[4].value.capability.remaining == 1);
}

static void changed_registrations_close_the_batch(void) {
	for (unsigned change = 0; change < 6; change++) {
		struct fixture test;
		setup(&test);
		ipm_memory_registration_t registration = {0};
		ipm_memory_batch_t batch = {0};
		test.policy.registration = &registration;
		test.policy.fallback = test.objects[4].ref;
		test.policy.batch = &batch;
		Assert(ipm_memory_certify(&test.policy));

		const ipm_memory_backing_t *entries = test.backings;
		size_t count = 1;
		switch (change) {
		case 0: test.backings[0].resource.generation++; break;
		case 1: test.backings[0].size--; break;
		case 2: count = 2; break;
		case 3: entries = NULL; break;
		case 4: count = IpmMemoryBackingCapacity + 1; break;
		case 5: test.backings[0].base = UINT64_MAX; break;
		}
		Assert(!ipm_memory_observe_backings(&test.policy, entries, count));
		Assert(registration.changed && registration.unknown == (change >= 3));
		if (change == 5) Assert(registration.conflict_count == 1 && registration.conflict[0].base == UINT64_MAX);
		if (change == 3 || change == 4) Assert(!registration.conflict_count);
		Assert(batch.closed && test.closes == 1 && test.policy.quarantined);
		denied(&test);
		Assert(test.policy.gate_closed && test.closes == 2);
	}
}

static void unchanged_backings_retry_a_pending_registry_stop(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_registration_t registration = {0};
	test.policy.registration = &registration;
	test.policy.fallback = test.objects[4].ref;
	Assert(ipm_memory_certify(&test.policy));
	Assert(!ipm_memory_confirm_quarantine(&test.policy) && !test.closes && test.policy.registry.rule);

	/* 索引だけが壊れた場合、実体が同じでも停止の再試行が必要。 */
	test.objects[4].ref = test.objects[5].ref;
	Assert(!ipm_memory_certify(&test.policy));
	Assert(test.policy.quarantined && !test.policy.gate_closed && test.closes == 1);
	Assert(!ipm_memory_observe_backings(&test.policy, test.backings, test.policy.backing_count));
	Assert(test.policy.gate_closed && !test.policy.registry.rule && test.closes == 2);
	Assert(!registration.changed && !registration.unknown && !registration.conflict_count);
	Assert(ipm_memory_confirm_quarantine(&test.policy) && test.closes == 2);
	Assert(!ipm_memory_certify(&test.policy) && !test.issued);
}

static void failed_registry_closes_the_fixed_gate(void) {
	struct fixture test;
	setup(&test);
	test.policy.fallback = test.objects[4].ref;
	Assert(ipm_memory_certify(&test.policy));

	/* 索引の重複と停止応答の消失が重なっても、観測した値を保持する。 */
	const ipm_ea01_ref_t original = test.objects[4].ref;
	test.objects[4].ref = test.objects[5].ref;
	denied(&test);
	Assert(test.objects[4].ref.id == 8 && !test.policy.registry.rule);
	Assert(test.policy.quarantined && !test.policy.gate_closed && test.closes == 1);

	/* 値の復元や停止完了は再開許可にならない。 */
	test.objects[4].ref = original;
	denied(&test);
	Assert(test.policy.gate_closed && test.closes == 2);
	denied(&test);
	Assert(!test.policy.registry.rule && test.closes == 2);
}

static void invalid_authority_does_not_stop_the_gate(void) {
	struct fixture test;
	setup(&test);
	test.policy.fallback = test.objects[4].ref;
	ipm_ea01_submit_t invalid = request;
	invalid.authority.generation++;
	Assert(ipm_memory_issue(&test.policy, &invalid).reason == IpmEa01ReasonDenied);
	Assert(!test.policy.quarantined && !test.closes);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(test.issued == 1);
}

static void recovery_tracks_each_debit_by_identity(void) {
	struct fixture test;
	setup(&test);
	test.expected_remaining = 1;
	test.objects[4].value.capability.remaining = 2;
	test.objects[5].value.capability.limited = true;
	test.objects[5].value.capability.remaining = 3;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(test.objects[5].value.capability.remaining == 2);

	/* 証票を破棄し、親子の格納順を交換しても、それぞれの消費は残る。 */
	ipm_memory_object_t parent = test.objects[4];
	test.objects[4] = test.objects[5];
	test.objects[5] = parent;
	Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	test.objects[4].value.capability.remaining++;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.issued == 1 && !test.policy.registry.rule);
}

static void recovery_rejects_restored_grants(void) {
	for (unsigned i = 0; i < 6; i++) {
		struct fixture test;
		setup(&test);
		ipm_memory_object_t registered[7];
		test.objects[4].value.capability.remaining = i ? 2 : 1;
		test.expected_remaining = i ? 1 : 0;
		memcpy(registered, test.objects, sizeof(registered));
		test.policy.registered = registered;
		test.policy.registered_count = 7;
		test.policy.fallback = registered[4].ref;
		Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
		Assert(ipm_memory_certify(&test.policy));

		/* 消費前の値、縮小前の権限、別の保有者、古い世代は受理しない。 */
		ipm_memory_object_t *parent = &test.objects[4];
		switch (i) {
		case 0: case 1:
			parent->value.capability.remaining++;
			break;
		case 2:
			Assert(!ipm_memory_revoke(&test.policy, parent->ref));
			parent->value.capability.mask = UINT64_MAX;
			parent->value.capability.closing = false;
			break;
		case 3:
			parent->value.capability.holder = request.principal;
			break;
		case 4:
			parent->ref.generation++;
			break;
		case 5:
			Assert(!ipm_memory_narrow(&test.policy, parent->ref, test.mapping.extent));
			parent->value.capability.narrowed = false;
			break;
		}

		Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
		Assert(test.policy.quarantined && !test.policy.registry.rule && test.issued == 1);
		Assert(!ipm_memory_certify(&test.policy));
		Assert(test.policy.gate_closed && test.closes == 2);
		Assert(test.policy.plan_size && registered[4].value.capability.mask == UINT64_MAX);
	}
}

static void recovery_rechecks_the_consumed_authority(void) {
	struct fixture test;
	setup(&test);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.issued == 1 && !test.policy.registry.rule);
	Assert(test.objects[4].value.capability.remaining == 0);
}

static void recovery_keeps_the_original_frames(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_capability_t *parent = &test.objects[4].value.capability;
	parent->remaining = 2;
	test.expected_remaining = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

	/* 同じ資源名でも実体が移動した場合は復旧できない。 */
	test.backings[0].base += 4096;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	test.backings[0].base = (uintptr_t)ram;
	test.objects[1].version++;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(parent->remaining == 1 && test.issued == 1 && !test.policy.registry.rule);
}

static void recovery_rejects_a_replaced_parent(void) {
	struct fixture test;
	setup(&test);
	test.objects[4].value.capability.limited = false;
	test.objects[4].value.capability.remaining = 0;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

	test.objects[4].version++;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(test.issued == 1 && !test.policy.registry.rule);
}

static void recovery_evaluates_all_rules_before_spending(void) {
	struct fixture test;
	setup(&test);
	ipm_boot_rules_t rules = {0};
	test.objects[4].value.capability.limited = false;
	test.objects[4].value.capability.remaining = 0;
	ipm_memory_capability_t *child = &test.objects[5].value.capability;
	child->limited = true;
	child->remaining = 2;

	Assert(check_budget_rule(&rules, &test, IpmPolicyReject));
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(child->remaining == 1);

	/* 依存索引を失っていても、最後の一回を保護する署名規則を検査する。 */
	rules.reads[0] = 0;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(child->remaining == 1 && test.issued == 1 && !test.policy.registry.rule);
}

static void recovery_does_not_reuse_initial_proofs(void) {
	struct fixture test;
	setup(&test);
	ipm_boot_rules_t rules = {0};
	Assert(check_budget_rule(&rules, &test, IpmPolicyReject));
	ipm_certificates_t current = rules.initial;
	Assert(ipm_boot_check_resume(&rules, &current, &current) == IpmPolicyPass);

	/* 既存の証票が残っていても、権限の対象が別世代なら前後どちらも拒否する。 */
	Assert(current.facts[5].kind == IpmCapability);
	current.facts[5].links[1].generation++;
	Assert(ipm_boot_check_resume(&rules, &current, &rules.initial) == IpmPolicyReject);
	Assert(ipm_boot_check_resume(&rules, &rules.initial, &current) == IpmPolicyReject);
	current = rules.initial;

	/* 消費前に不変条件が破れていれば、候補が健全でも再開できない。 */
	current.facts[5].exhausted = true;
	Assert(ipm_boot_check_resume(&rules, &current, &rules.initial) == IpmPolicyReject);

	/* 起動時と同一の値でも、検証できない規則や資源制約を省略しない。 */
	rules.resource_count = 1;
	Assert(ipm_boot_check_resume(&rules, &rules.initial, &rules.initial) == IpmPolicyInvalid);
	rules.resource_count = 0;
	rules.rules[0] = NULL;
	Assert(ipm_boot_check_resume(&rules, &rules.initial, &rules.initial) == IpmPolicyInvalid);
}

static void refuses_timed_cpu_before_reserving(void) {
	const ipm_eap1_deadline_t deadline = {.clock_epoch = 1, .expires_at = UINT64_MAX};
	ipm_memory_permit_t timed = permit;
	timed.deadline = &deadline;
	struct fixture test;
	for (size_t i = 4; i <= 6; i++) {
		setup(&test);
		if (i == 6) test.policy.permit = &timed;
		else test.objects[i].value.capability.deadline = &deadline;

		const ipm_ea01_result_t result = ipm_memory_issue(&test.policy, &request);
		Assert(result.phase == IpmEa01NotIssued && result.reason == IpmEa01ReasonUnsupported);
		Assert(test.objects[4].value.capability.remaining == 1);
		Assert(!test.policy.plan_size && !test.issued && !test.closes);
	}

	setup(&test);
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	uint8_t bytes[256], digest[32] = {0};
	Assert(!ipm_memory_plan(&test.mapping, &timed, bytes, sizeof(bytes)));
	Assert(!ipm_memory_projection(&test.mapping, &timed, digest, bytes, sizeof(bytes)));
}

static void cannot_drop_a_registered_deadline(void) {
	struct fixture test;
	setup(&test);
	const ipm_eap1_deadline_t deadline = {.clock_epoch = 1, .expires_at = 100};
	ipm_memory_object_t original[7];
	test.objects[4].value.capability.deadline = &deadline;
	memcpy(original, test.objects, sizeof(original));
	test.policy.registered = original;
	test.policy.registered_count = 7;
	Assert(ipm_memory_certify(&test.policy));
	test.objects[4].value.capability.deadline = NULL;
	denied(&test);
	Assert(!test.policy.registry.rule);
}

static void preserves_registered_time_restrictions(void) {
	struct fixture test;
	ipm_memory_object_t original[7];
	for (size_t i = 4; i <= 5; i++) {
		setup(&test);
		test.objects[i].value.capability.time_restricted = true;
		memcpy(original, test.objects, sizeof(original));
		test.policy.registered = original;
		test.policy.registered_count = 7;
		test.policy.fallback = original[4].ref;
		Assert(ipm_memory_issue(&test.policy, &request).reason == IpmEa01ReasonUnsupported);
		Assert(!test.policy.plan_size && !test.issued && !test.closes);

		/* 登録順が変わっても、権限の版を進めても、元の時間制限は外せない。 */
		if (i == 5) {
			original[5] = test.objects[6];
			original[6] = test.objects[5];
			Assert(ipm_memory_certify(&test.policy));
		}
		test.objects[i].version++;
		test.objects[i].value.capability.time_restricted = false;
		denied(&test);
		Assert(test.policy.quarantined && !test.policy.registry.rule && !test.policy.plan_size);
		Assert(test.closes == 1 && !test.policy.gate_closed);
		Assert(!ipm_memory_certify(&test.policy));
		Assert(test.closes == 2 && test.policy.gate_closed);
	}
}

static void shortening_survives_lost_close_and_wider_retry(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	const ipm_eap1_deadline_t first = {7, 10, 90};
	Assert(ipm_memory_certify(&test.policy));
	Assert(!ipm_memory_shorten(&test.policy, parent->ref, (ipm_eap1_deadline_t){0, 0, 90}));
	Assert(!ipm_memory_shorten(&test.policy, parent->ref, (ipm_eap1_deadline_t){7, 10, 10}));
	Assert(!test.closes && !test.policy.limit_count && parent->version == 3);

	Assert(!ipm_memory_shorten(&test.policy, parent->ref, first));
	Assert(parent->version == 4 && parent->value.capability.closing);
	denied(&test);

	Assert(ipm_memory_shorten(&test.policy, parent->ref, (ipm_eap1_deadline_t){7, 0, 100}));
	Assert(parent->version == 4 && test.closes == 2);
	ipm_ea01_submit_t sibling = request;
	sibling.authority.id = 9;
	Assert(ipm_memory_issue(&test.policy, &sibling).reason == IpmEa01ReasonUnsupported);
	Assert(!test.issued && parent->value.capability.remaining == 1);

	Assert(ipm_memory_shorten(&test.policy, parent->ref, (ipm_eap1_deadline_t){7, 20, 95}));
	const ipm_eap1_deadline_t *window = &test.policy.limits[0].window;
	Assert(parent->version == 5 && window->clock_epoch == 7);
	Assert(window->not_before == 20 && window->expires_at == 90);
	parent->value.capability.time_restricted = false;
	denied(&test);
	Assert(!test.policy.registry.rule);
}

static void shortening_invalidates_existing_mapping(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_object_t *parent = &test.objects[4];
	parent->value.capability.remaining = 2;
	test.expected_remaining = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

	const ipm_eap1_deadline_t keep = {7, 10, 90};
	Assert(!ipm_memory_shorten(&test.policy, parent->ref, keep));
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(ipm_memory_shorten(&test.policy, parent->ref, keep));
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	Assert(parent->value.capability.remaining == 1 && test.issued == 1);
}

static void shortening_respects_registered_clock_and_version(void) {
	const ipm_eap1_deadline_t original = {7, 10, 90};
	const ipm_eap1_deadline_t attempts[] = {{7, 90, 100}, {8, 20, 70}, {7, 20, 70}};
	for (size_t i = 0; i < 3; i++) {
		struct fixture test;
		setup(&test);
		ipm_memory_object_t *parent = &test.objects[4];
		parent->value.capability.deadline = &original;
		if (i == 2) parent->version = UINT64_MAX;

		Assert(!ipm_memory_shorten(&test.policy, parent->ref, attempts[i]));
		Assert(ipm_memory_shorten(&test.policy, parent->ref, original));
		Assert(!parent->value.capability.mask && parent->value.capability.deadline == &original);
		Assert(parent->version == (i == 2 ? UINT64_MAX : 4));
		denied(&test);
	}
}

static void mapping_batch_refuses_overlap_before_debit(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_batch_t batch = {.limit = 3};
	test.policy.batch = &batch;
	test.objects[4].value.capability.remaining = 3;
	test.expected_remaining = 2;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);
	Assert(batch.count == 1 && !batch.closed);
	Assert(ipm_memory_issue(&test.policy, &request).reason == IpmEa01ReasonConflict);
	Assert(test.issued == 1 && batch.count == 1 && test.objects[4].value.capability.remaining == 2);

	uint8_t single[256], table[256];
	size_t length = ipm_memory_projection(&test.mapping, &permit, batch.rows[0].digest, single, sizeof(single));
	Assert(length && ipm_memory_table(&batch, &permit, table, length) == length);
	Assert(!memcmp(single, table, length));
	Assert(!ipm_memory_table(&batch, &permit, table, length - 1));
}

static void rejected_append_preserves_the_committed_plan(void) {
	struct fixture test;
	setup(&test);

	/* 操作番号 23 では二件目も枠に収まり、24 では一バイト超過する。 */
	ipm_memory_gate_t dependencies[sizeof(gates) / sizeof(gates[0])];
	memcpy(dependencies, gates, sizeof(gates));
	dependencies[0].ref.generation = UINT64_MAX;
	dependencies[1].ref.generation = UINT64_MAX;
	dependencies[2].ref.generation = UINT32_MAX;
	dependencies[3].ref.generation = UINT16_MAX;
	ipm_memory_permit_t candidate = permit;
	candidate.operation.id = 23;
	candidate.gates = dependencies;
	test.policy.permit = &candidate;

	ipm_memory_batch_t batch = {.limit = 2};
	test.policy.batch = &batch;
	test.objects[2].value.space.length = 8192;
	test.objects[5].value.capability.range.length = 8192;
	test.objects[4].value.capability.remaining = 2;
	test.expected_remaining = 1;
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01Completed);

	const size_t length = test.policy.plan_size;
	uint8_t saved[sizeof(test.policy.plan)];
	memcpy(saved, test.policy.plan, length);

	const uint8_t second[] = {
		0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3, 0x30, 0, 0x19, 0x10, 0, 0x19, 0x10, 0, 1};
	ipm_ea01_submit_t append = request;
	append.serial++;
	append.arguments = (ipm_cbor_span_t){second, sizeof(second)};
	Assert(ipm_memory_publication_fits(&test.mapping, &candidate, sizeof(second)));
	ipm_memory_permit_t next = candidate;
	next.operation.id++;
	Assert(!ipm_memory_publication_fits(&test.mapping, &next, sizeof(second)));

	Assert(ipm_memory_issue(&test.policy, &append).reason == IpmEa01ReasonResourceLimit);
	for (size_t i = 0; i < candidate.count; i++) dependencies[i].ref.generation = UINT64_MAX;
	Assert(ipm_memory_issue(&test.policy, &append).reason == IpmEa01ReasonResourceLimit);
	Assert(test.issued == 1 && batch.count == 1 && !batch.closed);
	Assert(test.objects[4].value.capability.remaining == 1);
	Assert(test.policy.plan_size == length && memcmp(saved, test.policy.plan, length) == 0);
}

static void issue_first_row(struct fixture *test, ipm_memory_batch_t *batch) {
	setup(test);
	test->policy.batch = batch;
	test->objects[4].value.capability.remaining = 3;
	test->expected_remaining = 2;
	Assert(ipm_memory_issue(&test->policy, &request).phase == IpmEa01Completed);

	uint8_t table[256];
	Assert(ipm_memory_table(batch, &permit, table, sizeof(table)));
}

static void check_sealed_row(struct fixture *test, const ipm_memory_row_t *issued) {
	const ipm_memory_batch_t *batch = test->policy.batch;
	uint8_t table[256];
	Assert(batch->closed && batch->count == 1 && test->issued == 1);
	Assert(!ipm_memory_table(batch, &permit, table, sizeof(table)));
	Assert(!memcmp(&batch->rows[0], issued, sizeof(*issued)));
}

static void changed_window_seals_partial_batch(void) {
	struct fixture test;
	ipm_memory_batch_t batch = {.limit = 3};
	issue_first_row(&test, &batch);
	test.policy.fallback = test.objects[4].ref;
	ipm_memory_row_t issued;
	memcpy(&issued, batch.rows, sizeof(issued));

	ram[12287] = 1;
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));
	check_sealed_row(&test, &issued);
	Assert(test.policy.quarantined && test.closes == 1);

	ram[12287] = 0;
	Assert(ipm_memory_confirm_quarantine(&test.policy));
	check_sealed_row(&test, &issued);
	Assert(test.closes == 2 && test.objects[4].value.capability.remaining == 2);
}

static void parent_cutoff_seals_before_close(void) {
	struct fixture test;
	ipm_memory_batch_t batch = {.limit = 3};
	issue_first_row(&test, &batch);
	ipm_memory_row_t issued;
	memcpy(&issued, batch.rows, sizeof(issued));

	const ipm_ea01_ref_t parent = test.objects[4].ref;
	const uint64_t keep = ~(uint64_t)IpmMemoryDelegate;
	Assert(!ipm_memory_restrict(&test.policy, parent, keep));
	check_sealed_row(&test, &issued);
	Assert(!ipm_memory_reauthorize(&test.policy, &test.mapping, request.authority));

	Assert(ipm_memory_restrict(&test.policy, parent, keep));
	check_sealed_row(&test, &issued);
	Assert(test.closes == 2 && test.objects[4].value.capability.remaining == 2);
}

static void quarantine_seals_before_close(void) {
	struct fixture test;
	ipm_memory_batch_t batch = {.limit = 3};
	issue_first_row(&test, &batch);
	ipm_memory_row_t issued;
	memcpy(&issued, batch.rows, sizeof(issued));

	test.policy.fallback = test.objects[4].ref;
	test.objects[4].value.capability.remaining++;
	Assert(!ipm_memory_certify(&test.policy));
	Assert(test.policy.quarantined && !test.policy.gate_closed);
	check_sealed_row(&test, &issued);

	Assert(!ipm_memory_certify(&test.policy));
	Assert(test.policy.gate_closed && test.closes == 2);
	check_sealed_row(&test, &issued);
}

static void uncertain_mapping_seals_the_batch(void) {
	struct fixture test;
	setup(&test);
	ipm_memory_batch_t batch = {.limit = 2};
	test.policy.batch = &batch;
	test.objects[4].value.capability.remaining = 2;
	test.expected_remaining = 1;
	test.result = (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01IssuedUnknown);
	Assert(batch.closed && batch.count == 1 && test.issued == 1);
	Assert(ipm_memory_issue(&test.policy, &request).reason == IpmEa01ReasonConflict);
	Assert(test.objects[4].value.capability.remaining == 1 && test.issued == 1);
}

static void linux_process_entry_selector(void) {
	const uint8_t pvh[] = {0x63, 'p', 'v', 'h'};
	const uint8_t address[] = {0x1a, 0, 0x10, 0, 0};
	const uint8_t other[] = {0x63, 'p', 'v', 'x'};
	ipm_cbor_reader_t reader = {.buf = pvh, .len = sizeof(pvh)};
	Assert(ipm_process_entry(&reader, 0x100000, true));
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	reader.offset = 0;
	Assert(!ipm_process_entry(&reader, 0x100000, false));
	reader = (ipm_cbor_reader_t){.buf = address, .len = sizeof(address)};
	Assert(!ipm_process_entry(&reader, 0x100000, true));
	reader.offset = 0;
	Assert(ipm_process_entry(&reader, 0x100000, false));
	reader.offset = 0;
	Assert(!ipm_process_entry(&reader, 0x100001, false));
	reader = (ipm_cbor_reader_t){.buf = other, .len = sizeof(other)};
	Assert(!ipm_process_entry(&reader, 0x100000, true));
}

static void linux_process_binds_archive_and_ram(void) {
	uint8_t descriptor[IpmLinuxProcessSize] = {
		[18] = 0x10, [24] = 0xf0, [25] = 0xff, [26] = 0xfb, [27] = 0x0d,
		[72] = 1, [80] = 8, [88] = 42};
	const uint8_t archive[32] = {42};
	Assert(ipm_linux_process_layout(descriptor, sizeof(descriptor), 256, archive));
	Assert(!ipm_process_layout(descriptor, sizeof(descriptor), false));
	Assert(!ipm_process_layout(descriptor, sizeof(descriptor), true));
	Assert(!ipm_linux_process_layout(descriptor, 88, 256, archive));
	Assert(!ipm_linux_process_layout(descriptor, sizeof(descriptor), 128, archive));
	for (size_t i = 88; i < sizeof(descriptor); ++i) {
		descriptor[i] ^= 1;
		Assert(!ipm_linux_process_layout(descriptor, sizeof(descriptor), 256, archive));
		descriptor[i] ^= 1;
	}
	descriptor[72] = 0;
	Assert(!ipm_linux_process_layout(descriptor, sizeof(descriptor), 256, archive));
}

static void application_share_requires_signed_layout(void) {
	uint8_t descriptor[112] = {
		[72] = 1, [81] = 0x20, [82] = 3, [89] = 0x30, [96] = IpmMemoryRead, [104] = 1};
	uint8_t combined[128] = {[72] = 1, [80] = 8};
	memcpy(combined + 88, descriptor + 72, 40);
	Assert(ipm_process_layout(combined, sizeof(combined), true));
	Assert(!ipm_process_layout(combined, sizeof(combined), false));
	Assert(!ipm_process_layout(combined, sizeof(combined) - 1, true));
	for (size_t i = 72; i < sizeof(combined); i++) {
		const uint8_t previous = combined[i];
		combined[i] = i == 72 || i == 80 ? 0 : previous ^ 2;
		Assert(!ipm_process_layout(combined, sizeof(combined), true));
		combined[i] = previous;
	}

	Assert(ipm_process_layout(descriptor, sizeof(descriptor), true));
	Assert(!ipm_process_layout(descriptor, sizeof(descriptor), false));
	Assert(!ipm_process_layout(descriptor, sizeof(descriptor) + 1, true));
	for (size_t size = 0; size < sizeof(descriptor); ++size)
		Assert(!ipm_process_layout(descriptor, size, true));

	for (size_t i = 72; i < sizeof(descriptor); ++i) {
		descriptor[i] ^= 2;
		Assert(!ipm_process_layout(descriptor, sizeof(descriptor), true));
		descriptor[i] ^= 2;
	}
}

int main(void) {
	RunTest(linux_process_entry_selector);
	RunTest(linux_process_binds_archive_and_ram);
	RunTest(application_share_requires_signed_layout);
	RunTest(mapping_batch_refuses_overlap_before_debit);
	RunTest(rejected_append_preserves_the_committed_plan);
	RunTest(changed_window_seals_partial_batch);
	RunTest(parent_cutoff_seals_before_close);
	RunTest(quarantine_seals_before_close);
	RunTest(uncertain_mapping_seals_the_batch);
	RunTest(shortening_survives_lost_close_and_wider_retry);
	RunTest(shortening_invalidates_existing_mapping);
	RunTest(shortening_respects_registered_clock_and_version);
	RunTest(refuses_timed_cpu_before_reserving);
	RunTest(cannot_drop_a_registered_deadline);
	RunTest(preserves_registered_time_restrictions);
	RunTest(recovery_does_not_reuse_initial_proofs);
	RunTest(recovery_evaluates_all_rules_before_spending);
	RunTest(recovery_rejects_a_replaced_parent);
	RunTest(recovery_keeps_the_original_frames);
	RunTest(recovery_rechecks_the_consumed_authority);
	RunTest(recovery_tracks_each_debit_by_identity);
	RunTest(recovery_rejects_restored_grants);
	RunTest(changed_alias_preserves_first_observation);
	RunTest(changed_registrations_close_the_batch);
	RunTest(failed_registry_closes_the_fixed_gate);
	RunTest(unchanged_backings_retry_a_pending_registry_stop);
	RunTest(invalid_authority_does_not_stop_the_gate);
	RunTest(mapping_reads_resource_extent);
	RunTest(mapping_authority_charges_only_on_issue);
	RunTest(mapping_authority_rejects_extra_rights);
	RunTest(candidate_failure_preserves_both_budgets);
	RunTest(permits_exhausting_only_the_parent);
	RunTest(fixed_registry_preserves_constraints);
	RunTest(stop_survives_exhaustion);
	RunTest(mapping_replay_keeps_each_outcome);
	RunTest(changed_window_blocks_issue);
	RunTest(lost_initialization_stops_recovery);
	RunTest(checks_types_generations_and_holders);
	RunTest(checks_claim_and_lineage);
	RunTest(binds_the_full_window_until_shutdown);
	RunTest(waits_for_dma_before_binding);
	RunTest(resolves_exclusive_claims_before_charging);
	RunTest(rejects_ambiguous_backing_registrations);
	RunTest(checks_canonical_arguments);
	RunTest(prepares_authorized_share);
	RunTest(commits_share_once);
	RunTest(maps_only_current_share);
	RunTest(transfer_requires_full_authority_after_stop);
	RunTest(unmap_before_capacity_requires_a_confirmed_row);
	RunTest(unmap_loss_closes_parent_before_return);
	RunTest(unmap_checks_both_rights_and_original_lineage);
	RunTest(unmap_spends_once_even_when_confirmation_is_lost);
	RunTest(unmap_requires_current_stop_credential);
	RunTest(unmap_needs_stop_evidence);
	RunTest(unmap_constraint_cannot_block_forced_stop);
	RunTest(disconnect_waits_for_share_stop);
	RunTest(replay_preserves_share_after_stop);
	RunTest(share_failure_preserves_budgets);
	RunTest(shares_ancestor_budget_across_siblings);
	RunTest(accepted_plan_survives_adapter_refusal);
	RunTest(invalid_refusal_cannot_restore_a_budget);
	RunTest(reserves_the_entire_lineage_or_nothing);
	RunTest(publication_capacity_precedes_charging);
	RunTest(maximum_dependencies_preserve_the_stop_path);
	RunTest(publication_size_matches_encoding);
	RunTest(recovery_projection_requires_stop_evidence);
	RunTest(ancestor_cutoff_precedes_reissue);
	RunTest(pending_cutoff_cannot_be_cleared_by_reloading_the_grant);
	RunTest(pending_cutoff_survives_reordering_before_recovery);
	RunTest(exhausted_version_still_allows_cutoff);
	RunTest(cutoff_survives_lost_reply_and_retirement);
	RunTest(retiring_space_holds_owner);
	RunTest(premature_owner_collection_closes_gate);
	RunTest(fixed_lifetime_is_monotonic);
	RunTest(retirement_follows_the_registered_object);
	RunTest(destruction_requires_retirement);
	RunTest(destruction_requires_parent_stop);
	RunTest(closed_space_rejects_reload);
	RunTest(retirement_requires_original_registration);
	RunTest(registry_tracks_live_relations);
	RunTest(parent_range_cannot_reopen_a_child);
	RunTest(child_can_use_the_surviving_intersection);
	return ipm_test_end();
}
