/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory.h"
#include "framework/test.h"

#include <string.h>

static const uint8_t operation[] = "::ea::core::memory_map";
static const uint8_t arguments[] = {
	0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3, 0x20, 0, 0, 0x19, 0x10, 0, 1};
static const ipm_ea01_submit_t request = {
	.serial = 7, .principal = {1, 1}, .authority = {8, 1}, .version = 1,
	.operation = {operation, sizeof(operation) - 1},
	.arguments = {arguments, sizeof(arguments)}};

struct fixture {
	ipm_memory_policy_t policy;
	ipm_memory_object_t objects[7];
	ipm_ea01_result_t result;
	unsigned issued;
	unsigned closes;
};

static ipm_ea01_result_t publish(void *context, const ipm_ea01_submit_t *submit,
				 const ipm_memory_mapping_t *mapping) {
	struct fixture *test = context;
	Assert(mapping->count == 2);
	Assert(mapping->lineage[0].ref.id == 5 && mapping->lineage[0].version == test->objects[4].version);
	Assert(mapping->lineage[1].ref.id == submit->authority.id);
	Assert(mapping->extent.start == 4096 && mapping->extent.length == 4096);
	Assert(mapping->extent.resource.id == 17 && mapping->extent.resource.generation == 2);
	Assert(test->objects[4].value.capability.remaining == 0);
	test->issued++;
	return test->result;
}

static bool close_gate(void *context, ipm_ea01_ref_t target) {
	struct fixture *test = context;
	Assert(target.id == 5 && target.generation == 1);
	return ++test->closes > 1;
}

static void setup(struct fixture *test) {
	const ipm_memory_capability_t child = {
		.holder = {1, 1}, .target = {2, 1}, .parent = {5, 1},
		.range = {{17, 2}, 4096, 4096},
		.rights = IpmMemoryMap | IpmMemoryRead, .mask = UINT64_MAX};
	*test = (struct fixture){
		.policy = {test->objects, 7, publish, close_gate, test},
		.objects = {
			{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
			{{2, 1}, 1, IpmMemoryRegion, IpmActive,
			 {.region = {{{17, 2}, 4096, 8192}, {1, 1}, true}}},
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
}

static void denied(struct fixture *test) {
	Assert(ipm_memory_issue(&test->policy, &request).reason == IpmEa01ReasonDenied);
	Assert(test->issued == 0 && test->objects[4].value.capability.remaining == 1);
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
		IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonConflict};
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01NotIssued);
	Assert(test.objects[4].value.capability.remaining == 1);

	test.result = (ipm_ea01_result_t){
		IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	Assert(ipm_memory_issue(&test.policy, &request).phase == IpmEa01IssuedUnknown);
	ipm_ea01_submit_t sibling = request;
	sibling.authority.id = 9;
	Assert(ipm_memory_issue(&test.policy, &sibling).reason == IpmEa01ReasonDenied);
	Assert(test.issued == 2 && test.objects[4].value.capability.remaining == 0);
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

int main(void) {
	RunTest(checks_types_generations_and_holders);
	RunTest(checks_claim_and_lineage);
	RunTest(checks_canonical_arguments);
	RunTest(shares_ancestor_budget_across_siblings);
	RunTest(ancestor_cutoff_precedes_reissue);
	RunTest(exhausted_version_still_allows_cutoff);
	RunTest(cutoff_survives_lost_reply_and_retirement);
	return ipm_test_end();
}
