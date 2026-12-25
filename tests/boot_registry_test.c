/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/boot_query.h"
#include "../src/clock_page.h"
#include "boot_modules.h"
#include "memory.h"
#include "framework/test.h"

#include <stdio.h>
#include <string.h>

static uint8_t image[8192];
static size_t size;
static ipm_boot_rules_t rules;
static ipm_certificates_t initial;

static bool active(ipm_observation_t *view, const ipm_fact_t *fact) {
	(void)view;
	return fact->kind >= IpmLogical ? fact->state != 13 : fact->state == 1;
}

/* boot_link_test と同じく、mBoot の認証後に IPM が受け取る形式を組み立てる。 */
static bool load(const char *path) {
	const uint8_t catalog[] = {0x81, 0x84, 0x65, ':', ':', 'i', 'p', 'm', 0x83, 1, 0, 0, 0x58, 32};
	memcpy(image, catalog, sizeof(catalog));
	image[sizeof(catalog) + 32] = 0x58;
	image[sizeof(catalog) + 33] = 32;

	const size_t offset = sizeof(catalog) + 32 + 34;
	FILE *file = fopen(path, "rb");
	if (!file) return false;
	size = offset + fread(image + offset, 1, sizeof(image) - offset, file);
	const bool complete = feof(file) && !ferror(file);
	fclose(file);
	if (!complete || size < offset + 128 + 64) return false;

	memcpy(image + sizeof(catalog), image + offset + 24, 32);
	const ipm_fact_t fact = {.ref = {1, 1}, .kind = IpmCapability, .state = 1};
	return ipm_certify(&initial, &fact, 1, active);
}

static void check_change(uint8_t *field, uint8_t value) {
	const uint8_t saved = *field;
	*field = value;
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootPolicy);
	Assert(!rules.query_count && !rules.count);
	*field = saved;
}

static void registration(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	if (rules.query_count != 3 || rules.count != 1) {
		Assert(false);
		return;
	}

	/* 版、要求型、応答型、認可関数、評価関数、配信回数、バイト数。 */
	uint8_t *fields = image + (rules.queries[0].name.data - image) + rules.queries[0].name.len;
	const uint8_t layout[] = {1, 1, 20, 12, 1, 0, 1, 0x81, 15, 0x80, 0xf6, 0x82, 1, 9};
	Assert(memcmp(fields, layout, sizeof(layout)) == 0);
	check_change(fields + 1, 2);
	check_change(fields + 2, 15);
	check_change(fields + 3, Bool);
	check_change(fields + 5, 1);
	check_change(fields + 6, 3);
	check_change(fields + 12, 0);
	check_change(fields + 13, 0);

	/* 照会と不変条件は同じインターフェースの名前空間に属する。 */
	uint8_t *name = image + size - 64 - 4 - 5;
	Assert(!memcmp(name, "valid", 5));
	memcpy(name, "limit", 5);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootPolicy);
	Assert(!rules.query_count && !rules.count);
	memcpy(name, "valid", 5);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void malformed_constraints(void) {
	/* 署名検証後も、対象名・種別・引数型・読取り宣言を独立に検査する。 */
	static const char name[] = "::ipm::Queries::within";
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk ||
	    rules.query_count != 3) {
		Assert(false);
		return;
	}
	const ipm_cbor_span_t last = rules.queries[2].name;
	uint8_t *start = image + (last.data - image) + last.len + 14 + 3;
	if (memcmp(start, name, sizeof(name) - 1)) {
		Assert(false);
		return;
	}
	uint8_t *kind = start + sizeof(name) - 1;
	Assert(kind[0] == 1 && kind[1] == 0x75 && kind[23] == 8);
	check_change(kind, 0);
	check_change(kind + 2, 'x');
	check_change(kind + 23, 4);
	check_change(kind + 23, 1);
	check_change(kind + 23, 7);
	check_change(kind + 23, 11);
	check_change(kind + 25, U64);

	uint8_t *resource = kind + 26 + 3 + sizeof("::ipm::Queries::within_capacity") - 1;
	Assert(resource[0] == 0 && resource[1] == 0x71 && resource[19] == 7);
	check_change(resource, 1);
	check_change(resource + 2, 'x');
	check_change(resource + 19, 8);
	check_change(resource + 21, U64);

	/* 同名の照会を制約として再宣言できない。 */
	memcpy(start + sizeof(name) - 7, "report", 6);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootPolicy);
	Assert(!rules.query_count && !rules.count);
	memcpy(start, name, sizeof(name) - 1);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void operation_constraints(void) {
	static const uint8_t limit[] = "::ipm::Queries::limit";
	static const uint8_t count[] = "::ipm::Queries::count";
	uint8_t args[] = {0x82, 23, 0xf5};
	ipm_ea01_submit_t request = {
		.operation = {limit, sizeof(limit) - 1}, .arguments = {args, sizeof(args)}, .version = 1};
	ipm_query_value_t out = {0};
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {2, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {3, 1}, .kind = IpmCapability, .state = 1}};
	ipm_certificates_t two = {0}, three = {0};
	Assert(ipm_certify(&two, facts, 2, active));
	Assert(ipm_certify(&three, facts, 3, active));
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.queries[0].constraint_count == 1 && rules.queries[1].constraint_count == 2);
	Assert(!rules.queries[2].constraint_count && rules.resource_count == 1);

	/* 認可済みでも、送出前に件数が減ったら同じ要求を開示しない。 */
	Assert(ipm_boot_query_read(&rules, &two, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 1 && out.bytes[0] == 23);
	Assert(ipm_boot_query_permits(&rules, &two, &request));
	Assert(!ipm_boot_query_permits(&rules, &initial, &request));

	/* 3件では操作制約が通っても、資源制約によって受理と再開示の両方を拒否する。 */
	Assert(!ipm_boot_query_permits(&rules, &three, &request));
	Assert(ipm_boot_query_read(&rules, &three, &request, &out) == IpmEa01ReasonDenied);
	Assert(!out.size);
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonDenied);
	Assert(!out.size);

	args[1] = 22;
	Assert(ipm_boot_query_read(&rules, &two, &request, &out) == IpmEa01ReasonDenied);
	args[1] = 0;
	Assert(ipm_boot_query_read(&rules, &two, &request, &out) == IpmEa01ReasonNone);
	request.operation = (ipm_cbor_span_t){count, sizeof(count) - 1};
	Assert(ipm_boot_query_read(&rules, &two, &request, &out) == IpmEa01ReasonDenied);
}

static void nested_report(void) {
	static const uint8_t name[] = "::ipm::Queries::report";
	uint8_t args[] = {0x83, 0xf5, 0x83, 0, 0x38, 24, 0xf4, 0x82, 3, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255};
	const uint8_t expected[] = {0x83, 0xf5, 0x83, 1, 0x38, 24, 0xf5, 0x82, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255, 3};
	ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .arguments = {args, sizeof(args)}, .version = 1};
	ipm_query_value_t out = {0};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonNone);
	Assert(out.budget.deliveries == 2 && out.budget.bytes == 18);
	Assert(out.size == sizeof(expected) && !memcmp(out.bytes, expected, sizeof(expected)));

	/* 一部の値が正しくても、構造や整数幅が異なる要求は受理しない。 */
	for (size_t i = 0; i < sizeof(args); i++) {
		request.arguments.len = i;
		Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
		Assert(!out.size);
	}
	request.arguments.len = sizeof(args);
	args[7] = 0x81;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	args[7] = 0x82;
	args[2] = 0x82;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	args[2] = 0x83;
	args[1] = 0xf4;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonDenied);

	uint8_t wide[] = {0x83, 0xf5, 0x83, 1, 0x39, 0x7f, 0xff, 0xf5, 0x82, 3, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255};
	request.arguments = (ipm_cbor_span_t){wide, sizeof(wide)};
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonEvaluationLimit);
	Assert(!out.size);
	wide[5] = 0x80;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	wide[4] = 0x19;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	wide[5] = 0x7f;
	wide[10] = 1;
	request.arguments.len = 11;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 11 && out.bytes[7] == 0xf4 && out.bytes[9] == 1 && out.bytes[10] == 3);
}

static void rejects_initial_state(void) {
	ipm_certificates_t empty = {0};
	Assert(ipm_certify(&empty, NULL, 0, active));
	Assert(ipm_check_boot_modules(image, size, &empty, &rules) == IpmBootPolicy);
	Assert(!rules.query_count && !rules.count);
}

static void resource_constraints(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {2, 1}, .kind = IpmCapability, .state = 1}};
	ipm_certificates_t before = {0};
	Assert(ipm_certify(&before, facts, 2, active));
	if (ipm_check_boot_modules(image, size, &before, &rules) != IpmBootOk ||
	    rules.resource_count != 1 || rules.query_count) {
		Assert(false);
		return;
	}

	ipm_certificates_t after = before;
	Assert(ipm_boot_check_candidate(&rules, &before, &after) == IpmPolicyPass);
	after.facts[0].exhausted = true;
	Assert(ipm_boot_check_candidate(&rules, &before, &after) == IpmPolicyPass);
	after.facts[1].exhausted = true;
	Assert(ipm_boot_recheck(&rules, &after) == IpmPolicyPass);
	Assert(ipm_boot_check_candidate(&rules, &before, &after) == IpmPolicyReject);
	Assert(ipm_boot_check_candidate(&rules, &after, &after) == IpmPolicyPass);
	Assert(ipm_boot_check_candidate(&rules, &after, &before) == IpmPolicyPass);

	/* 候補のない処理では after を読めない。別世代の同じ位置も使用しない。 */
	Assert(ipm_boot_evaluate(rules.constraints[0], InitialFuel, &before) == IpmPolicyError);
	after.facts[1].ref.generation++;
	Assert(ipm_boot_check_candidate(&rules, &before, &after) == IpmPolicyReject);
	Assert(ipm_boot_check_candidate(&rules, &after, &before) == IpmPolicyInvalid);
}

static void shifted_instances(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {2, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {3, 1}, .kind = IpmCapability, .state = 1}};
	ipm_certificates_t all = {0}, last_two = {0}, first_two = {0};
	Assert(ipm_certify(&all, facts, 3, active));
	Assert(ipm_certify(&last_two, facts + 1, 2, active));
	Assert(ipm_certify(&first_two, facts, 2, active));
	Assert(ipm_check_boot_modules(image, size, &all, &rules) == IpmBootOk);

	/* 先頭を除いた後も、元の2件目は新しい先頭にある。 */
	last_two.facts[1].exhausted = true;
	Assert(ipm_boot_check_candidate(&rules, &all, &last_two) == IpmPolicyPass);
	last_two.facts[0].exhausted = true;
	Assert(ipm_boot_check_candidate(&rules, &all, &last_two) == IpmPolicyReject);
	last_two.facts[0].exhausted = last_two.facts[1].exhausted = false;

	/* 先頭に追加した後は元の2件目が3件目に移る。 */
	all.facts[1].exhausted = true;
	Assert(ipm_boot_check_candidate(&rules, &last_two, &all) == IpmPolicyPass);
	all.facts[2].exhausted = true;
	Assert(ipm_boot_check_candidate(&rules, &last_two, &all) == IpmPolicyReject);
	Assert(ipm_boot_check_candidate(&rules, &last_two, &first_two) == IpmPolicyReject);

	first_two.facts[0].kind = IpmPrincipal;
	Assert(ipm_boot_check_candidate(&rules, &all, &first_two) == IpmPolicyInvalid);
}

static ipm_policy_result_t batch(ipm_effect_store_t *store, const char *name, uint64_t targets,
				  uint8_t index, uint8_t value) {
	uint8_t args[] = {0x82, index, value};
	ipm_ea01_submit_t request = {
		.operation = {(const uint8_t *)name, strlen(name)}, .version = 1,
		.arguments = {args, sizeof(args)}};
	return ipm_boot_apply(&rules, store, &request, targets);
}

static ipm_policy_result_t change(ipm_effect_store_t *store, const char *name, uint64_t id,
				  uint8_t index, uint8_t value) {
	return batch(store, name, logical_bit(id), index, value);
}

#ifdef IPM_TEST_CONCURRENCY
void check_parallel_effects(const ipm_boot_rules_t *, const ipm_certificates_t *);

static void parallel_effects(void) {
	check_parallel_effects(&rules, &initial);
}
#endif

static void deadline_after_effect_authorization(void) {
	const uint8_t name[] = "::ipm::Ops::add";
	const uint8_t args[] = {0x82, 0, 7};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)}};

	for (unsigned i = 0; i < 5; i++) {
		ipm_clock_page_t page = {
			.version = IpmClockVersion, .sequence = 1, .epoch = 7, .guarantees = 1,
			.earliest = 10, .latest = 17, .boundary_delay = 2};
		ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {7, 10, 20}};
		ipm_effect_store_t store = {.current = initial, .limit = &limit};
		ipm_effect_candidate_t candidate;
		Assert(ipm_time_permits(&limit));
		Assert(ipm_boot_prepare_effect(&rules, &store, &request, logical_bit(32), &candidate)
		       == IpmPolicyPass);
		page.sequence++;
		if (i == 0) {
			Assert(ipm_boot_commit_effect(&store, &candidate) == IpmPolicyPass);
			Assert(store.version == 1 && store.current.count == 2);
			continue;
		}

		if (i == 1) page.latest = 20;
		if (i == 2) page.guarantees = 0;
		if (i == 3) page.epoch++;
		if (i == 4) page.boundary_delay = 3;
		Assert(ipm_boot_commit_effect(&store, &candidate) == IpmPolicyReject);
		Assert(!store.version && !store.issued && !store.retired && store.current.count == 1);
		Assert(ipm_boot_effect_stopped(&store) == (i != 4));
		Assert(ipm_boot_commit_effect(&store, &candidate) == IpmPolicyInvalid);
	}
}

static void interleaved_effects(void) {
	ipm_effect_store_t store = {.current = initial};
	ipm_effect_store_t serial = {.current = initial};
	ipm_effect_candidate_t first, second;
	const char *add = "::ipm::Ops::add";
	uint8_t args[] = {0x82, 0, 7};
	ipm_ea01_submit_t request = {
		.operation = {(const uint8_t *)add, strlen(add)}, .version = 1,
		.arguments = {args, sizeof(args)}};

	/* どちらも空の集合を観測する。後から確定する側は新しい集合で再評価する。 */
	Assert(ipm_boot_prepare_effect(&rules, &store, &request, logical_bit(32), &first) == IpmPolicyPass);
	args[2] = 8;
	Assert(ipm_boot_prepare_effect(&rules, &store, &request, logical_bit(33), &second) == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(&serial, &first) == IpmPolicyInvalid);
	Assert(ipm_boot_commit_effect(&store, &first) == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(&store, &second) == IpmPolicyReject);
	Assert(store.version == 1 && store.current.count == 2);
	Assert(ipm_boot_apply(&rules, &store, &request, logical_bit(33)) == IpmPolicyPass);
	Assert(change(&serial, add, 32, 0, 7) == IpmPolicyPass);
	Assert(change(&serial, add, 33, 0, 8) == IpmPolicyPass);
	Assert(store.version == serial.version && store.current.count == serial.current.count);
	for (size_t i = 0; i < store.current.count; i++) {
		Assert(store.current.facts[i].ref.id == serial.current.facts[i].ref.id);
		Assert(store.current.facts[i].state == serial.current.facts[i].state);
	}

	/* 同じ対象の更新、停止と確定の交差、確定済み候補の再送を検査する。 */
	const char *set = "::ipm::Ops::set";
	request.operation = (ipm_cbor_span_t){(const uint8_t *)set, strlen(set)};
	args[2] = 10;
	Assert(ipm_boot_prepare_effect(&rules, &store, &request, logical_bit(32), &first) == IpmPolicyPass);
	Assert(ipm_boot_prepare_effect(&rules, &store, &request, logical_bit(32), &second) == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(&store, &first) == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(&store, &first) == IpmPolicyInvalid);
	Assert(ipm_boot_commit_effect(&store, &second) == IpmPolicyReject);

	Assert(ipm_boot_prepare_effect(&rules, &serial, &request, logical_bit(32), &second) == IpmPolicyPass);
	ipm_boot_close_effect(&serial);
	Assert(ipm_boot_effect_stopped(&serial));
	Assert(ipm_boot_commit_effect(&serial, &second) == IpmPolicyReject);
	Assert(serial.version == 2 && serial.current.facts[1].state == 7);
	Assert(change(&serial, set, 32, 0, 10) == IpmPolicyReject);
}

static void atomic_effects(void) {
	ipm_effect_store_t store = {.current = initial};
	const char *duo = "::ipm::Ops::duo";
	const uint64_t targets = logical_bit(32) | logical_bit(95);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);

	Assert(batch(&store, duo, logical_bit(32), 9, 7) != IpmPolicyPass);
	Assert(!store.version && store.current.count == initial.count && !store.retired);
	Assert(batch(&store, duo, targets, 13, 7) != IpmPolicyPass);
	Assert(!store.version && store.current.count == initial.count && !store.retired);

	Assert(batch(&store, duo, targets, 9, 7) == IpmPolicyPass);
	Assert(store.version == 1 && store.current.count == 3);
	Assert(store.current.facts[1].ref.id == 32 && store.current.facts[1].state == 7);
	Assert(store.current.facts[2].ref.id == 95 && store.current.facts[2].state == 9);
	const char *put = "::ipm::Ops::put";
	Assert(batch(&store, put, logical_bit(32), 1, 8) == IpmPolicyReject);
	Assert(batch(&store, put, targets, 0, 8) == IpmPolicyReject);
	Assert(batch(&store, put, targets, 1, 13) != IpmPolicyPass);
	Assert(store.version == 1 && store.current.facts[1].state == 7 && store.current.facts[2].state == 9);
	Assert(batch(&store, put, targets, 1, 8) == IpmPolicyPass);
	Assert(store.version == 2 && store.current.facts[1].state == 11 && store.current.facts[2].state == 8);

	Assert(batch(&store, "::ipm::Ops::del", targets, 1, 0) == IpmPolicyPass);
	Assert(store.retired == logical_bit(95));
	Assert(batch(&store, "::ipm::Ops::set", targets, 0, 10) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::add", targets, 0, 7) == IpmPolicyReject);
	Assert(store.version == 4 && store.current.count == 2);
}

static void malformed_effects(void) {
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk ||
	    rules.query_count != 14 || !rules.queries[0].effect) {
		Assert(false);
		return;
	}

	const ipm_cbor_span_t name = rules.queries[0].name;
	uint8_t *fields = image + (name.data - image) + name.len;
	const uint8_t layout[] = {1, 0, 0x18, 24, 0xf6, 1, 0, 1, 0x80, 0x81, 21, 0xf6, 0x82, 0, 0};
	Assert(!memcmp(fields, layout, sizeof(layout)));
	check_change(fields + 1, 1);
	check_change(fields + 4, U64);
	check_change(fields + 5, 3);
	check_change(fields + 6, 1);
	check_change(fields + 7, 0);
	check_change(fields + 10, 15);
	check_change(fields + 13, 1);
	check_change(fields + 14, 1);

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	uint8_t args[] = {0x82, 0, 7};
	ipm_ea01_submit_t request = {.operation = name, .version = 1, .arguments = {args, sizeof(args)}};
	ipm_query_value_t out = {0};
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!out.size);
}

static void logical_effects(void) {
	ipm_effect_store_t store = {.current = initial};
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk) {
		Assert(false);
		return;
	}

	const char *add = "::ipm::Ops::add", *set = "::ipm::Ops::set", *del = "::ipm::Ops::del";
	Assert(change(&store, add, 32, 0, 21) == IpmPolicyReject);
	Assert(change(&store, add, 32, 0, 7) == IpmPolicyPass);
	Assert(change(&store, add, 33, 0, 8) == IpmPolicyPass);
	Assert(change(&store, add, 34, 0, 9) == IpmPolicyReject);
	Assert(change(&store, set, 32, 0, 16) == IpmPolicyReject);
	Assert(change(&store, set, 32, 0, 13) != IpmPolicyPass);
	Assert(store.current.rule == initial.rule);
	Assert(change(&store, set, 32, 1, 5) != IpmPolicyPass);
	Assert(change(&store, del, 32, 0, 0) == IpmPolicyReject);
	Assert(store.version == 2 && store.current.count == 3 && !store.retired);
	Assert(store.current.facts[1].state == 7 && store.current.facts[2].state == 8);

	Assert(change(&store, set, 32, 0, 10) == IpmPolicyPass);
	Assert(change(&store, del, 33, 1, 0) == IpmPolicyPass);
	Assert(change(&store, add, 33, 0, 1) == IpmPolicyReject);
	Assert(store.version == 4 && store.current.count == 2 && store.retired == 2);
	Assert(store.current.facts[1].state == 10);
	Assert(change(&store, "::ipm::Ops::get", 32, 0, 0) == IpmPolicyInvalid);
	store.version = UINT64_MAX;
	Assert(change(&store, set, 32, 0, 3) == IpmPolicyLimit);
	Assert(store.current.facts[1].state == 10);
}

static uint8_t *descriptor_after(const char *name, size_t remaining) {
	const size_t length = strlen(name);
	for (size_t i = 0; i + length + remaining <= size; i++) {
		if (!memcmp(image + i, name, length)) return image + i + length;
	}
	return NULL;
}

static void malformed_relations(void) {
	uint8_t *edge = descriptor_after("::ipm::Edge", 52);
	uint8_t *ref = descriptor_after("::ipm::EdgeRef", 15);
	uint8_t *tie = descriptor_after("::ipm::Ops::tie", 14);
	if (!edge || !ref || !tie) {
		Assert(false);
		return;
	}

	Assert(edge[1] == 7 && edge[50] == 1 && edge[51] == 0xf5 && ref[14] == 2);
	Assert(tie[11] == 21 && tie[13] == 15);
	check_change(edge + 1, 6);
	check_change(edge + 34, 'X');
	check_change(edge + 49, 'X');
	check_change(edge + 50, 2);
	check_change(edge + 51, 1);
	check_change(ref + 14, 0);
	check_change(tie + 11, 15);
	check_change(tie + 13, 16);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void edge_integrity(void) {
	ipm_certificates_t graph = {.count = 4, .rule = active};
	graph.facts[0] = (ipm_fact_t){.ref = {32, 1}, .kind = IpmLogical};
	graph.facts[1] = (ipm_fact_t){.ref = {33, 1}, .kind = IpmLogical};
	graph.facts[2] = (ipm_fact_t){.ref = {96, 1}, .kind = IpmEdge, .links = {{32, 1}, {33, 1}}};
	graph.facts[3] = (ipm_fact_t){.ref = {97, 1}, .kind = IpmEdge, .links = {{33, 1}, {32, 1}}};
	Assert(ipm_boot_graph(&graph, 1u << IpmEdge, 0));
	Assert(!ipm_boot_graph(&graph, 1u << IpmEdge, 1u << IpmEdge));
	graph.count--;
	Assert(ipm_boot_graph(&graph, 1u << IpmEdge, 1u << IpmEdge));
	graph.facts[2].links[0].generation++;
	Assert(!ipm_boot_graph(&graph, 1u << IpmEdge, 0));
	graph.facts[2].links[0].generation--;
	graph.facts[1].kind = IpmCapability;
	Assert(!ipm_boot_graph(&graph, 1u << IpmEdge, 0));
}

static void relations(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t both = logical_bit(32) | logical_bit(95);
	const char *tie = "::ipm::Ops::tie", *cut = "::ipm::Ops::cut", *rev = "::ipm::Ops::rev";
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.strong && rules.dependency);
	Assert(batch(&store, "::ipm::Ops::duo", both, 9, 7) == IpmPolicyPass);
	Assert(batch(&store, tie, logical_bit(32), 0, 1) == IpmPolicyReject);
	Assert(batch(&store, tie, both, 0, 0) == IpmPolicyReject);
	Assert(store.version == 1 && !store.issued);
	Assert(batch(&store, tie, both, 0, 1) == IpmPolicyPass);
	Assert(batch(&store, tie, both, 1, 0) == IpmPolicyReject);
	Assert(batch(&store, tie, both, 0, 1) == IpmPolicyPass);
	Assert(batch(&store, tie, both, 0, 1) == IpmPolicyReject);
	Assert(store.version == 3 && store.current.count == 5 && store.issued == 2);
	Assert(store.current.facts[3].ref.id != store.current.facts[4].ref.id);
	Assert(batch(&store, "::ipm::Ops::del", both, 1, 0) == IpmPolicyReject);
	Assert(batch(&store, rev, both, 0, 12) == IpmPolicyReject);
	Assert(batch(&store, rev, logical_bit(95), 0, 5) == IpmPolicyReject);
	Assert(batch(&store, rev, both, 0, 5) == IpmPolicyPass);
	Assert(store.current.facts[3].state == 5 && store.current.facts[4].state == 1);
	Assert(batch(&store, cut, logical_bit(32), 0, 0) == IpmPolicyReject);
	Assert(batch(&store, cut, both, 0, 0) == IpmPolicyPass);
	Assert(batch(&store, cut, both, 0, 0) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::del", both, 1, 0) == IpmPolicyPass);
	Assert(store.version == 7 && store.current.count == 2);
}

static void distinct_relations(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t both = logical_bit(32) | logical_bit(95);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.relations == 0x101c0 && rules.strong == 0x10140 && rules.dependency == 0x10040);
	Assert(batch(&store, "::ipm::Ops::duo", both, 9, 7) == IpmPolicyPass);

	/* 弱い辺が逆方向に残っても、強い保持だけの部分グラフには循環がない。 */
	Assert(batch(&store, "::ipm::Ops::aud", both, 1, 0) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::tie", both, 0, 1) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::own", both, 1, 0) == IpmPolicyReject);
	Assert(store.version == 3 && store.issued == 2);

	/* 同じ列挙位置でも、更新・解除できるのは宣言した型の辺だけ。 */
	Assert(batch(&store, "::ipm::Ops::rev", both, 0, 5) == IpmPolicyPass);
	Assert(store.current.facts[3].state == 11 && store.current.facts[4].state == 5);
	Assert(batch(&store, "::ipm::Ops::cut", both, 0, 0) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::own", both, 1, 0) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::tie", both, 0, 1) == IpmPolicyReject);
	Assert(store.current.facts[3].state == 11 && store.current.facts[4].state == 3);
	Assert(store.version == 6 && store.issued == 3);
}

static void malformed_reference_fields(void) {
	uint8_t *watch = descriptor_after("::ipm::Watch", 55);
	if (!watch) {
		Assert(false);
		return;
	}

	const uint8_t metadata[] = {0x81, 0x86, 1, 0, 1, 0xf5, 0, 0};
	Assert(!memcmp(watch + 47, metadata, sizeof(metadata)));
	check_change(watch + 49, 0);
	check_change(watch + 50, 1);
	check_change(watch + 51, 2);
	check_change(watch + 52, 1);
	check_change(watch + 53, 1);
	check_change(watch + 54, 1);

	/* 参照先の型と世代は初期状態でも検査する。 */
	ipm_certificates_t graph = {.count = 2, .rule = active};
	graph.facts[0] = (ipm_fact_t){.ref = {32, 1}, .kind = IpmLogical};
	graph.facts[1] = (ipm_fact_t){.ref = {33, 1}, .kind = IpmProjection, .links = {{32, 1}}};
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootOk);
	graph.facts[1].links[0].generation++;
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootPolicy);
	graph.facts[1].links[0].generation--;
	graph.facts[0].kind = IpmCapability;
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootPolicy);
}

static void reference_fields(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t old = logical_bit(32), watch = logical_bit(33), next = logical_bit(95);
	const uint64_t all = old | watch | next;
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(batch(&store, "::ipm::Ops::duo", old | next, 8, 7) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::use", watch, 0, 7) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::use", all, 0, 7) == IpmPolicyPass);
	Assert(store.current.facts[2].kind == IpmProjection && store.current.facts[2].links[0].id == 32);
	Assert(batch(&store, "::ipm::Ops::via", watch | next, 1, 8) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::via", old | watch, 1, 8) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::via", all, 1, 7) == IpmPolicyReject);
	Assert(store.version == 2 && store.current.facts[2].links[0].id == 32);

	Assert(batch(&store, "::ipm::Ops::via", all, 1, 8) == IpmPolicyPass);
	Assert(store.current.facts[2].links[0].id == 95);
	Assert(batch(&store, "::ipm::Ops::del", next, 1, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::zap", watch, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::zap", watch | next, 0, 0) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::del", next, 1, 0) == IpmPolicyPass);
	Assert(store.version == 5 && store.current.count == 2 && store.retired == (watch | next));
}

static void check_relation_order(const ipm_certificates_t *sorted, uint32_t *cost) {
	ipm_observation_t order = {.candidate = sorted, .remaining = InitialFuel};
	const ipm_fact_t *first = ipm_enumerate(&order, IpmEdge, 0);
	const ipm_fact_t *second = ipm_enumerate(&order, IpmEdge, 1);
	Assert(first && first->ref.id == 96 && second && second->ref.id == 98);

	ipm_observation_t view = {.candidate = sorted, .remaining = InitialFuel};
	Assert(ipm_boot_call(rules.rules[1], &view, NULL, NULL) == IpmPolicyPass);
	Assert(view.reads == 31 && view.remaining < InitialFuel);
	if (!*cost) *cost = InitialFuel - view.remaining;
	Assert(InitialFuel - view.remaining == *cost);
	Assert(ipm_boot_evaluate(rules.rules[1], *cost, sorted) == IpmPolicyPass);
	Assert(ipm_boot_evaluate(rules.rules[1], *cost - 1, sorted) == IpmPolicyLimit);
}

static void check_relation_cache(const ipm_fact_t *facts, ipm_certificates_t *cached, uint32_t *cost) {
	ipm_certificates_t full = {0};
	Assert(ipm_certify(&full, facts, 5, active));
	Assert(ipm_certify(cached, facts, 5, active));
	for (size_t i = 0; i < 5; i++) {
		Assert(full.facts[i].ref.id == cached->facts[i].ref.id);
		Assert(full.dependencies[i] == cached->dependencies[i]);
		Assert(full.cost[i] == cached->cost[i]);
	}
	check_relation_order(&full, cost);
	check_relation_order(cached, cost);
}

/* オブジェクトと辺を混在させ、前の並びで作った証票を再利用する。 */
static unsigned permute_relations(ipm_fact_t *facts, size_t start, ipm_certificates_t *cached, uint32_t *cost) {
	if (start == 5) {
		check_relation_cache(facts, cached, cost);
		return 1;
	}

	unsigned count = 0;
	for (size_t i = start; i < 5; i++) {
		const ipm_fact_t saved = facts[start];
		facts[start] = facts[i];
		facts[i] = saved;
		count += permute_relations(facts, start + 1, cached, cost);
		facts[i] = facts[start];
		facts[start] = saved;
	}
	return count;
}

static void relation_order(void) {
	ipm_fact_t facts[] = {
		{.ref = {32, 1}, .kind = IpmLogical}, {.ref = {95, 1}, .kind = IpmLogical},
		{.ref = {96, 1}, .kind = IpmEdge, .state = 7, .links = {{32, 1}, {95, 1}}},
		{.ref = {97, 1}, .kind = IpmEdge + 1, .state = 12, .links = {{95, 1}, {32, 1}}},
		{.ref = {98, 1}, .kind = IpmEdge, .state = 11, .links = {{32, 1}, {95, 1}}}};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.count == 3 && rules.reads[1] == (1u << IpmEdge));

	ipm_certificates_t cached = {0};
	uint32_t cost = 0;
	Assert(permute_relations(facts, 0, &cached, &cost) == 120);
}

/* 最後の型と最上位の権限ビットを、発行・不変条件・照会で通して検査する。 */
static void relation_limit(void) {
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.relations == 0xffc0 && rules.reads[0] == 0x8000);
	Assert(rules.queries[1].output == MaxBootTypes - 1);
	Assert(change(&store, "::ipm::Ops::add", 95, 0, 7) == IpmPolicyPass);
	Assert(change(&store, "::ipm::Ops::tie", 95, 0, 0) == IpmPolicyPass);
	Assert(change(&store, "::ipm::Ops::tie", 95, 0, 0) == IpmPolicyReject);
	Assert(store.current.count == 3 && store.version == 2 && store.issued == 1);

	const uint8_t args[] = {0x82, 0, 0};
	ipm_ea01_submit_t request = {.operation = rules.queries[1].name, .version = 1,
				     .arguments = {args, sizeof(args)}};
	ipm_query_value_t out = {0};
	Assert(ipm_boot_query_read(&rules, &store.current, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 2 && out.bytes[0] == 0x81 && out.bytes[1] == 1);

	/* Edge9 の読み書き宣言を Edge8 に変えても同じ型の許可にはならない。 */
	uint8_t *tie = descriptor_after("::ipm::Ops::tie", 14);
	uint8_t *limit = descriptor_after("::ipm::Ops::limit", 4);
	if (!tie || !limit) {
		Assert(false);
		return;
	}
	Assert(tie[13] == 33 && limit[3] == 33);
	check_change(tie + 13, 31);
	check_change(limit + 3, 31);
	check_change(tie + 3, MaxBootTypes);
}

static void enum_query(void) {
	static const uint8_t name[] = "::ipm::Options::select";
	uint8_t args[] = {0x81, 1};
	ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .arguments = {args, sizeof(args)}, .version = 1};
	ipm_query_value_t out = {0};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 1 && out.bytes[0] == 1);

	/* 正当な値に対する認可拒否と、未定義の入力を区別する。 */
	args[1] = 2;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonDenied);
	Assert(!out.size);
	args[1] = 3;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!out.size);
	args[1] = 0xf5;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!out.size);
}

static void malformed_enum(void) {
	const uint8_t stop[] = {0x82, 0x64, 'S', 't', 'o', 'p', 2};
	for (size_t i = 0; i + sizeof(stop) <= size; i++) {
		if (memcmp(image + i, stop, sizeof(stop))) continue;
		check_change(image + i + 6, 1);
		/* 宣言から定数2が消えるため、命令検査で拒否する。 */
		check_change(image + i + 6, 3);
		memcpy(image + i + 2, "Read", 4);
		Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootPolicy);
		Assert(!rules.query_count && !rules.count);
		memcpy(image + i, stop, sizeof(stop));
		return;
	}
	Assert(false);
}

static unsigned stop_checks, authorization_checks;

static bool stopped(uint64_t epoch) {
	return epoch == 7 && stop_checks++ < 2;
}

static bool permitted(const ipm_ea01_submit_t *request, uint64_t epoch) {
	return epoch == 7 && request->principal.id == 6 && request->principal.generation == 1 &&
	       request->authority.id == 44 && request->authority.generation == 1 &&
	       authorization_checks++ < 2;
}

static void repair_forbids_creation_and_removal(void) {
	const char *operations[] = {"::ipm::Ops::add", "::ipm::Ops::del"};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (size_t i = 0; i < 2; i++) {
		const uint8_t args[] = {0x82, 1, 7};
		const ipm_ea01_submit_t request = {
			.operation = {(const uint8_t *)operations[i], strlen(operations[i])},
			.version = 1, .arguments = {args, sizeof(args)}, .serial = 1,
			.principal = {6, 1}, .authority = {44, 1}};
		const ipm_logical_repair_t contract = {
			.rules = &rules, .operation = ipm_boot_lookup(&rules, &request),
			.targets = logical_bit(33), .closed = stopped, .authorize = permitted};
		ipm_effect_store_t store = {.current = initial};
		Assert(change(&store, operations[0], 32, 0, 7) == IpmPolicyPass);
		if (i) Assert(change(&store, operations[0], 33, 0, 7) == IpmPolicyPass);

		/* 同じ初期状態の通常操作が成功することも確かめる。 */
		ipm_effect_store_t ordinary;
		Assert(ipm_boot_snapshot(&store, &ordinary));
		Assert(ipm_boot_apply(&rules, &ordinary, &request, contract.targets) == IpmPolicyPass);

		store.repair = &contract;
		ipm_boot_quarantine(&store);
		stop_checks = authorization_checks = 0;
		Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
		Assert(stop_checks == 1 && authorization_checks == 1);
		Assert(store.version == 1 + i && !store.retired && !store.repair_serial);
		Assert(store.current.count == 2 + i);
	}
}

static void logical_repair(void) {
	const uint8_t name[] = "::ipm::Ops::set";
	uint8_t args[] = {0x82, 0, 1};
	ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)},
		.serial = 1, .principal = {6, 1}, .authority = {44, 1}};
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk) {
		Assert(false);
		return;
	}
	const ipm_logical_repair_t contract = {
		.rules = &rules, .operation = ipm_boot_lookup(&rules, &request),
		.targets = logical_bit(32) | logical_bit(33), .closed = stopped, .authorize = permitted};
	ipm_effect_store_t store = {.repair = &contract, .version = 1}, snapshot;
	const ipm_fact_t facts[] = {
		{.ref = {32, 1}, .kind = IpmLogical}, {.ref = {33, 1}, .kind = IpmLogical}};
	Assert(ipm_certify(&store.current, facts, 2, active));
	Assert(ipm_boot_check_resume(&rules, &store.current, &store.current) == IpmPolicyReject);
	Assert(ipm_boot_apply(&rules, &store, &request, contract.targets) == IpmPolicyReject);
	ipm_boot_close_effect(&store);
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	Assert(ipm_boot_snapshot(&store, &snapshot));
	ipm_boot_quarantine(&store);
	Assert(!ipm_boot_snapshot(&store, &snapshot));
	Assert(ipm_boot_repair(&store, 6, &request) == IpmPolicyReject);
	request.principal.id = 1;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	request.principal.id = 6;
	request.authority.generation++;
	stop_checks = authorization_checks = 0;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	request.authority.generation--;
	request.version++;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	request.version--;
	Assert(!store.repair_serial && store.version == 1);

	/* 最終確認時に停止証拠または認可が失われた場合は確定しない。 */
	stop_checks = 1;
	authorization_checks = 0;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	Assert(stop_checks == 3 && authorization_checks == 2);
	stop_checks = 0;
	authorization_checks = 1;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);

	Assert(stop_checks == 1 && authorization_checks == 3);
	Assert(!store.repair_serial && store.version == 1 && !store.current.facts[0].state);

	/* 資源制約、操作制約、先行する偽の後の評価障害を区別する。 */
	stop_checks = authorization_checks = 0;
	args[2] = 9;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	args[2] = 16;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	stop_checks = authorization_checks = 0;
	args[1] = 1;
	args[2] = 8;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyError);
	Assert(store.version == 1 && store.current.facts[1].state == 0 && !store.repair_serial);

	stop_checks = authorization_checks = 0;
	args[1] = 0;
	args[2] = 1;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyPass);
	Assert(store.version == 2 && store.current.facts[0].state == 1);
	Assert(!ipm_boot_snapshot(&store, &snapshot));
	Assert(ipm_boot_check_resume(&rules, &store.current, &store.current) == IpmPolicyReject);

	stop_checks = authorization_checks = 0;
	args[1] = 1;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyReject);
	request.serial++;
	Assert(ipm_boot_repair(&store, 7, &request) == IpmPolicyPass);
	Assert(store.version == 3 && store.current.facts[1].state == 1);
	Assert(ipm_boot_check_resume(&rules, &store.current, &store.current) == IpmPolicyPass);
	Assert(!ipm_boot_snapshot(&store, &snapshot) && ipm_boot_effect_stopped(&store));
}

int main(int argc, char **argv) {
	if (argc != 7 || !load(argv[1])) return 1;
	RunTest(registration);
	RunTest(malformed_constraints);
	RunTest(operation_constraints);
	RunTest(nested_report);
	RunTest(rejects_initial_state);
	if (!load(argv[2])) return 1;
	RunTest(resource_constraints);
	RunTest(shifted_instances);
	if (!load(argv[3])) return 1;
	RunTest(malformed_effects);
	RunTest(logical_effects);
	RunTest(repair_forbids_creation_and_removal);
	RunTest(deadline_after_effect_authorization);
	RunTest(interleaved_effects);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(parallel_effects);
#endif
	RunTest(atomic_effects);
	RunTest(malformed_relations);
	RunTest(edge_integrity);
	RunTest(relations);
	RunTest(distinct_relations);
	RunTest(relation_order);
	RunTest(malformed_reference_fields);
	RunTest(reference_fields);
	if (!load(argv[4])) return 1;
	RunTest(relation_limit);
	if (!load(argv[5])) return 1;
	RunTest(enum_query);
	RunTest(malformed_enum);
	if (!load(argv[6])) return 1;
	RunTest(logical_repair);
	return ipm_test_end();
}
