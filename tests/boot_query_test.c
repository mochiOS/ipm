/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/boot_query.h"
#include "memory.h"
#include "framework/test.h"

#include <string.h>

enum { Request = 15, Result = 16 };

static const ipm_boot_types_t types = {
	.records = {[Request] = {2, {Bool, U64}}, [Result] = {2, {PolicyResult, U64}}}};

static const uint8_t authorize[] = {
	0x82, Context, Request, 0x80, PolicyResult, 0x87,
	0x82, 2, 1, 0x83, 9, Request, 0, 0x82, 0x18, 0x31, 5,
	0x83, 1, PolicyResult, 0, 0x81, 0x18, 0x33,
	0x83, 1, PolicyResult, 1, 0x81, 0x18, 0x33};

static const uint8_t evaluate[] = {
	0x82, Context, Request, 0x80, Result, 0x85,
	0x83, 1, PolicyResult, 0, 0x82, 2, 1, 0x83, 9, Request, 1,
	0x82, 11, Result, 0x81, 0x18, 0x33};

static bool declare(ipm_boot_function_t *function, const uint8_t *data, size_t size) {
	ipm_cbor_reader_t reader = {data, size, 0};
	return ipm_boot_declare(&reader, function) && ipm_cbor_finish(&reader) == IpmCborOk;
}

static bool verified(ipm_boot_function_t functions[2], ipm_boot_code_t *pool) {
	pool->count = 0;
	return declare(functions, authorize, sizeof(authorize)) &&
	       declare(functions + 1, evaluate, sizeof(evaluate)) &&
	       ipm_boot_verify_typed(functions, 2, pool, &types);
}

static void rejects_incompatible_fields(void) {
	ipm_boot_code_t pool = {0};
	ipm_boot_function_t function;
	uint8_t changed[sizeof(evaluate)];
	const uint8_t bad[][2] = {
		{2, 17}, {4, Request}, {8, Bool}, {15, Result}, {16, 2}, {16, 0}, {19, Request}};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		memcpy(changed, evaluate, sizeof(changed));
		changed[bad[i][0]] = bad[i][1];
		Assert(!declare(&function, changed, sizeof(changed)) ||
		       !ipm_boot_verify_typed(&function, 1, &pool, &types));
		Assert(!pool.count);
	}
}

static void shares_instruction_budget(void) {
	ipm_boot_code_t pool;
	ipm_boot_function_t functions[2];
	if (!verified(functions, &pool)) {
		Assert(false);
		return;
	}
	const ipm_boot_value_t args = {{1, UINT64_MAX}, 2};
	ipm_observation_t view = {.remaining = 9};
	ipm_boot_value_t output = {{17}, 1};
	Assert(ipm_boot_call(functions[0].entry, &view, &args, NULL) == IpmPolicyPass);
	Assert(view.remaining == 4);
	Assert(ipm_boot_call(functions[1].entry, &view, &args, &output) == IpmPolicyLimit);
	Assert(!view.remaining && output.words[0] == 17);
}

static void rejects_invalid_record_graphs(void) {
	ipm_boot_code_t pool = {0};
	ipm_boot_function_t function;
	if (!declare(&function, authorize, sizeof(authorize))) {
		Assert(false);
		return;
	}

	ipm_boot_types_t graph = types;
	const uint8_t invalid[] = {Context, View, Transition, ApiStatus, PolicyResult, Request, Result, 17, 255};
	for (size_t i = 0; i < sizeof(invalid); i++) {
		graph.records[Request].fields[1] = invalid[i];
		Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
		Assert(!pool.count);
	}

	graph.records[Request].fields[1] = 17;
	graph.records[17] = (ipm_boot_record_t){1, {Request}};
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
	graph.records[17].count = MaxBootFields;
	memset(graph.records[17].fields, U64, MaxBootFields);
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
	graph.records[17].count--;
	Assert(ipm_boot_verify_typed(&function, 1, &pool, &graph));
}

static void record_call_and_copy_budget(void) {
	const ipm_boot_types_t graph = {.records = {
		[Request] = {3, {Bool, U64, I16}}, [Result] = {2, {PolicyResult, Request}}}};
	const uint8_t caller[] = {
		0x82, Context, Request, 0x80, Result, 0x85,
		0x83, 1, PolicyResult, 0, 0x82, 2, 1, 0x82, 0x18, 0x32, 1,
		0x82, 11, Result, 0x81, 0x18, 0x33};
	uint8_t helper[] = {
		0x81, Request, 0x80, Request, 0x84, 0x82, 2, 0,
		0x83, 1, U64, 9, 0x83, 10, Request, 1, 0x81, 0x18, 0x33};
	ipm_boot_code_t pool = {0};
	ipm_boot_function_t functions[2];
	if (!declare(functions, caller, sizeof(caller)) ||
	    !declare(functions + 1, helper, sizeof(helper)) ||
	    !ipm_boot_verify_typed(functions, 2, &pool, &graph)) {
		Assert(false);
		return;
	}

	/* 9命令のうち7命令が3語以上を転送する。残量不足なら呼び出し元に返さない。 */
	const ipm_boot_value_t args = {{1, UINT64_MAX, UINT64_MAX - 1}, 3};
	ipm_boot_value_t value = {0};
	ipm_observation_t view = {.remaining = 15};
	Assert(ipm_boot_call(functions[0].entry, &view, &args, &value) == IpmPolicyLimit);
	Assert(!view.remaining && !value.count);
	/* 残量を補っても失敗は消えない。新しい評価では先頭から実行できる。 */
	view.remaining = 16;
	Assert(ipm_boot_call(functions[0].entry, &view, &args, &value) == IpmPolicyLimit);
	Assert(view.remaining == 16 && !value.count);

	view = (ipm_observation_t){.remaining = 16};
	Assert(ipm_boot_call(functions[0].entry, &view, &args, &value) == IpmPolicyPass);
	Assert(!view.remaining && value.count == 3);
	Assert(value.words[0] == 1 && value.words[1] == 9 && value.words[2] == UINT64_MAX - 1);

	helper[15] = 2;
	pool.count = 0;
	Assert(!ipm_boot_verify_typed(functions, 2, &pool, &graph));
	Assert(!pool.count);
}

static void indexed_values(void) {
	enum { Pair = 17, List = 18 };
	ipm_boot_types_t graph = {
		.records = {
			[Request] = {2, {List, U64}}, [Result] = {2, {PolicyResult, Pair}},
			[Pair] = {2, {Bool, U64}}, [List] = {2, {Pair, Pair}}},
		.is_array = {[List] = true}};

	/* 指定要素を置換し、配列から同じ位置の構造体を取り出す。 */
	uint8_t code[] = {
		0x82, Context, Request, 0x80, Result, 0x8e,
		0x83, 1, PolicyResult, 0,
		0x82, 2, 1, 0x83, 9, Request, 0,
		0x82, 2, 1, 0x83, 9, Request, 1,
		0x83, 1, Bool, 0xf5, 0x83, 1, U64, 9, 0x82, 11, Pair,
		0x82, 13, List, 0x82, 2, 1, 0x83, 9, Request, 1, 0x82, 12, List,
		0x82, 11, Result, 0x81, 0x18, 0x33};
	ipm_boot_code_t pool = {0};
	ipm_boot_function_t function;
	if (!declare(&function, code, sizeof(code)) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &graph)) {
		Assert(false);
		return;
	}

	ipm_boot_value_t args = {{0, 1, 0, 2, 0}, 5};
	ipm_boot_value_t value = {0};
	ipm_observation_t view = {.remaining = 1000};
	for (unsigned i = 0; i < 2; i++) {
		args.words[4] = i;
		Assert(ipm_boot_call(function.entry, &view, &args, &value) == IpmPolicyPass);
		Assert(value.count == 2 && value.words[0] == 1 && value.words[1] == 9);
		Assert(args.words[2 * i] == 0 && args.words[2 * i + 1] == i + 1);
	}
	args.words[4] = 2;
	Assert(ipm_boot_call(function.entry, &view, &args, &value) == IpmPolicyError);
	Assert(!value.count && view.fault);
	view = (ipm_observation_t){.remaining = 1000};
	args.words[4] = UINT64_MAX;
	Assert(ipm_boot_call(function.entry, &view, &args, &value) == IpmPolicyError);
	Assert(!value.count && view.fault);

	graph.is_array[List] = false;
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
}

static void build_array(void) {
	enum { List = 17 };
	ipm_boot_types_t graph = types;
	graph.records[List] = (ipm_boot_record_t){2, {U64, U64}};
	graph.is_array[List] = true;

	uint8_t code[] = {
		0x82, Context, Request, 0x80, Result, 0x88,
		0x83, 1, PolicyResult, 0, 0x83, 1, U64, 3, 0x83, 1, U64, 5,
		0x82, 14, List, 0x83, 1, U64, 1, 0x82, 12, List,
		0x82, 11, Result, 0x81, 0x18, 0x33};
	ipm_boot_code_t pool = {0};
	ipm_boot_function_t function;
	if (!declare(&function, code, sizeof(code)) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &graph)) {
		Assert(false);
		return;
	}

	ipm_boot_value_t args = {{1, 0}, 2};
	ipm_boot_value_t value = {0};
	ipm_observation_t view = {.remaining = 100};
	Assert(ipm_boot_call(function.entry, &view, &args, &value) == IpmPolicyPass);
	Assert(value.count == 1 && value.words[0] == 5);

	/* 命令の形式は保ったまま、構築命令と添字型を個別に取り違える。 */
	Assert(code[19] == 14 && code[23] == U64);
	code[19] = 11;
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
	code[19] = 14;
	code[23] = U32;
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));

	code[23] = U64;
	code[24] = 2;
	if (!ipm_boot_verify_typed(&function, 1, &pool, &graph)) {
		Assert(false);
		return;
	}
	Assert(ipm_boot_call(function.entry, &view, &args, &value) == IpmPolicyError);
}

static void rejects_oversized_frames(void) {
	ipm_boot_types_t graph = types;
	graph.records[Request].count = MaxBootFields;
	memset(graph.records[Request].fields, U64, MaxBootFields);

	/* 個々の値が上限内でも、全ローカルや評価スタックが収まらなければ拒否する。 */
	const uint8_t locals[] = {
		0x82, Context, Request, 0x87, Request, Request, Request, Request, Request, Request, Request,
		PolicyResult, 0x82, 0x83, 1, PolicyResult, 0, 0x81, 0x18, 0x33};
	const uint8_t stack[] = {
		0x82, Context, Request, 0x80, PolicyResult, 0x94,
		0x82, 2, 1, 0x81, 8, 0x81, 8, 0x81, 8, 0x81, 8, 0x81, 8, 0x81, 8, 0x81, 8, 0x81, 8,
		0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7,
		0x83, 1, PolicyResult, 0, 0x81, 0x18, 0x33};
	ipm_boot_code_t pool = {0};
	ipm_boot_function_t function;
	Assert(declare(&function, locals, sizeof(locals)));
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
	Assert(declare(&function, stack, sizeof(stack)));
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &graph));
	graph.records[Request].count = 56;
	Assert(ipm_boot_verify_typed(&function, 1, &pool, &graph));
}

static bool active(ipm_observation_t *view, const ipm_fact_t *fact) {
	(void)view;
	return fact->state == 1;
}

static void verify_ledger_disclosure(ipm_boot_rules_t *rules, ipm_ea01_submit_t request) {
	ipm_memory_backing_t entry = {{1, 1}, 4096, 4096};
	ipm_memory_registration_t record = {.initial = {entry}, .initial_count = 1};
	ipm_memory_policy_t policy = {
		.rules = rules, .registry = rules->initial, .registration = &record, .backings = &entry, .backing_count = 1};
	const ipm_certificates_t *state = &policy.registry;
	ipm_query_value_t out = {0};
	rules->queries[0].reads = BootLedgerDependency;

	Assert(ipm_boot_query_read(rules, state, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!ipm_boot_query_permits(rules, state, &request));
	Assert(ipm_boot_system_query(&policy, state, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 9 && ipm_boot_system_query_current(&policy, &request));
	Assert(ipm_boot_system_query(&policy, state, &request, NULL) == IpmEa01ReasonNone);

	/* 生成後、送出前に実体だけが変わった場合は、同じ版でも返却できない。 */
	entry.base++;
	Assert(!ipm_boot_system_query_current(&policy, &request));
	Assert(ipm_boot_system_query(&policy, state, &request, NULL) == IpmEa01ReasonInvalid);
	entry = record.initial[0];
	record.changed = true;
	Assert(!ipm_boot_system_query_current(&policy, &request));
	Assert(ipm_boot_system_query(&policy, state, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!out.size && !out.budget.bytes && !out.budget.deliveries);
	record.changed = false;
	policy.quarantined = true;
	Assert(ipm_boot_system_query(&policy, state, &request, NULL) == IpmEa01ReasonInvalid);
	policy.quarantined = false;
	request.delegated = true;
	Assert(!ipm_boot_system_query_current(&policy, &request));
	Assert(ipm_boot_system_query(&policy, state, &request, &out) == IpmEa01ReasonInvalid);
	rules->queries[0].reads = 0;
}

static void signed_contract_boundaries(void) {
	ipm_boot_rules_t rules = {0};
	ipm_boot_function_t functions[2];
	if (!verified(functions, &rules.code)) {
		Assert(false);
		return;
	}

	const ipm_fact_t fact = {.ref = {1, 1}, .kind = 1, .state = 1};
	Assert(ipm_certify(&rules.initial, &fact, 1, active));
	const uint8_t invariant[] = {0x80, PolicyResult, 0x82, 0x83, 1, PolicyResult, 0, 0x81, 0x18, 0x33};
	ipm_cbor_reader_t reader = {invariant, sizeof(invariant), 0};
	rules.rules[0] = ipm_boot_verify(&reader, &rules.code);
	Assert(rules.rules[0] && ipm_boot_evaluate(rules.rules[0], 2, &rules.initial) == IpmPolicyPass);
	rules.count = 1;
	rules.query_count = 1;
	memcpy(rules.records, types.records, sizeof(types.records));
	const uint8_t name[] = "::ipm::Queries::value";
	rules.queries[0] = (ipm_boot_query_t){
		.name = {name, sizeof(name) - 1}, .request = Request, .modes = BootSelf,
		.authorize = functions[0].entry, .evaluate = functions[1].entry, .output = U64, .deliveries = 1, .bytes = 9};

	uint8_t args[] = {0x82, 0xf5, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255};
	ipm_ea01_submit_t request = {
		.operation = rules.queries[0].name, .arguments = {args, sizeof(args)}, .version = 1};
	ipm_query_value_t out = {0};
	Assert(ipm_boot_query_read(&rules, &rules.initial, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 9 && memcmp(out.bytes, args + 2, 9) == 0);
	verify_ledger_disclosure(&rules, request);
	rules.queries[0].bytes = 8;
	Assert(ipm_boot_query_read(&rules, &rules.initial, &request, &out) == IpmEa01ReasonEvaluationLimit);
	Assert(!out.size);
	args[1] = 0xf4;
	Assert(ipm_boot_query_read(&rules, &rules.initial, &request, &out) == IpmEa01ReasonDenied);
	Assert(!out.size && !ipm_boot_query_permits(&rules, &rules.initial, &request));
	args[1] = 1;
	Assert(ipm_boot_query_read(&rules, &rules.initial, &request, &out) == IpmEa01ReasonInvalid);
	args[1] = 0xf5;
	request.version++;
	Assert(!ipm_boot_query_permits(&rules, &rules.initial, &request));
	request.version--;
	ipm_invalidate(&rules.initial);
	Assert(!ipm_boot_query_permits(&rules, &rules.initial, &request));
}

int main(void) {
	RunTest(rejects_incompatible_fields);
	RunTest(shares_instruction_budget);
	RunTest(rejects_invalid_record_graphs);
	RunTest(record_call_and_copy_budget);
	RunTest(indexed_values);
	RunTest(build_array);
	RunTest(rejects_oversized_frames);
	RunTest(signed_contract_boundaries);
	return ipm_test_end();
}
