/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifdef IPM_TEST_CONCURRENCY
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#endif

#include "boot_seal_fixture.h"
#include "boot_pair_fixture.h"
#include "../src/boot_query.h"
#include "../src/boot_link.h"
#include "../src/clock_page.h"
#include "../src/effect_gate.h"
#include "../src/wire_write.h"
#include "abi/frame.h"
#include "ea01.h"
#include "boot_modules.h"
#include "memory.h"
#include "framework/test.h"

#include <stdio.h>
#include <string.h>

static const uint8_t catalog[] = {0x81, 0x84, 0x65, ':', ':', 'i', 'p', 'm', 0x83, 1, 0, 0, 0x58, 32};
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

static void check_change(uint8_t *field, uint8_t value, ipm_boot_result_t expected) {
	const uint8_t saved = *field;
	*field = value;
	const ipm_boot_result_t result = ipm_check_boot_modules(image, size, &initial, &rules);
	Assert(result == expected);
	Assert(!rules.query_count && !rules.count);
	*field = saved;
}

/* 関数名と命令境界を確認し、指定した入口で BEFORE だけを AFTER に変える。 */
static uint8_t *before_operand(ipm_cbor_reader_t reader) {
	const uint8_t before[] = {0x83, 0x18, 0x34, 3, 0x80};
	uint64_t count;
	if (ipm_cbor_read_array(&reader, &count) != IpmCborOk) return NULL;
	for (size_t i = 0; i < count; i++) {
		const size_t start = reader.offset;
		if (ipm_cbor_skip_value(&reader) != IpmCborOk) return NULL;
		if (reader.offset - start == sizeof(before) && !memcmp(reader.buf + start, before, sizeof(before)))
			return image + (reader.buf - image) + start + 3;
	}
	return NULL;
}

static bool function_body(const char *name, ipm_cbor_reader_t *body) {
	ipm_boot_set_t set;
	if (ipm_link_boot_modules(image, size, &set) != IpmBootOk || set.count != 1) return false;
	ipm_cbor_reader_t reader = set.modules[0].definitions;
	uint64_t count;
	if (ipm_cbor_skip_value(&reader) != IpmCborOk ||
	    ipm_cbor_read_array(&reader, &count) != IpmCborOk) return false;
	for (size_t i = 0; i < count; i++) {
		ipm_cbor_span_t label;
		uint64_t fields;
		if (ipm_cbor_read_array(&reader, &fields) != IpmCborOk || fields != 5 ||
		    ipm_cbor_read_text(&reader, &label) != IpmCborOk) return false;
		if (ipm_cbor_skip_value(&reader) != IpmCborOk) return false;
		if (label.len == strlen(name) && !memcmp(label.data, name, label.len)) {
			*body = reader;
			return true;
		}
		for (size_t field = 0; field < 3; field++)
			if (ipm_cbor_skip_value(&reader) != IpmCborOk) return false;
	}
	return false;
}

static uint8_t *candidate_operand(const char *name) {
	ipm_cbor_reader_t body;
	if (!function_body(name, &body) || ipm_cbor_skip_value(&body) != IpmCborOk ||
	    ipm_cbor_skip_value(&body) != IpmCborOk) return NULL;
	return before_operand(body);
}

static void check_premature_candidate(const char *name) {
	uint8_t *operand = candidate_operand(name);
	Assert(operand != NULL);
	if (!operand) return;
	check_change(operand, 4, IpmBootRole);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void query_candidate(void) {
	check_premature_candidate("ea_ipm_Queries_count_query");
	check_premature_candidate("ea_ipm_Queries_within_constraint");
}

static void effect_candidate(void) {
	check_premature_candidate("ea_ipm_Ops_set_authorize");
	check_premature_candidate("ea_ipm_Ops_set_transition");
}

/* 関数の型と命令列を保ったまま、生成された役割名だけを変える。 */
static void check_role_name(const char *name) {
	const size_t length = strlen(name);
	for (size_t offset = 0; offset + length <= size; offset++) {
		if (memcmp(image + offset, name, length)) continue;
		check_change(image + offset + length - 1, 'z', IpmBootRole);
		return;
	}
	Assert(false);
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
	check_change(fields, 0xf6, IpmBootFormat);
	check_change(fields, 2, IpmBootVersion);
	check_change(fields + 1, 2, IpmBootRole);
	check_change(fields + 2, 15, IpmBootType);
	check_change(fields + 3, Bool, IpmBootType);
	check_change(fields + 4, 0, IpmBootRole);
	check_change(fields + 4, 4, IpmBootRole);
	check_change(fields + 5, 1, IpmBootRole);
	/* limit の認可関数は count と同じ引数型・戻り値型を持つ。 */
	check_change(fields + 5, 2, IpmBootRole);
	check_role_name("ea_ipm_Queries_count_authorize");
	check_role_name("ea_ipm_Queries_count_query");
	check_role_name("ea_ipm_Queries_valid_invariant");
	check_change(fields + 6, 3, IpmBootType);
	check_change(fields + 12, 0, IpmBootLimit);
	check_change(fields + 13, 0, IpmBootLimit);

	/* 照会と不変条件は同じインターフェースの名前空間に属する。 */
	uint8_t *name = image + size - 64 - 4 - 5;
	Assert(!memcmp(name, "valid", 5));
	memcpy(name, "limit", 5);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootRole);
	Assert(!rules.query_count && !rules.count);
	memcpy(name, "valid", 5);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void check_module_copy(uint8_t *copy, size_t length, ipm_boot_result_t expected) {
	const size_t header = sizeof(catalog) + 32 + 34;
	const uint64_t payload = length - header - 128 - 64;
	for (unsigned i = 0; i < 8; i++)
		copy[header + 16 + i] = (uint8_t)(payload >> (8 * i));

	Assert(ipm_check_boot_modules(copy, length, &initial, &rules) == expected);
	if (expected != IpmBootOk)
		Assert(!rules.count && !rules.query_count && !rules.code.count);
}

/* 最初の制約だけを表から除く。読み取りを行う関数本体は残す。 */
static void check_unbound_constraint(size_t table, size_t second) {
	uint8_t copy[sizeof(image)];
	memcpy(copy, image, table);
	copy[table] = 0x83;
	memcpy(copy + table + 1, image + second, size - second);
	check_module_copy(copy, table + 1 + (size - second), IpmBootAccess);
}

/* within::capacity と within_capacity は同じ C 関数名に変換される。 */
static void check_constraint_collision(size_t table, size_t second, size_t third) {
	static const char original[] = "::ipm::Queries::within_capacity";
	static const char alternate[] = "::ipm::Queries::within::capacity";
	const size_t fields = second + 3 + sizeof(original) - 1;
	const size_t extra = third - second + 1;
	uint8_t copy[sizeof(image)];
	if (fields > third || extra > sizeof(copy) - size ||
	    memcmp(image + second + 3, original, sizeof(original) - 1)) {
		Assert(false);
		return;
	}

	memcpy(copy, image, second + 3);
	copy[second + 2] = sizeof(alternate) - 1;
	memcpy(copy + second + 3, alternate, sizeof(alternate) - 1);
	memcpy(copy + fields + 1, image + fields, size - fields);
	check_module_copy(copy, size + 1, IpmBootOk);

	/* どちらも単独では有効。同じ関数を再度指定したときだけ拒否する。 */
	copy[table] = 0x85;
	memcpy(copy + second + extra, image + second, size - second);
	check_module_copy(copy, size + extra, IpmBootRole);
}

static void check_constraint_entries(size_t table) {
	ipm_cbor_reader_t reader = {.buf = image, .len = size, .offset = table};
	uint64_t count;
	if (ipm_cbor_read_array(&reader, &count) != IpmCborOk || count != 4 ||
	    ipm_cbor_skip_value(&reader) != IpmCborOk) {
		Assert(false);
		return;
	}
	const size_t second = reader.offset;
	if (ipm_cbor_skip_value(&reader) != IpmCborOk) {
		Assert(false);
		return;
	}
	check_unbound_constraint(table, second);
	check_constraint_collision(table, second, reader.offset);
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
	const size_t table = (last.data - image) + last.len + 14;
	uint8_t *start = image + table + 3;
	if (memcmp(start, name, sizeof(name) - 1)) {
		Assert(false);
		return;
	}
	uint8_t *kind = start + sizeof(name) - 1;
	Assert(kind[0] == 1 && kind[1] == 0x75 && kind[23] == 8);
	check_change(kind, 0, IpmBootRole);
	check_change(kind + 2, 'x', IpmBootRole);
	check_change(kind + 23, 4, IpmBootRole);
	check_change(kind + 23, 1, IpmBootRole);
	check_change(kind + 23, 7, IpmBootRole);
	check_change(kind + 23, 11, IpmBootRole);

	/* 同じ型の zone に付け替えた場合と、宣言自体を外した場合を区別する。 */
	check_change(kind + 23, 10, IpmBootRole);
	check_constraint_entries(table);
	check_change(kind + 25, U64, IpmBootAccess);
	check_role_name("ea_ipm_Queries_within_constraint");

	uint8_t *resource = kind + 26 + 3 + sizeof("::ipm::Queries::within_capacity") - 1;
	Assert(resource[0] == 0 && resource[1] == 0x71 && resource[19] == 7);
	check_change(resource, 1, IpmBootRole);
	check_change(resource + 2, 'x', IpmBootRole);
	check_change(resource + 19, 8, IpmBootRole);
	check_change(resource + 21, U64, IpmBootAccess);

	/* 同名の照会を制約として再宣言できない。 */
	memcpy(start + sizeof(name) - 7, "report", 6);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootRole);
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

static void check_empty_registration(void) {
	Assert(!rules.count && !rules.query_count && !rules.resource_count && !rules.code.count);
	Assert(!rules.initial.rule && !rules.initial.count);
	Assert(!rules.rules[0] && !rules.queries[0].name.data);
	Assert(!rules.repair_targets && !rules.repair_index);
}

/* EA-T32。認証後のモジュールで引数宣言を残し、末尾の関数だけを入れ替える。 */
static void check_function_body(const uint8_t *replacement, size_t length, ipm_boot_result_t expected) {
	ipm_cbor_reader_t body;
	if (!function_body("ea_ipm_Queries_zone_constraint", &body)) {
		Assert(false);
		return;
	}
	const size_t start = (size_t)(body.buf - image) + body.offset;
	for (size_t field = 0; field < 3; field++) {
		if (ipm_cbor_skip_value(&body) != IpmCborOk) {
			Assert(false);
			return;
		}
	}
	const size_t end = (size_t)(body.buf - image) + body.offset;
	uint8_t copy[sizeof(image)];
	if (end > size || length > sizeof(copy) - (size - (end - start))) {
		Assert(false);
		return;
	}

	memcpy(copy, image, start);
	memcpy(copy + start, replacement, length);
	memcpy(copy + start + length, image + end, size - end);
	check_module_copy(copy, start + length + size - end, expected);
	if (expected != IpmBootOk) check_empty_registration();
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void rejects_invalid_function_body(void) {
	/* 同じ入口で正しい命令を受理できることを先に確認する。 */
	uint8_t jump[] = {0x80, PolicyResult, 0x83, 0x82, 0x18, 0x30, 1,
			  0x83, 1, PolicyResult, 0, 0x81, 0x18, 0x33};
	check_function_body(jump, sizeof(jump), IpmBootOk);
	jump[5] = 0x2f; /* 未定義の命令 */
	check_function_body(jump, sizeof(jump), IpmBootBytecode);
	jump[5] = 0x30;
	jump[6] = 3; /* 関数末尾の次 */
	check_function_body(jump, sizeof(jump), IpmBootBytecode);

	/* RETURN の後ろにある正しい NOP も未到達として拒否する。 */
	const uint8_t hidden[] = {0x80, PolicyResult, 0x83, 0x83, 1, PolicyResult, 0,
				  0x81, 0x18, 0x33, 0x81, 0};
	check_function_body(hidden, sizeof(hidden), IpmBootBytecode);

	/* 合流後に値を捨てても、両経路のスタック型は一致する必要がある。 */
	uint8_t merge[] = {0x80, PolicyResult, 0x88, 0x83, 1, Bool, 0xf5, 0x82, 0x18, 0x31, 4,
			   0x83, 1, PolicyResult, 0, 0x82, 0x18, 0x30, 5, 0x83, 1, PolicyResult, 0,
			   0x81, 7, 0x83, 1, PolicyResult, 0, 0x81, 0x18, 0x33};
	check_function_body(merge, sizeof(merge), IpmBootOk);
	merge[21] = ApiStatus;
	check_function_body(merge, sizeof(merge), IpmBootBytecode);

	/* 引数は2つ。片方の経路だけでローカル2に代入しても GET は許可しない。 */
	uint8_t local[] = {0x81, PolicyResult, PolicyResult, 0x86, 0x83, 1, Bool, 0xf5,
			   0x82, 0x18, 0x31, 2, 0x83, 1, PolicyResult, 0, 0x82, 3, 2,
			   0x82, 2, 2, 0x81, 0x18, 0x33};
	check_function_body(local, sizeof(local), IpmBootOk);
	local[11] = 4;
	check_function_body(local, sizeof(local), IpmBootBytecode);
}

static void rejects_partial_registration(void) {
	/* 同じ登録領域を再利用しても、以前の宣言と検査途中の命令を残さない。 */
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.count && rules.query_count && rules.code.count && rules.initial.rule);
	const uint8_t saved = image[sizeof(catalog)];
	image[sizeof(catalog)] ^= 1;
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootDependency);
	image[sizeof(catalog)] = saved;
	check_empty_registration();

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(ipm_check_boot_modules(image, size - 1, &initial, &rules) == IpmBootFormat);
	check_empty_registration();

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	ipm_certificates_t empty = {0};
	Assert(ipm_certify(&empty, NULL, 0, active));
	Assert(ipm_check_boot_modules(image, size, &empty, &rules) == IpmBootInitialState);
	check_empty_registration();
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void rejects_initial_state(void) {
	ipm_certificates_t empty = {0};
	Assert(ipm_certify(&empty, NULL, 0, active));
	Assert(ipm_check_boot_modules(image, size, &empty, &rules) == IpmBootInitialState);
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

/* 関係のないモジュールでも、起動時と変更・修復時で同じ構造を要求する。 */
static void check_unregistered_fact(const ipm_certificates_t *before, ipm_fact_t extra) {
	ipm_certificates_t candidate = *before;
	candidate.facts[candidate.count++] = extra;
	Assert(ipm_check_boot_modules(image, size, &candidate, &rules) == IpmBootInitialState);
	Assert(!rules.count && !rules.query_count);
	Assert(ipm_check_boot_modules(image, size, before, &rules) == IpmBootOk);
	Assert(!rules.relations && !rules.automatic);

	Assert(ipm_boot_check_candidate(&rules, before, &candidate) == IpmPolicyReject);
	Assert(ipm_boot_check_candidate(&rules, &candidate, &candidate) == IpmPolicyReject);
	Assert(ipm_boot_check_repair(&rules, before, &candidate) == IpmPolicyReject);
	Assert(ipm_boot_check_resume(&rules, before, &candidate) == IpmPolicyReject);
}

static void relation_free_state(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {2, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {32, 1}, .kind = IpmLogical, .state = 7},
		{.ref = {33, 1}, .kind = IpmLogical, .state = 8}};
	ipm_certificates_t before = {0};
	Assert(ipm_certify(&before, facts, 4, active));
	Assert(ipm_check_boot_modules(image, size, &before, &rules) == IpmBootOk);
	Assert(ipm_boot_check_candidate(&rules, &before, &before) == IpmPolicyPass);

	check_unregistered_fact(&before, (ipm_fact_t){
		.ref = {96, 1}, .kind = IpmEdge, .links = {{32, 1}, {33, 1}}});
	check_unregistered_fact(&before, (ipm_fact_t){
		.ref = {34, 1}, .kind = IpmProjection, .links = {{32, 1}}});
	check_unregistered_fact(&before, (ipm_fact_t){.ref = {96, 1}, .kind = IpmLogical});
	check_unregistered_fact(&before, (ipm_fact_t){.ref = {34, 2}, .kind = IpmLogical});
	check_unregistered_fact(&before, (ipm_fact_t){.ref = {34, 1}, .kind = IpmLogical, .retiring = true});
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
void interrupt_repair_review(ipm_effect_store_t *store);
void check_parallel_effects(const ipm_boot_rules_t *, const ipm_certificates_t *, bool);

static void parallel_effects(void) {
	check_parallel_effects(&rules, &initial, false);
}

static void parallel_retirement(void) {
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(batch(&store, "::ipm::Ops::gen", logical_bit(32) | logical_bit(33), 0, 7) == IpmPolicyPass);
	check_parallel_effects(&rules, &store.current, true);
}
#endif

static void deadline_after_effect_authorization(void) {
	const uint8_t name[] = "::ipm::Ops::add";
	const uint8_t args[] = {0x82, 0, 7};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)}};

	for (unsigned i = 0; i < 5; i++) {
		ipm_clock_page_t page = {
			.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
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
	    rules.query_count != 16 || !rules.queries[0].effect) {
		Assert(false);
		return;
	}

	const ipm_cbor_span_t name = rules.queries[0].name;
	uint8_t *fields = image + (name.data - image) + name.len;
	/* 汎用参照を含む型表で Logical は24。型番号の符号化は2バイトになる。 */
	const uint8_t layout[] = {1, 0, 0x18, 27, 0xf6, 1, 0, 1, 0x80, 0x81, 0x18, 24, 0xf6, 0x82, 0, 0};
	Assert(!memcmp(fields, layout, sizeof(layout)));
	check_change(fields + 1, 1, IpmBootType);
	check_change(fields + 4, U64, IpmBootType);
	check_change(fields + 5, 0, IpmBootRole);
	check_change(fields + 5, 4, IpmBootRole);
	check_change(fields + 6, 1, IpmBootRole);
	check_change(fields + 7, 0, IpmBootRole);
	check_role_name("ea_ipm_Ops_add_transition");
	check_change(fields + 11, 25, IpmBootAccess);
	check_change(fields + 11, 28, IpmBootAccess);
	check_change(fields + 14, 1, IpmBootFormat);
	check_change(fields + 15, 1, IpmBootFormat);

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
	Assert(change(&store, set, 32, 1, 5) == IpmPolicyReject);
	Assert(change(&store, del, 32, 0, 0) == IpmPolicyReject);
	Assert(store.version == 2 && store.current.count == 3 && !store.retired);
	Assert(store.current.facts[1].state == 7 && store.current.facts[2].state == 8);

	Assert(change(&store, set, 32, 0, 10) == IpmPolicyPass);
	Assert(change(&store, del, 33, 1, 0) == IpmPolicyPass);
	Assert(change(&store, add, 33, 0, 1) == IpmPolicyReject);
	Assert(store.version == 4 && store.current.count == 2 && store.retired == 2);
	Assert(store.current.facts[1].state == 10);
	Assert(change(&store, "::ipm::Ops::get", 32, 0, 0) == IpmPolicyInvalid);

	/* 最終版まで確定できるが、次の版を要求した後は照会にも使えない。 */
	store.version = UINT64_MAX - 1;
	Assert(change(&store, set, 32, 0, 3) == IpmPolicyPass);
	Assert(store.version == UINT64_MAX && ipm_boot_query_current(&store, UINT64_MAX));
	Assert(change(&store, set, 32, 0, 10) == IpmPolicyLimit);
	Assert(store.version == UINT64_MAX && store.current.facts[1].state == 3);
	Assert(ipm_boot_effect_stopped(&store));
	Assert(!ipm_boot_query_current(&store, UINT64_MAX));

	ipm_effect_store_t snapshot;
	Assert(!ipm_boot_snapshot(&store, &snapshot));
	const uint64_t closed = store.access;
	ipm_boot_close_effect(&store);
	ipm_boot_quarantine(&store);
	Assert(store.access == closed && ipm_boot_effect_stopped(&store));
	Assert(change(&store, set, 32, 0, 10) != IpmPolicyPass);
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
	uint8_t *tie = descriptor_after("::ipm::Ops::tie", 15);
	if (!edge || !ref || !tie) {
		Assert(false);
		return;
	}

	Assert(edge[1] == 7 && edge[50] == 1 && edge[51] == 0xf5 && ref[14] == 2);
	Assert(tie[11] == 0x18 && tie[12] == 24 && tie[14] == 18);
	check_change(edge + 1, 6, IpmBootType);
	check_change(edge + 34, 'X', IpmBootType);
	check_change(edge + 49, 'X', IpmBootType);
	check_change(edge + 50, 2, IpmBootType);
	check_change(edge + 51, 1, IpmBootType);
	check_change(ref + 14, 0, IpmBootType);
	check_change(tie + 12, 25, IpmBootAccess);
	check_change(tie + 12, 28, IpmBootAccess);
	check_change(tie + 14, 19, IpmBootAccess);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void reversed_endpoint_signature(void) {
	uint8_t *link = descriptor_after("::ipm::WatchLink", 50);
	const uint8_t original[] = "\x6e::ipm::Logical\x6c::ipm::Watch";
	const uint8_t reversed[] = "\x6c::ipm::Watch\x6e::ipm::Logical";
	if (!link || memcmp(link + 20, original, sizeof(original) - 1)) {
		Assert(false);
		return;
	}

	/* 両方とも有効な型でも、命令側の引数順が宣言と違えば登録できない。 */
	memcpy(link + 20, reversed, sizeof(reversed) - 1);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootBytecode);
	Assert(!rules.query_count && !rules.count);
	memcpy(link + 20, original, sizeof(original) - 1);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

static void thread_integrity(void) {
	static const ipm_boot_rules_t schema = {.relations = 1u << IpmEdge};
	ipm_certificates_t graph = {.count = 2, .rule = active};
	graph.facts[0] = (ipm_fact_t){.ref = {13, 1}, .kind = IpmPrincipal, .state = IpmActive};
	ipm_fact_t *thread = &graph.facts[1];
	*thread = (ipm_fact_t){.ref = {InitialThread, 7}, .kind = IpmExecutionContext,
			       .state = ThreadRunning, .links = {{13, 1}, {15, 1}, {18, 1}}};
	Assert(ipm_boot_graph(&graph, &schema));
	thread->state = ThreadSuspended;
	Assert(ipm_boot_graph(&graph, &schema));
	thread->state = 0;
	Assert(!ipm_boot_graph(&graph, &schema));

	thread->state = ThreadStopped;
	graph.facts[0].state = IpmRetiring;
	Assert(ipm_boot_graph(&graph, &schema));
	thread->ref.generation = 0;
	Assert(!ipm_boot_graph(&graph, &schema));
	thread->ref.generation = 7;
	for (size_t i = 0; i < 3; i++) {
		thread->links[i].generation = 0;
		Assert(!ipm_boot_graph(&graph, &schema));
		thread->links[i].generation = 1;
	}
}

static void edge_integrity(void) {
	ipm_certificates_t graph = {.count = 4, .rule = active};
	graph.facts[0] = (ipm_fact_t){.ref = {32, 1}, .kind = IpmLogical};
	graph.facts[1] = (ipm_fact_t){.ref = {33, 1}, .kind = IpmLogical};
	graph.facts[2] = (ipm_fact_t){.ref = {96, 1}, .kind = IpmEdge, .links = {{32, 1}, {33, 1}}};
	graph.facts[3] = (ipm_fact_t){.ref = {97, 1}, .kind = IpmEdge, .links = {{33, 1}, {32, 1}}};
	static ipm_boot_rules_t schema = {.relations = 1u << IpmEdge,
					  .endpoints = {{IpmLogical, IpmLogical}}};
	Assert(ipm_boot_graph(&graph, &schema));
	schema.strong = 1u << IpmEdge;
	Assert(!ipm_boot_graph(&graph, &schema));
	graph.count--;
	Assert(ipm_boot_graph(&graph, &schema));
	graph.facts[2].links[0].generation++;
	Assert(!ipm_boot_graph(&graph, &schema));
	graph.facts[2].links[0].generation--;
	graph.facts[1].kind = IpmCapability;
	Assert(!ipm_boot_graph(&graph, &schema));
}

static void remote_setting_constraint(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t both = logical_bit(32) | logical_bit(95);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.resource_count == 3);
	Assert(batch(&store, "::ipm::Ops::duo", both, 0, 14) == IpmPolicyPass);

	/* 設定32が禁止値なら、95だけに関係を作る要求も拒否する。 */
	Assert(change(&store, "::ipm::Ops::aud", 95, 1, 1) == IpmPolicyReject);
	Assert(store.version == 1 && !store.issued);
	Assert(change(&store, "::ipm::Ops::set", 32, 0, 7) == IpmPolicyPass);
	Assert(change(&store, "::ipm::Ops::aud", 95, 1, 1) == IpmPolicyPass);
	const ipm_certificates_t before = store.current;
	const ipm_fact_t *edge = &before.facts[3];
	Assert(edge->kind == IpmEdge + 1 && edge->links[0].id == 95 && edge->links[1].id == 95);

	/* 今度は関係に触れず、設定だけを元に戻そうとする。 */
	Assert(change(&store, "::ipm::Ops::set", 32, 0, 14) == IpmPolicyReject);
	Assert(store.version == 3 && store.issued == 1 && ipm_same_projection(&before, &store.current));
	ipm_certificates_t candidate = before;
	candidate.facts[1].state = 14;
	Assert(ipm_boot_recheck(&rules, &candidate) == IpmPolicyPass);
	Assert(ipm_boot_check_candidate(&rules, &before, &candidate) == IpmPolicyReject);
	Assert(ipm_boot_check_repair(&rules, &before, &candidate) == IpmPolicyReject);
	Assert(ipm_boot_check_resume(&rules, &before, &candidate) == IpmPolicyReject);
}

static void endpoint_constraint(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t both = logical_bit(32) | logical_bit(95);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.resource_count == 3);
	Assert(batch(&store, "::ipm::Ops::duo", both, 0, 7) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::tie", both, 1, 0) == IpmPolicyPass);

	/* set の書き込み先は端点だけ。関係の定義元に属する制約も適用する。 */
	const ipm_certificates_t before = store.current;
	Assert(change(&store, "::ipm::Ops::set", 32, 0, 14) == IpmPolicyReject);
	Assert(store.version == 2 && ipm_same_projection(&before, &store.current));

	ipm_certificates_t target = before;
	Assert(target.facts[1].ref.id == 32);
	target.facts[1].state = 14;
	Assert(ipm_boot_recheck(&rules, &target) == IpmPolicyPass);
	Assert(ipm_boot_check_candidate(&rules, &before, &target) == IpmPolicyReject);
	Assert(ipm_boot_check_repair(&rules, &before, &target) == IpmPolicyReject);
	Assert(ipm_boot_check_resume(&rules, &before, &target) == IpmPolicyReject);

	Assert(batch(&store, "::ipm::Ops::cut", both, 0, 0) == IpmPolicyPass);
	Assert(change(&store, "::ipm::Ops::set", 32, 0, 14) == IpmPolicyPass);
	Assert(store.version == 4 && store.current.facts[1].state == 14);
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

/* 3頂点の全有向グラフを、長さ1～3の閉路を直接調べた結果と照合する。 */
static bool three_node_cycle(unsigned edges) {
	enum {
		AA = 1u << 0, AB = 1u << 1, AC = 1u << 2,
		BA = 1u << 3, BB = 1u << 4, BC = 1u << 5,
		CA = 1u << 6, CB = 1u << 7, CC = 1u << 8
	};
	const unsigned cycles[] = {AB | BA, AC | CA, BC | CB, AB | BC | CA, AC | CB | BA};
	if (edges & (AA | BB | CC)) return true;
	for (size_t i = 0; i < sizeof(cycles) / sizeof(cycles[0]); i++) {
		if ((edges & cycles[i]) == cycles[i]) return true;
	}
	return false;
}

static void strong_graphs(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	ipm_certificates_t graph = {.rule = active};
	for (size_t i = 0; i < 3; i++)
		graph.facts[i] = (ipm_fact_t){.ref = {32 + i, 1}, .kind = IpmLogical};

	for (unsigned edges = 0; edges < 512; edges++) {
		graph.count = 3;
		for (unsigned bits = edges; bits; bits &= bits - 1) {
			const unsigned slot = (unsigned)__builtin_ctz(bits);
			graph.facts[graph.count++] = (ipm_fact_t){
				.ref = {96 + slot, 1}, .kind = IpmEdge,
				.links = {{32 + slot / 3, 1}, {32 + slot % 3, 1}}};
		}
		Assert(ipm_boot_graph(&graph, &rules) == !three_node_cycle(edges));
	}

	/* 同じ両端の辺も1本ずつ保持する。上限まで並べても終点を二重に処理しない。 */
	graph.count = IpmInvariantCapacity;
	for (size_t i = 3; i < graph.count; i++) {
		graph.facts[i] = (ipm_fact_t){
			.ref = {96 + i, 1}, .kind = IpmEdge, .links = {{32, 1}, {33, 1}}};
	}
	Assert(ipm_boot_graph(&graph, &rules));
	graph.facts[graph.count - 1].links[0].id = 33;
	graph.facts[graph.count - 1].links[1].id = 32;
	Assert(!ipm_boot_graph(&graph, &rules));
}

static void distinct_relations(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t both = logical_bit(32) | logical_bit(95);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.relations == 0x103c0 && rules.strong == 0x10340 && rules.dependency == 0x10040);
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
	check_change(watch + 49, 0, IpmBootType);
	check_change(watch + 50, 1, IpmBootType);
	check_change(watch + 51, 2, IpmBootType);
	check_change(watch + 52, 1, IpmBootType);
	check_change(watch + 53, 1, IpmBootType);
	check_change(watch + 54, 1, IpmBootType);

	/* 参照先の型と世代は初期状態でも検査する。 */
	ipm_certificates_t graph = {.count = 2, .rule = active};
	graph.facts[0] = (ipm_fact_t){.ref = {32, 1}, .kind = IpmLogical};
	graph.facts[1] = (ipm_fact_t){.ref = {33, 1}, .kind = IpmProjection, .links = {{32, 1}}};
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootOk);
	graph.facts[1].links[0].generation++;
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootInitialState);
	graph.facts[1].links[0].generation--;
	graph.facts[0].kind = IpmCapability;
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootInitialState);
}

static void typed_endpoints(void) {
	ipm_effect_store_t store = {.current = initial};
	const uint64_t first = logical_bit(32), watch = logical_bit(33), last = logical_bit(95);
	const uint64_t all = first | watch | last;
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.endpoints[3].source == IpmLogical && rules.endpoints[3].target == IpmProjection);
	Assert(batch(&store, "::ipm::Ops::duo", first | last, 8, 7) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::use", first | watch, 0, 7) == IpmPolicyPass);

	/* 参照属性が 33 → 32 を保持しているので、逆向きの強い辺は作れない。 */
	Assert(batch(&store, "::ipm::Ops::pin", all, 0, 5) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::pin", last, 1, 5) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::pin", watch, 1, 5) == IpmPolicyReject);
	Assert(store.version == 2 && !store.issued);
	Assert(batch(&store, "::ipm::Ops::pin", watch | last, 1, 5) == IpmPolicyPass);
	Assert(store.version == 3 && store.issued == 1);

	ipm_certificates_t graph = store.current;
	ipm_fact_t *edge = &graph.facts[graph.count - 1];
	Assert(edge->links[0].id == 95 && edge->links[1].id == 33);
	edge->links[1].generation++;
	Assert(!ipm_boot_graph(&graph, &rules));
	edge->links[1].generation--;
	edge->links[1].id = 32;
	Assert(!ipm_boot_graph(&graph, &rules));
	edge->links[1].id = 33;
	edge->links[0].id = 33;
	Assert(!ipm_boot_graph(&graph, &rules));

	/* 参照属性の変更で強い循環を作る場合も、旧状態と辺を保持する。 */
	Assert(batch(&store, "::ipm::Ops::via", all, 1, 8) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::zap", first | watch, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::pop", last, 0, 5) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::pop", all, 0, 4) == IpmPolicyReject);
	Assert(store.version == 3 && store.current.facts[2].links[0].id == 32);
	Assert(batch(&store, "::ipm::Ops::pop", watch | last, 0, 5) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::via", all, 1, 8) == IpmPolicyPass);
	Assert(store.version == 5 && store.current.facts[2].links[0].id == 95);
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

/* 旧状態と候補の一方だけに辺を置き、参照の出所も検査する。 */
static ipm_observation_t edge_view(const ipm_certificates_t *state, bool prior, uint32_t fuel) {
	static const ipm_certificates_t empty = {0};
	return (ipm_observation_t){
		.before = prior ? state : &empty,
		.candidate = prior ? &empty : state,
		.remaining = fuel};
}

static void filtered_position(const ipm_certificates_t *state, bool prior, uint32_t filter, uint32_t scan) {
	const uint64_t base = prior ? IpmInvariantCapacity : 0;
	const ipm_instruction_t at = {
		.arg = BootEdgeAt, .source = IpmEdge, .operand.endpoints = {IpmLogical, IpmLogical}};
	for (uint64_t i = 0; i < 2; i++) {
		ipm_observation_t view = edge_view(state, prior, filter + 2 * scan);
		uint64_t stack[5] = {prior, base + 1, base + 2, i};
		size_t depth = 4;
		Assert(ipm_boot_edge(&at, &view, stack, &depth));
		Assert(!view.remaining && !view.fault && view.reads == 31);
		Assert(depth == 5 && stack[0] == IpmLookupOk && stack[1] == base + 3 + 2 * i);
		Assert(stack[2] == base + 1 && stack[3] == base + 2 && stack[4] == 7 + 4 * i);
	}

	/* 最後の端点の照合に1単位足りない場合、途中までの結果は返さない。 */
	ipm_observation_t view = edge_view(state, prior, filter + 2 * scan - 1);
	uint64_t stack[5] = {prior, base + 1, base + 2, 1};
	size_t depth = 4;
	Assert(!ipm_boot_edge(&at, &view, stack, &depth));
	Assert(view.fault == IpmLookupLimitExceeded && view.remaining == scan - 1 && view.reads == 31);
	Assert(depth == 1 && stack[0] == prior);
}

/* 端点の組で絞った集合でも、件数と列挙位置は同じ状態を参照する。 */
static void filtered_edges(const ipm_certificates_t *state, bool prior, bool reversed) {
	const uint64_t base = prior ? IpmInvariantCapacity : 0;
	const uint64_t left = base + (reversed ? 2 : 1), right = base + (reversed ? 1 : 2);
	const uint32_t scan = 1 + 3 * (uint32_t)state->count;
	const uint32_t filter = 1 + 7 * IpmInvariantCapacity + 2 * scan;
	ipm_instruction_t ins = {
		.arg = BootEdgeCount, .source = IpmEdge, .operand.endpoints = {IpmLogical, IpmLogical}};
	ipm_observation_t view = edge_view(state, prior, filter);
	uint64_t stack[5] = {prior, left, right};
	size_t depth = 3;
	Assert(ipm_boot_edge(&ins, &view, stack, &depth));
	Assert(depth == 2 && stack[0] == IpmLookupOk && stack[1] == (reversed ? 0u : 2u));
	Assert(!view.remaining && !view.fault && view.reads == 31);

	ins.arg = BootEdgeAt;
	uint64_t missing[5] = {prior, left, right, stack[1]};
	view = edge_view(state, prior, filter);
	depth = 4;
	Assert(!ipm_boot_edge(&ins, &view, missing, &depth));
	Assert(view.fault == IpmLookupOutOfRange && !view.remaining && view.reads == 31);
	Assert(depth == 1 && missing[0] == prior);

	if (!reversed) filtered_position(state, prior, filter, scan);
}

static void check_relation_order(const ipm_certificates_t *sorted, uint32_t *cost) {
	filtered_edges(sorted, false, false);
	filtered_edges(sorted, false, true);
	filtered_edges(sorted, true, false);
	filtered_edges(sorted, true, true);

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
	Assert(ipm_boot_recheck(&rules, cached) == IpmPolicyPass);

	/* 先頭の辺だけを拒否値にし、直前の許可を再利用しないことを確かめる。 */
	ipm_fact_t changed[5];
	memcpy(changed, facts, sizeof(changed));
	for (size_t i = 0; i < 5; i++) {
		if (changed[i].ref.id == 96) changed[i].state = 11;
	}

	ipm_certificates_t rejected = {0};
	Assert(ipm_certify(&rejected, changed, 5, active));
	Assert(ipm_certify(cached, changed, 5, active));
	Assert(ipm_boot_evaluate(rules.rules[1], *cost, &rejected) == IpmPolicyReject);
	Assert(ipm_boot_evaluate(rules.rules[1], *cost, cached) == IpmPolicyReject);
	Assert(ipm_boot_recheck(&rules, cached) == IpmPolicyReject);
	Assert(ipm_same_projection(&rejected, cached));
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

/* 各辺は不在、順方向の7・11、逆方向の7・11。入力は識別子の降順で渡す。 */
enum { RelationVariants = 5 * 5 * 5 };

static bool relation_variant(unsigned code, ipm_certificates_t *graph) {
	ipm_fact_t facts[5] = {
		{.ref = {95, 1}, .kind = IpmLogical}, {.ref = {32, 1}, .kind = IpmLogical}};
	size_t count = 2;
	bool allowed = true;
	for (unsigned i = 0; i < 3; i++, code /= 5) {
		const unsigned choice = code % 5;
		if (!choice) continue;

		const unsigned source = choice > 2;
		const unsigned value = choice % 2 ? 7 : 11;
		facts[count++] = (ipm_fact_t){
			.ref = {98 - i, 1}, .kind = IpmEdge, .state = value,
			.links = {facts[source].ref, facts[1 - source].ref}};
		/* 最後に加えた辺が、正準順での先頭になる。 */
		allowed = value <= 10;
	}
	Assert(ipm_certify(graph, facts, count, active));
	return count <= 4 && allowed;
}

/* 端点は二つ。強い参照が両方向にあれば、属性の検査結果にかかわらず循環する。 */
static bool relation_cycle(const ipm_certificates_t *graph) {
	for (size_t i = 3; i < graph->count; i++) {
		if (graph->facts[i].links[0].id != graph->facts[2].links[0].id) return true;
	}
	return false;
}

/* 識別子が同じ辺の向きは、通常の状態変更では付け替えられない。 */
static bool redirected(const ipm_certificates_t *before, const ipm_certificates_t *after) {
	for (size_t i = 2; i < before->count; i++) {
		const ipm_fact_t *edge = &before->facts[i];
		for (size_t j = 2; j < after->count; j++) {
			const ipm_fact_t *next = &after->facts[j];
			if (edge->ref.id == next->ref.id && edge->links[0].id != next->links[0].id) return true;
		}
	}
	return false;
}

static void check_relation_variants(const ipm_certificates_t *before) {
	ipm_certificates_t cached = *before;
	for (unsigned i = 0; i < RelationVariants; i++) {
		ipm_certificates_t full = {0};
		const ipm_policy_result_t expected = relation_variant(i, &full) ? IpmPolicyPass : IpmPolicyReject;
		Assert(ipm_certify(&cached, full.facts, full.count, active));
		Assert(ipm_same_projection(&full, &cached));
		Assert(!memcmp(full.dependencies, cached.dependencies, sizeof(full.dependencies)));
		Assert(!memcmp(full.cost, cached.cost, sizeof(full.cost)));

		/* 全規則の直接評価と、起動時の証票を使った再検査を独立に照合する。 */
		Assert(ipm_boot_evaluate(rules.rules[0], InitialFuel, &full) == IpmPolicyPass);
		Assert(ipm_boot_evaluate(rules.rules[1], InitialFuel, &full) == expected);
		Assert(ipm_boot_evaluate(rules.rules[2], InitialFuel, &full) == IpmPolicyPass);
		Assert(ipm_boot_recheck(&rules, &cached) == expected);
		const ipm_policy_result_t graph = relation_cycle(&full) ? IpmPolicyReject : expected;
		const ipm_policy_result_t transition = redirected(before, &full) ? IpmPolicyInvalid : graph;
		Assert(ipm_boot_check_candidate(&rules, before, &cached) == transition);

		/* 復旧は両状態の構造を先に調べる。循環なら端点の変更を調べる前に拒否する。 */
		const ipm_policy_result_t resume = relation_cycle(&full) ? IpmPolicyReject : transition;
		Assert(ipm_boot_check_resume(&rules, before, &cached) == resume);
		ipm_certificates_t rebuilt = {0};
		Assert(ipm_boot_rebuild_repaired(&rules, &cached, &rebuilt) == graph);
		if (graph == IpmPolicyPass) Assert(ipm_same_projection(&full, &rebuilt));
		else Assert(!rebuilt.rule && !rebuilt.count);
	}
}

static void relation_variants(void) {
	unsigned accepted = 0;
	for (unsigned i = 0; i < RelationVariants; i++) {
		ipm_certificates_t before = {0};
		const bool valid = relation_variant(i, &before) && !relation_cycle(&before);
		const ipm_boot_result_t result = ipm_check_boot_modules(image, size, &before, &rules);
		if (!valid) {
			Assert(result == IpmBootInitialState && !rules.count && !rules.query_count);
			continue;
		}

		Assert(result == IpmBootOk && rules.count == 3);
		if (result != IpmBootOk || rules.count != 3) return;
		check_relation_variants(&before);
		accepted++;
	}
	Assert(accepted == 19);
}

static void relation_constraint_limits(void) {
	ipm_certificates_t graph = {0}, rebuilt = {0};
	Assert(relation_variant(1, &graph));
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootOk);
	Assert(ipm_boot_check_resume(&rules, &graph, &graph) == IpmPolicyPass);
	Assert(ipm_boot_rebuild_repaired(&rules, &graph, &rebuilt) == IpmPolicyPass);

	/* 全件検査済みでも制約表の上限を超える場合は、修復候補を残さない。 */
	const size_t count = rules.resource_count;
	rules.resource_count = MaxBootRules + 1;
	Assert(ipm_boot_check_candidate(&rules, &graph, &graph) == IpmPolicyInvalid);
	Assert(ipm_boot_check_resume(&rules, &graph, &graph) == IpmPolicyInvalid);
	Assert(ipm_boot_rebuild_repaired(&rules, &graph, &rebuilt) == IpmPolicyInvalid);
	Assert(!rebuilt.rule && !rebuilt.count);
	rules.resource_count = count;
}

/* 旧状態の位置を候補の位置として使わない。候補の先頭には別の対象を追加する。 */
static void moved_endpoints(unsigned filters) {
	const ipm_certificates_t before = {.count = 2, .facts = {
		{.ref = {33, 1}, .kind = IpmLogical}, {.ref = {95, 1}, .kind = IpmLogical}}};
	ipm_certificates_t next = {.count = IpmInvariantCapacity, .facts = {
		{.ref = {32, 1}, .kind = IpmLogical}, before.facts[0], before.facts[1]}};
	for (size_t i = 3; i < next.count; i++) {
		next.facts[i] = (ipm_fact_t){
			.ref = {EdgeFirst + i - 3, 1}, .kind = IpmEdge, .state = i,
			.links = {{33, 1}, {95, 1}}};
	}

	const uint64_t left = filters & 1 ? IpmInvariantCapacity + 1 : 0;
	const uint64_t right = filters & 2 ? IpmInvariantCapacity + 2 : 0;
	const uint32_t scan = 1 + 3 * IpmInvariantCapacity;
	const uint32_t fuel = 1 + 7 * IpmInvariantCapacity + (2 + !!left + !!right) * scan;
	const ipm_instruction_t at = {
		.arg = BootEdgeAt, .source = IpmEdge, .operand.endpoints = {IpmLogical, IpmLogical}};
	for (size_t i = 3; i < next.count; i++) {
		ipm_observation_t view = {.before = &before, .candidate = &next, .remaining = fuel};
		uint64_t stack[5] = {0, left, right, i - 3};
		size_t depth = 4;
		Assert(ipm_boot_edge(&at, &view, stack, &depth));
		Assert(!view.fault && !view.remaining && view.reads == (1u << IpmInvariantCapacity) - 1);
		Assert(depth == 5 && stack[0] == IpmLookupOk && stack[1] == i + 1);
		Assert(stack[2] == 2 && stack[3] == 3 && stack[4] == i);
	}

	/* 同一位置でも世代が異なる端点は使えない。 */
	next.facts[2].ref.generation++;
	ipm_observation_t view = {.before = &before, .candidate = &next, .remaining = fuel};
	uint64_t stack[5] = {0, left, right, 0};
	size_t depth = 4;
	Assert(!ipm_boot_edge(&at, &view, stack, &depth));
	Assert(view.fault == IpmLookupInvalid && depth == 1);
}

/* 始点だけ、終点だけ、両端が一致する辺を同じ集合に置く。 */
static void mixed_endpoints(void) {
	const ipm_certificates_t state = {.count = 6, .facts = {
		{.ref = {32, 1}, .kind = IpmLogical}, {.ref = {33, 1}, .kind = IpmLogical},
		{.ref = {95, 1}, .kind = IpmLogical},
		{.ref = {96, 1}, .kind = IpmEdge, .links = {{32, 1}, {33, 1}}},
		{.ref = {97, 1}, .kind = IpmEdge, .links = {{33, 1}, {95, 1}}},
		{.ref = {98, 1}, .kind = IpmEdge, .links = {{32, 1}, {95, 1}}}}};
	const struct {
		uint64_t source, target, count, first;
	} cases[] = {{0, 0, 3, 4}, {1, 0, 2, 4}, {0, 3, 2, 5}, {1, 3, 1, 6}};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_instruction_t ins = {
			.arg = BootEdgeCount, .source = IpmEdge, .operand.endpoints = {IpmLogical, IpmLogical}};
		ipm_observation_t view = edge_view(&state, false, InitialFuel);
		uint64_t count[3] = {0, cases[i].source, cases[i].target};
		size_t depth = 3;
		Assert(ipm_boot_edge(&ins, &view, count, &depth));
		Assert(depth == 2 && count[1] == cases[i].count);

		ins.arg = BootEdgeAt;
		uint64_t first[5] = {0, cases[i].source, cases[i].target, 0};
		depth = 4;
		Assert(ipm_boot_edge(&ins, &view, first, &depth));
		Assert(depth == 5 && first[1] == cases[i].first);
		uint64_t last[5] = {0, cases[i].source, cases[i].target, cases[i].count - 1};
		depth = 4;
		Assert(ipm_boot_edge(&ins, &view, last, &depth));
		Assert(depth == 5 && last[1] == 6 && last[2] == 1 && last[3] == 3);

		uint64_t missing[5] = {0, cases[i].source, cases[i].target, UINT64_MAX};
		depth = 4;
		Assert(!ipm_boot_edge(&ins, &view, missing, &depth));
		Assert(view.fault == IpmLookupOutOfRange && depth == 1 && view.reads == 63);
	}
}

static void relation_order(void) {
	mixed_endpoints();
	for (unsigned filters = 0; filters < 4; filters++) moved_endpoints(filters);

	ipm_fact_t facts[] = {
		{.ref = {32, 1}, .kind = IpmLogical}, {.ref = {95, 1}, .kind = IpmLogical},
		{.ref = {96, 1}, .kind = IpmEdge, .state = 7, .links = {{32, 1}, {95, 1}}},
		{.ref = {97, 1}, .kind = IpmEdge + 1, .state = 12, .links = {{95, 1}, {32, 1}}},
		{.ref = {98, 1}, .kind = IpmEdge, .state = 11, .links = {{32, 1}, {95, 1}}}};

	ipm_certificates_t graph = {0};
	Assert(ipm_certify(&graph, facts, 5, active));
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootOk);
	Assert(rules.count == 3 && rules.reads[1] == (1u << IpmEdge));

	ipm_certificates_t cached = {0};
	uint32_t cost = 0;
	Assert(permute_relations(facts, 0, &cached, &cost) == 120);

	/* 証票作成後に並びが変わると、依存ビットが別の要素を指してしまう。 */
	const ipm_fact_t first = graph.facts[0];
	graph.facts[0] = graph.facts[1];
	graph.facts[1] = first;
	Assert(ipm_boot_check_candidate(&rules, &graph, &graph) == IpmPolicyInvalid);
	Assert(ipm_boot_check_candidate(&rules, &graph, &rules.initial) == IpmPolicyInvalid);
	Assert(ipm_boot_check_candidate(&rules, &rules.initial, &graph) == IpmPolicyInvalid);
	Assert(ipm_boot_recheck(&rules, &graph) == IpmPolicyInvalid);
	Assert(ipm_check_boot_modules(image, size, &graph, &rules) == IpmBootInitialState);
	Assert(!rules.count && !rules.query_count);
}

/* 最後の型と最上位の権限ビットを、発行・不変条件・照会で通して検査する。 */
static void relation_limit(void) {
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.relations == 0xffc0 && rules.reads[0] == 0x8000);
	Assert(rules.queries[1].output == MaxModuleTypes - 1);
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
	check_change(tie + 13, 31, IpmBootAccess);
	check_change(limit + 3, 31, IpmBootAccess);
	check_change(tie + 3, MaxModuleTypes, IpmBootType);
	check_change(tie + 3, MaxBootTypes, IpmBootType);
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

static void nested_array_query(void) {
	static const uint8_t name[] = "::ipm::Options::reverse";
	uint8_t args[] = {0x81, 0x81, 0x82, 0x82, 1, 0xf5, 0x82, 2, 0xf4};
	const uint8_t expected[] = {0x81, 0x81, 0x82, 0x82, 2, 0xf4, 0x82, 1, 0xf5};
	ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .arguments = {args, sizeof(args)}, .version = 1};
	ipm_query_value_t out = {0};
	const ipm_fact_t principal = {.ref = {1, 2}, .kind = IpmPrincipal, .state = IpmActive};
	ipm_certificates_t registry;
	Assert(ipm_certify(&registry, &principal, 1, active));
	request.principal = principal.ref;
	Assert(ipm_check_boot_modules(image, size, &registry, &rules) == IpmBootOk);
	request.serial = 7;
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonEvaluationError);
	Assert(!out.size);
	request.scope = (ipm_ea01_ref_t){21, 1};

	/* 通番が同じでも、主体が不明または旧世代なら開示しない。 */
	request.principal = (ipm_ea01_ref_t){0};
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonEvaluationError);
	Assert(!out.size);
	request.principal = (ipm_ea01_ref_t){1, 1};
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonEvaluationError);
	Assert(!out.size);
	request.principal = principal.ref;
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == sizeof(expected) && !memcmp(out.bytes, expected, sizeof(expected)));
	request.serial = 8;
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonDenied);
	Assert(!out.size);
	request.serial = 7;

	/* 内側の要素数と列挙値も照合する。 */
	args[2] = 0x81;
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!out.size);
	args[2] = 0x82;
	args[7] = 3;
	Assert(ipm_boot_query_read(&rules, &registry, &request, &out) == IpmEa01ReasonInvalid);
	Assert(!out.size);
}

static void malformed_enum(void) {
	const uint8_t stop[] = {0x82, 0x64, 'S', 't', 'o', 'p', 2};
	for (size_t i = 0; i + sizeof(stop) <= size; i++) {
		if (memcmp(image + i, stop, sizeof(stop))) continue;
		check_change(image + i + 6, 1, IpmBootType);
		/* 宣言から定数2が消えるため、命令検査で拒否する。 */
		check_change(image + i + 6, 3, IpmBootBytecode);
		memcpy(image + i + 2, "Read", 4);
		Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootType);
		Assert(!rules.query_count && !rules.count);
		memcpy(image + i, stop, sizeof(stop));
		return;
	}
	Assert(false);
}

static unsigned stop_checks, authorization_checks;

static uint64_t stopped_epoch = 7;

static bool stopped(uint64_t epoch) {
	return epoch == stopped_epoch && stop_checks++ < 2;
}

static bool permitted(const ipm_ea01_submit_t *request, uint64_t epoch) {
	return epoch == stopped_epoch && request->principal.id == 6 && request->principal.generation == 1 &&
	       request->authority.id == 44 && request->authority.generation == 1 &&
	       authorization_checks++ < 2;
}

struct stopped_pair {
	ipm_ea01_control_record_t read, write;
	ipm_ea01_record_t disclosure, change;
	uint8_t request[64], effect_request[64];
	ipm_query_grant_t grant;
	ipm_query_t query;
	ipm_ea01_scope_t queries, effects;
};

static void bind_stops(struct stopped_pair *pair, ipm_logical_repair_t *binding) {
	*pair = (struct stopped_pair){0};
	pair->read = (ipm_ea01_control_record_t){
		.target = {BootQueryAuthority, 1}, .id = {BootQueryControl, 1},
		.stopper = system_peer, .observer = system_peer, .closed = true, .phase = IpmEa01ControlStopped,
		.boundary = {.issued = 2, .cutoff = 2, .causes = IpmStopRequested}};
	pair->write = pair->read;
	pair->write.boundary.issued = pair->write.boundary.cutoff = 5;
	pair->write.id.id = BootEffectControl;
	pair->write.target.id = BootEffectAuthority;

	pair->query = (ipm_query_t){.grants = &pair->grant, .count = 1};
	pair->queries = (ipm_ea01_scope_t){.query_closed = true, .retired_through = 3, .config = {
		.scope = {BootQueryScope, 1}, .owner = system_peer, .recipient = system_peer,
		.reference_epoch = 11,
		.records = &pair->disclosure, .count = 1, .context = pair, .query = &pair->query,
		.envelopes = pair->request, .envelope_capacity = sizeof(pair->request),
		.controls = {.records = &pair->read, .count = 1, .context = pair}}};
	pair->effects = pair->queries;
	pair->effects.retired_through = 23;
	pair->effects.config.scope.id = BootEffectScope;
	pair->effects.config.records = &pair->change;
	pair->effects.config.envelopes = pair->effect_request;
	pair->effects.config.controls.records = &pair->write;
	pair->effects.config.query = NULL;

	binding->context = pair;
	binding->queries = &pair->queries;
	binding->effects = &pair->effects;
	binding->boot_epoch = 11;
}

/* 申請側が提示する記録。閉鎖や契約が不完全な場合も本体で拒否させる。 */
static ipm_policy_result_t repair_at(ipm_effect_store_t *store, uint64_t epoch, uint64_t version,
				     const ipm_ea01_submit_t *request) {
	const ipm_logical_repair_t *binding = store->repair;
	const ipm_logical_stop_t stop = {
		.boot_epoch = binding->boot_epoch, .version = version,
		.stop_revision = (uint32_t)(store->access >> 32),
		.repair_epoch = store->repair_epoch, .repair_serial = store->repair_serial,
		.operation_index = store->repair->rules->repair_index, .targets = store->repair->targets,
		.query_scope = {BootQueryScope, 1}, .effect_scope = {BootEffectScope, 1},
		.query_control = {BootQueryControl, 1}, .effect_control = {BootEffectControl, 1},
		.query_boundary = {2, 2, IpmStopRequested}, .effect_boundary = {5, 5, IpmStopRequested},
		.query_ack = binding->queries->retired_through, .effect_ack = binding->effects->retired_through};
	return ipm_boot_repair(store, epoch, &stop, request);
}

static void effect_gate_after_withdrawal(void) {
	ipm_ea01_control_record_t record = {.target = {19, 2}, .id = {20, 3}, .boundary = {.issued = 4}};
	ipm_ea01_scope_t scope = {.config = {
		.scope = {21, 2}, .owner = {1, 1}, .recipient = {2, 1},
		.controls = {.records = &record, .count = 1}}};
	const ipm_effect_gate_t gate = ipm_effect_gate(&scope);
	Assert(ipm_effect_gate_current(&scope, gate));

	ipm_ea01_ref_t *refs[] = {&scope.config.scope, &scope.config.owner, &scope.config.recipient,
				  &record.id, &record.target};
	for (size_t i = 0; i < sizeof(refs) / sizeof(refs[0]); i++) {
		refs[i]->generation++;
		Assert(!ipm_effect_gate_current(&scope, gate));
		refs[i]->generation--;
	}

	ipm_ea01_control_record_t replacement = record;
	scope.config.controls.records = &replacement;
	replacement.id.generation++;
	Assert(!ipm_effect_gate_current(&scope, gate));
	scope.config.controls.records = &record;
	Assert(ipm_effect_gate_current(&scope, gate));

	scope.query_closed = true;
	Assert(!ipm_effect_gate_current(&scope, gate));
	scope.query_closed = false;
	record.closed = true;
	Assert(!ipm_effect_gate_current(&scope, gate));
	record.closed = false;

	Assert(ipm_issue_record(&record.boundary));
	Assert(!ipm_effect_gate_current(&scope, gate));
	const ipm_effect_gate_t next = ipm_effect_gate(&scope);
	Assert(ipm_effect_gate_current(&scope, next));
	ipm_issue_cutoff(&record.boundary, IpmStopRequested);
	Assert(!ipm_effect_gate_current(&scope, next));
}

static void issue_boundary_is_fixed_per_generation(void) {
	ipm_issue_boundary_t boundary = {0};
	ipm_issue_cutoff(&boundary, IpmStopClock);
	Assert(!ipm_issue_record(&boundary) && !ipm_issue_stopped(boundary));
	ipm_issue_cutoff(&boundary, IpmStopRequested);
	Assert(ipm_issue_stopped(boundary) && boundary.cutoff == 0);

	boundary = (ipm_issue_boundary_t){.issued = UINT64_MAX - 1};
	Assert(ipm_issue_record(&boundary) && !ipm_issue_record(&boundary));
	Assert(boundary.cutoff == UINT64_MAX && boundary.causes == IpmStopExhausted);
	ipm_issue_cutoff(&boundary, IpmStopRequested);
	ipm_issue_cutoff(&boundary, IpmStopClock);
	ipm_issue_cutoff(&boundary, IpmStopRequested);
	Assert(ipm_issue_stopped(boundary) && !ipm_issue_record(&boundary));
	Assert(boundary.causes == (IpmStopRequested | IpmStopClock | IpmStopExhausted));
	Assert(boundary.cutoff == UINT64_MAX && boundary.issued == UINT64_MAX);
}

static void repair_registration(void) {
	const uint8_t put[] = "::ipm::Ops::put";
	const uint8_t get[] = "::ipm::Ops::get";
	const uint8_t tie[] = "::ipm::Ops::tie";
	const uint8_t args[] = {0x82, 1, 8};
	const uint64_t targets = logical_bit(32) | logical_bit(95);
	const ipm_ea01_submit_t request = {
		.operation = {put, sizeof(put) - 1}, .version = 1, .arguments = {args, sizeof(args)},
		.serial = 1, .principal = {6, 1}, .authority = {44, 1}};

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(!ipm_boot_register_repair(&rules, (ipm_cbor_span_t){get, sizeof(get) - 1}, targets));
	Assert(!ipm_boot_register_repair(&rules, (ipm_cbor_span_t){tie, sizeof(tie) - 1}, targets));
	Assert(!rules.repair_targets);
	Assert(ipm_boot_register_repair(&rules, request.operation, targets));

	ipm_effect_store_t store = {.current = initial};
	Assert(batch(&store, "::ipm::Ops::duo", targets, 9, 7) == IpmPolicyPass);
	Assert(ipm_boot_apply(&rules, &store, &request, targets) == IpmPolicyReject);
	ipm_boot_quarantine(&store);

	/* 通常権限との重複だけでなく、内部契約が対象を増やすことも拒否する。 */
	ipm_logical_repair_t contract = {
		.rules = &rules, .operation = ipm_boot_lookup(&rules, &request),
		.targets = targets | logical_bit(33), .registry = &initial, .closed = stopped, .authorize = permitted};
	struct stopped_pair pair;
	bind_stops(&pair, &contract);
	store.repair = &contract;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	Assert(!stop_checks && !authorization_checks && !store.repair_serial);
	contract.targets = targets;
	contract.arguments = request.arguments;
	const uint8_t changed[] = {0x82, 1, 9};
	ipm_ea01_submit_t altered = request;
	altered.arguments = (ipm_cbor_span_t){changed, sizeof(changed)};
	Assert(repair_at(&store, 7, 1, &altered) == IpmPolicyReject);
	Assert(!stop_checks && !authorization_checks && !store.repair_serial);
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyPass);
	Assert(store.version == 2 && store.current.facts[1].state == 11 && store.current.facts[2].state == 8);
	Assert(ipm_boot_effect_stopped(&store));

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(!rules.repair_targets);
}

static void repair_binding_after_selection(void) {
	static const uint8_t set[] = "::ipm::Ops::set", add[] = "::ipm::Ops::add";
	const ipm_cbor_span_t name = {set, sizeof(set) - 1}, other = {add, sizeof(add) - 1};
	const uint64_t targets = logical_bit(32);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(ipm_boot_register_repair(&rules, name, targets));

	/* 登録位置が縮むとき、別の操作や拡大した対象を受け入れない。 */
	const ipm_boot_query_t reserved = rules.queries[rules.repair_index];
	const ipm_ea01_submit_t lookup = {.version = 1, .operation = other};
	const ipm_boot_query_t *entry = ipm_boot_lookup(&rules, &lookup);
	Assert(entry != NULL);
	if (!entry) return;
	rules.queries[0] = *entry;
	rules.queries[1] = reserved;
	rules.query_count = 2;
	rules.repair_index = 0;

	ipm_effect_store_t store = {.version = 1, .current = initial};
	const uint8_t args[] = {0x82, 0, 1};
	const ipm_cbor_span_t pinned = {args, sizeof(args)};
	ipm_logical_repair_t binding = {0};
	Assert(!ipm_boot_bind_repair(&store, &binding, &rules, name, targets, pinned));
	rules.repair_index = 1;
	Assert(!ipm_boot_bind_repair(&store, &binding, &rules, other, targets, pinned));
	Assert(!ipm_boot_bind_repair(&store, &binding, &rules, name, targets | logical_bit(33), pinned));
	const uint8_t trailing[] = {0x82, 0, 1, 0};
	const uint8_t wrong[] = {0x82, 0, 0xf4};
	Assert(!ipm_boot_bind_repair(&store, &binding, &rules, name, targets,
				     (ipm_cbor_span_t){trailing, sizeof(trailing)}));
	Assert(!ipm_boot_bind_repair(&store, &binding, &rules, name, targets,
				     (ipm_cbor_span_t){wrong, sizeof(wrong)}));
	Assert(!store.repair && !binding.operation);
	Assert(ipm_boot_bind_repair(&store, &binding, &rules, name, targets, pinned));
	Assert(!ipm_boot_bind_repair(&store, &binding, &rules, name, targets, pinned));
	Assert(store.repair == &binding && binding.operation == &rules.queries[1]);
	Assert(!binding.authorize && !binding.closed);

	/* 停止記録と予約がそろっても、検査方法のない契約に修復を許可しない。 */
	struct stopped_pair pair;
	bind_stops(&pair, &binding);
	binding.registry = &initial;
	const ipm_ea01_submit_t request = {
		.operation = name, .version = 1, .arguments = {args, sizeof(args)}, .serial = 1,
		.principal = {6, 1}, .authority = {44, 1}};
	ipm_boot_quarantine(&store);
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	Assert(!store.repair_serial && store.version == 1);
}

static void repair_forbids_creation_and_removal(void) {
	const char *operations[] = {"::ipm::Ops::add", "::ipm::Ops::del"};
	for (size_t i = 0; i < 2; i++) {
		Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
		const uint8_t args[] = {0x82, 1, 7};
		const ipm_ea01_submit_t request = {
			.operation = {(const uint8_t *)operations[i], strlen(operations[i])},
			.version = 1, .arguments = {args, sizeof(args)}, .serial = 1,
			.principal = {6, 1}, .authority = {44, 1}};
		ipm_logical_repair_t contract = {
			.rules = &rules, .operation = ipm_boot_lookup(&rules, &request),
			.targets = logical_bit(33), .registry = &initial, .closed = stopped, .authorize = permitted};
		ipm_effect_store_t store = {.current = initial};
		Assert(change(&store, operations[0], 32, 0, 7) == IpmPolicyPass);
		if (i) Assert(change(&store, operations[0], 33, 0, 7) == IpmPolicyPass);

		/* 同じ初期状態の通常操作が成功することも確かめる。 */
		ipm_effect_store_t ordinary;
		Assert(ipm_boot_snapshot(&store, &ordinary));
		Assert(ipm_boot_apply(&rules, &ordinary, &request, contract.targets) == IpmPolicyPass);

		Assert(ipm_boot_register_repair(&rules, request.operation, contract.targets));
		Assert(ipm_boot_apply(&rules, &store, &request, contract.targets) == IpmPolicyReject);
		struct stopped_pair pair;
		bind_stops(&pair, &contract);
		store.repair = &contract;
		ipm_boot_quarantine(&store);
		stop_checks = authorization_checks = 0;
		Assert(repair_at(&store, 7, 1 + i, &request) == IpmPolicyReject);
		Assert(stop_checks == 1 && authorization_checks == 1);
		Assert(store.version == 1 + i && !store.retired && !store.repair_serial);
		Assert(store.current.count == 2 + i);
	}
}

static ipm_effect_store_t *interrupt_review;

static ipm_ea01_control_record_t *changed_stop;
static ipm_certificates_t *changed_registry;
static ipm_ea01_scope_t *changed_ack;

static bool check_closure(uint64_t epoch) {
	if (changed_ack && stop_checks == 1) changed_ack->retired_through++;
	if (changed_registry && stop_checks == 1) changed_registry->rule = NULL;
	if (changed_stop && stop_checks == 1) changed_stop->phase = IpmEa01ControlDraining;
	if (interrupt_review && stop_checks == 1) {
#ifdef IPM_TEST_CONCURRENCY
		interrupt_repair_review(interrupt_review);
#else
		ipm_boot_quarantine(interrupt_review);
#endif
	}
	return stopped(epoch);
}

static bool another_rule(ipm_observation_t *view, const ipm_fact_t *fact) {
	return active(view, fact);
}

static void drain_both_scopes(void) {
	ipm_effect_store_t store = {.version = 1}, snapshot;
	ipm_query_grant_t grants[2] = {0};
	const ipm_query_t query = {.grants = grants, .count = 2};
	ipm_ea01_control_record_t control = {0};
	ipm_ea01_scope_t scope = {.config = {
		.count = 2, .query = &query, .controls = {.records = &control, .count = 1}}};

	ipm_boot_close_effect(&store);
	Assert(!ipm_boot_drain_closed(&store, &scope));
	Assert(ipm_boot_query_current(&store, 1));
	scope.query_closed = true;
	Assert(!ipm_boot_drain_closed(&store, &scope));
	control.closed = true;

	/* 2番目の開示が未取消、または送出結果が不明なら停止完了としない。 */
	grants[1].request.serial = 1;
	Assert(!ipm_boot_drain_closed(&store, &scope));
	ipm_query_cancel(&grants[1]);
	grants[1].uncertain = true;
	Assert(!ipm_boot_drain_closed(&store, &scope));
	Assert(grants[1].uncertain && grants[1].request.serial == 1);
	grants[1].uncertain = false;

	Assert(ipm_boot_drain_closed(&store, &scope));
	Assert(ipm_boot_drain_closed(&store, &scope));
	Assert(!ipm_boot_snapshot(&store, &snapshot) && !ipm_boot_query_current(&store, 1));
	Assert(!store.repair && !store.repair_epoch && !store.repair_serial);

	/* 照会を先に閉じても変更停止までは内部状態を固定しない。 */
	store = (ipm_effect_store_t){.version = 1};
	Assert(!ipm_boot_drain_closed(&store, &scope));
	Assert(ipm_boot_snapshot(&store, &snapshot));
	ipm_boot_close_effect(&store);
	Assert(ipm_boot_drain_closed(&store, &scope));
	Assert(!ipm_boot_snapshot(&store, &snapshot));
}

static void reject_resume(ipm_effect_store_t *store, ipm_resume_candidate_t *candidate) {
	stop_checks = 0;
	const ipm_logical_stop_t notice = {
		.boot_epoch = 11, .version = store->version,
		.stop_revision = (uint32_t)(store->access >> 32),
		.repair_epoch = store->repair_epoch, .repair_serial = store->repair_serial,
		.operation_index = store->repair->rules->repair_index, .targets = store->repair->targets,
		.query_scope = {BootQueryScope, 1}, .effect_scope = {BootEffectScope, 1},
		.query_control = {BootQueryControl, 1}, .effect_control = {BootEffectControl, 1},
		.query_boundary = {2, 2, IpmStopRequested}, .effect_boundary = {5, 5, IpmStopRequested},
		.query_ack = store->repair->queries->retired_through, .effect_ack = 25};
	Assert(ipm_boot_prepare_resume(store, 7, &notice, candidate) == IpmPolicyReject);
	Assert(!candidate->owner && !candidate->state.rule && !candidate->old_epoch);
	Assert(!ipm_boot_query_current(store, store->version));
}

static uint8_t expected_query_ack;

static bool inspect_resume(const uint8_t *bytes, size_t length, uint8_t *out) {
	/* 照会の回収位置と変更25までの ACK と第2回の修復を含む。 */
	if (length < 16 || bytes[14] >= 24) return false;
	const uint8_t expected[] = {
		0x8a, 0x6b, 'i', 'p', 'm', '.', 's', 't', 'o', 'p', '.', 'v', '4',
		11, bytes[14], 3, 7, 2, (uint8_t)rules.repair_index, 3,
		0x87, 21, 1, 20, 1, expected_query_ack, 2, 1,
		0x87, 22, 1, 0x18, 24, 1, 0x18, 25, 5, 1};
	if (length != sizeof(expected) || memcmp(bytes, expected, sizeof(expected))) return false;
	memset(out, bytes[14], 32);
	return true;
}

static bool reject_measurement(const uint8_t *bytes, size_t length, uint8_t *out) {
	Assert(inspect_resume(bytes, length, out));
	return false;
}

static uint64_t global_epoch(const void *context) {
	return context ? 1 : 0;
}

static const uint8_t gate_prefix[] = {
	0x83, 0x83, 0x83, 0x82, 11, 1, 1, 0,
	0x83, 0x82, 21, 1, 8, 6, 0x83, 0x82, 22, 1, 8, 6, 0x80};

static bool accept_table(const ipm_resume_candidate_t *candidate, uint8_t digests[64]) {
	const uint8_t *bytes = candidate->projection;
	const size_t length = candidate->projection_size;
	uint8_t state[2048];
	const size_t state_size = ipm_boot_resume_state(candidate, state, sizeof(state));
	if (!state_size || state[0] != 0x89 || state[1] != 0x6d || memcmp(state + 2, "ipm.resume.v2", 13) ||
	    state[15] != 11 || memcmp(state + 18, candidate->stop_digest, 32) ||
	    state[50] != 4 || state[51] != 8 || (state[54] != 0xf6 && state[54] != 0x83)) return false;
	Assert(!ipm_boot_resume_state(candidate, state, state_size - 1));
	memset(digests, 0x55, 64);
	if (length != sizeof(gate_prefix) + 88 || memcmp(bytes, gate_prefix, sizeof(gate_prefix))) return false;
	const uint8_t *table = bytes + sizeof(gate_prefix);
	return table[0] == 0x82 && !memcmp(table + 12, table + 56, 32);
}

static bool reject_table(const ipm_resume_candidate_t *candidate, uint8_t digests[64]) {
	Assert(accept_table(candidate, digests));
	return false;
}

static void check_projection(const ipm_resume_candidate_t *candidate) {
	const uint8_t first[] = {0x82, 0x85, 0x82, 21, 1, 7, 8, 0x82, 20, 1, 0x58, 32};
	const uint8_t second[] = {0x85, 0x82, 22, 1, 7, 8, 0x82, 0x18, 24, 1, 0x58, 32};
	const uint8_t *table = candidate->projection + sizeof(gate_prefix);
	Assert(candidate->projection_size == sizeof(gate_prefix) + sizeof(first) + sizeof(second) + 64);
	Assert(!memcmp(candidate->projection, gate_prefix, sizeof(gate_prefix)));
	Assert(!memcmp(table, first, sizeof(first)));
	Assert(!memcmp(table + sizeof(first), candidate->stop_digest, 32));
	table += sizeof(first) + 32;
	Assert(!memcmp(table, second, sizeof(second)));
	Assert(!memcmp(table + sizeof(second), candidate->stop_digest, 32));
}

static void check_projection_limits(ipm_logical_repair_t contract, const ipm_resume_candidate_t *candidate) {
	const uint8_t *digest = candidate->stop_digest;
	ipm_logical_stop_t stop = candidate->stop;
	uint8_t bytes[sizeof(candidate->projection)];
	const size_t length = candidate->projection_size;
	if (!length || length > sizeof(bytes)) {
		Assert(false);
		return;
	}

	bytes[length - 1] = 0xa5;
	Assert(!ipm_boot_resume_projection(&contract, &stop, digest, bytes, length - 1));
	Assert(bytes[length - 1] == 0xa5);
	Assert(ipm_boot_resume_projection(&contract, &stop, digest, bytes, length) == length);
	Assert(!memcmp(bytes, candidate->projection, length));

	stop.repair_epoch = 0;
	Assert(!ipm_boot_resume_projection(&contract, &stop, digest, bytes, sizeof(bytes)));
	stop.repair_epoch = UINT64_MAX;
	Assert(!ipm_boot_resume_projection(&contract, &stop, digest, bytes, sizeof(bytes)));
	stop.repair_epoch--;
	Assert(ipm_boot_resume_projection(&contract, &stop, digest, bytes, sizeof(bytes)) == length + 6 * 8);
	contract.global_epoch = NULL;
	Assert(!ipm_boot_resume_projection(&contract, &stop, digest, bytes, sizeof(bytes)));
}

static void reject_saved(ipm_effect_store_t *store, ipm_resume_candidate_t saved) {
	stop_checks = 0;
	Assert(ipm_boot_recheck_resume(store, &saved) == IpmPolicyReject);
	Assert(!saved.owner && !saved.state.rule && !saved.projection_size && !saved.stop_digest[0]);
	Assert(ipm_boot_effect_stopped(store) && !ipm_boot_query_current(store, store->version));
}

static void check_saved(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate) {
	ipm_resume_candidate_t changed = *candidate;
	changed.owner = NULL;
	reject_saved(store, changed);
	changed = *candidate;
	changed.state.dependencies[0] ^= 1;
	reject_saved(store, changed);
	changed = *candidate;
	changed.state.cost[1]++;
	reject_saved(store, changed);
	changed = *candidate;
	changed.state.facts[0].state++;
	reject_saved(store, changed);
	changed = *candidate;
	changed.projection[6]++;
	reject_saved(store, changed);
	changed = *candidate;
	changed.projection_size = SIZE_MAX;
	reject_saved(store, changed);
	changed = *candidate;
	changed.projection[changed.projection_size - 1] ^= 1;
	reject_saved(store, changed);
	changed = *candidate;
	changed.digests[63] ^= 1;
	reject_saved(store, changed);
	changed = *candidate;
	changed.stop_digest[31] ^= 1;
	reject_saved(store, changed);
	changed = *candidate;
	changed.new_epoch++;
	reject_saved(store, changed);
	changed = *candidate;
	changed.issued ^= 1;
	reject_saved(store, changed);
	changed = *candidate;
	changed.retired ^= 1;
	reject_saved(store, changed);
}

static void check_resume_window(ipm_effect_store_t store, struct stopped_pair *pair) {
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
		.earliest = 12, .latest = 15, .boundary_delay = 1};
	ipm_time_limit_t read = {.clock = {.page = &page}, .deadline = {7, 5, 20}};
	ipm_time_limit_t write = {.clock = {.page = &page}, .deadline = {7, 10, 30}};
	ipm_logical_stop_t stop;
	ipm_resume_candidate_t candidate;
	Assert(ipm_boot_read_stop(&store, &stop));
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyPass);
	Assert(!candidate.deadline.clock_epoch && !candidate.deadline.not_before && !candidate.deadline.expires_at);

	store.limit = &write;
	pair->query.limit = &read;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyPass);
	Assert(candidate.deadline.clock_epoch == 7 && candidate.deadline.not_before == 10 &&
	       candidate.deadline.expires_at == 20);
	uint8_t bytes[2048];
	const uint8_t window[] = {0x83, 7, 10, 20};
	Assert(ipm_boot_resume_state(&candidate, bytes, sizeof(bytes)) > 58);
	Assert(!memcmp(bytes + 54, window, sizeof(window)));

	/* 同じ有効期間なら、照会側と変更側を入れ替えても結果が一致する。 */
	page.sequence++;
	store.limit = &read;
	pair->query.limit = &write;
	stop_checks = 0;
	Assert(ipm_boot_recheck_resume(&store, &candidate) == IpmPolicyPass);
	write.deadline.clock_epoch = 8;
	reject_resume(&store, &candidate);
	write.deadline.clock_epoch = 7;
	write.deadline.not_before = read.deadline.expires_at;
	reject_resume(&store, &candidate);
	Assert(!read.closed && !write.closed);
	pair->query.limit = NULL;
}

static bool approve_candidate(const ipm_resume_candidate_t *candidate) {
	return candidate->stop.boot_epoch == 11 && candidate->stop.version == 3 &&
	       candidate->new_epoch == 8 && candidate->deadline.expires_at == 30;
}

static ipm_effect_store_t *closing_store;

static bool close_during_verification(const ipm_resume_candidate_t *candidate, uint8_t digests[64]) {
	ipm_boot_quarantine(closing_store);
	return accept_table(candidate, digests);
}

static unsigned issue_checks;

static bool approve_issue(const ipm_resume_candidate_t *candidate) {
	issue_checks++;
	return candidate->owner && approve_candidate(candidate);
}

static bool close_during_issue(const ipm_resume_candidate_t *candidate) {
	if (candidate->owner != closing_store) return false;
	ipm_boot_quarantine(closing_store);
	return approve_issue(candidate);
}

static void check_stop_history(ipm_logical_issue_t *slot) {
	const ipm_logical_repair_t *contract = &slot->contract;
	Assert(contract->history == slot && !slot->older);
	for (size_t i = 0; i < 2; i++) {
		ipm_ea01_scope_t *old = &slot->previous[i];
		const ipm_ea01_ref_t id = old->config.controls.records->id;
		Assert(ipm_boot_stopped_control(contract, id) == old);
		Assert(!ipm_boot_stopped_control(contract, old->config.controls.records->target));
		Assert(!ipm_boot_stopped_control(contract, slot->controls[i].id));
		Assert(!ipm_boot_stopped_control(contract, (ipm_ea01_ref_t){id.id, 0}));
		Assert(!ipm_boot_stopped_control(contract, (ipm_ea01_ref_t){id.id, 7}));

		/* 回収後の停止結果だけを返す。過去の権限や未確定の停止先には配送しない。 */
		old->query_closed = false;
		Assert(!ipm_boot_stopped_control(contract, id));
		old->query_closed = true;
	}
}

static void check_reissue(ipm_effect_store_t store, ipm_clock_page_t *page, ipm_resume_candidate_t candidate,
			  const ipm_eap1_status_session_t *session) {
	ipm_logical_repair_t contract = *store.repair;
	ipm_ea01_scope_t read = *contract.queries, write = *contract.effects;
	contract.queries = &read;
	contract.effects = &write;
	store.repair = &contract;
	candidate.owner = &store;
	ipm_logical_issue_t slot = {0};
	Assert(!ipm_boot_issue_resume(&store, &candidate, session, &slot));
	issue_checks = 0;
	contract.authorize_issue = approve_issue;
	Assert(!ipm_boot_issue_resume(&store, &candidate, session, NULL));
	slot.contract.rules = contract.rules;
	Assert(!ipm_boot_issue_resume(&store, &candidate, session, &slot));
	slot.contract.rules = NULL;
	Assert(read.query_closed && write.query_closed && store.version == 3);

	/* 公開済みでも、証票の再生成結果が違う候補は認可に渡さない。 */
	candidate.state.cost[0]++;
	Assert(!ipm_boot_issue_resume(&store, &candidate, session, &slot));
	Assert(!issue_checks && !slot.controls[0].id.generation && !slot.controls[1].id.generation);
	candidate.state.cost[0]--;

	ipm_effect_store_t blocked = store;
	closing_store = &blocked;
	contract.verify_resume = close_during_verification;
	candidate.owner = &blocked;
	page->sequence++;
	Assert(!ipm_boot_issue_resume(&blocked, &candidate, session, &slot));
	Assert(read.query_closed && write.query_closed && !slot.contract.rules);
	Assert(!issue_checks && !slot.previous[0].config.controls.records && !slot.previous[1].config.controls.records);
	closing_store = NULL;

	/* 認可中の再遮断も確定より優先し、予約した記憶域は未使用のまま残す。 */
	blocked = store;
	contract.verify_resume = accept_table;
	closing_store = &blocked;
	contract.authorize_issue = close_during_issue;
	page->sequence++;
	Assert(!ipm_boot_issue_resume(&blocked, &candidate, session, &slot));
	Assert(issue_checks == 1 && read.query_closed && write.query_closed && blocked.version == 3);
	Assert(!slot.contract.rules && !slot.controls[0].id.generation && !slot.controls[1].id.generation);
	Assert(!slot.previous[0].config.controls.records && !slot.previous[1].config.controls.records);

	closing_store = NULL;
	issue_checks = 0;
	contract.authorize_issue = approve_issue;
	candidate.owner = &store;
	page->sequence++;
	Assert(ipm_boot_issue_resume(&store, &candidate, session, &slot));
	Assert(issue_checks == 1);
	Assert(!read.query_closed && !write.query_closed && ipm_boot_query_current(&store, 4));
	Assert(read.retired_through == 4 && write.retired_through == 25);
	Assert(ipm_issue_open(&slot.controls[0].boundary) && !slot.controls[0].boundary.issued);
	Assert(ipm_issue_open(&slot.controls[1].boundary) && !slot.controls[1].boundary.issued);
	Assert(slot.previous[0].config.controls.records->boundary.cutoff == 2);
	Assert(slot.previous[1].config.controls.records->boundary.cutoff == 5);
	Assert(read.config.controls.records->target.generation == 8 && write.config.controls.records->id.generation == 8);
	Assert(slot.previous[0].config.controls.records->closed && slot.previous[1].config.controls.records->closed);
	Assert(slot.previous[0].config.controls.records->id.generation == 1);
	check_stop_history(&slot);
	Assert(!ipm_boot_issue_resume(&store, &candidate, session, &slot));
}

static void check_adoption(ipm_effect_store_t store, ipm_clock_page_t *page,
			   ipm_resume_candidate_t candidate, const ipm_eap1_status_session_t *session) {
	ipm_logical_repair_t contract = *store.repair;
	store.repair = &contract;
	candidate.owner = &store;
	contract.seal_resume = NULL;
	contract.measure = NULL;
	Assert(!ipm_boot_adopt_resume(&store, &candidate, session));
	contract.verify_resume = reject_table;
	Assert(!ipm_boot_adopt_resume(&store, &candidate, session));
	Assert(store.version == 3 && store.repair_epoch == 7 && !store.issue_epoch);

	/* mBoot の照合中に再遮断された分岐では、旧版を維持する。 */
	ipm_effect_store_t blocked = store;
	closing_store = &blocked;
	contract.verify_resume = close_during_verification;
	candidate.owner = &blocked;
	page->sequence++;
	Assert(!ipm_boot_adopt_resume(&blocked, &candidate, session));
	Assert(blocked.version == 3 && blocked.repair_serial == 2 && ipm_boot_effect_stopped(&blocked));
	closing_store = NULL;

	contract.verify_resume = accept_table;
	candidate.owner = &store;
	page->sequence++;
	Assert(ipm_boot_adopt_resume(&store, &candidate, session));
	Assert(store.version == 4 && store.issue_epoch == 8 && !store.repair_serial && !store.repair_epoch);
	Assert(store.current.dependencies[0] && store.current.cost[1]);
	Assert(store.issued == candidate.issued && store.retired == candidate.retired);
	Assert(!ipm_boot_adopt_resume(&store, &candidate, session));
	Assert(!ipm_boot_query_current(&store, 4) && ipm_boot_effect_stopped(&store));

	ipm_logical_stop_t next;
	Assert(ipm_boot_read_stop(&store, &next));
	Assert(next.stop_revision == candidate.stop.stop_revision + 1 && next.version == 4);
	Assert(next.query_ack == candidate.stop.query_ack && next.effect_ack == candidate.stop.effect_ack);
	Assert(!next.repair_epoch && !next.repair_serial);

	/* 同じ操作と対象でも、再開前の世代では次の修復を開始できない。 */
	const uint8_t args[] = {0x82, 0, 1};
	const ipm_ea01_submit_t request = {
		.operation = contract.operation->name, .version = 1, .arguments = {args, sizeof(args)},
		.serial = 1, .principal = {6, 1}, .authority = {44, 1}};
	contract.closed = stopped;
	contract.authorize = permitted;
	stop_checks = authorization_checks = 0;
	Assert(ipm_boot_repair(&store, 7, &next, &request) == IpmPolicyReject);
	Assert(!stop_checks && !authorization_checks && store.version == 4);

	page->sequence++;
	stopped_epoch = 8;
	const ipm_policy_result_t repaired = ipm_boot_repair(&store, 8, &next, &request);
	stopped_epoch = 7;
	Assert(repaired == IpmPolicyPass);
	Assert(store.version == 5 && store.repair_epoch == 8 && store.repair_serial == 1);
	Assert(ipm_boot_effect_stopped(&store) && !ipm_boot_query_current(&store, 5));
}

static void check_resume_frame(ipm_effect_store_t *store, ipm_logical_repair_t *binding,
			       ipm_clock_page_t *page, const ipm_resume_candidate_t *candidate) {
	ipm_eap1_status_session_t session;
	Assert(ipm_eap1_status_bind(&session, (ipm_eap1_peer_t){LogicalStatus, 1}) == IpmEap1StatusOk);
	session.boot_epoch = 11;
	session.observed = (ipm_eap1_state_t){.boot_epoch = 11, .generation = 3, .gate_closed = true};
	uint8_t frame[IpmEap1PublishFrameCapacity] = {0};
	size_t length = 1;
	Assert(!ipm_boot_begin_resume(store, candidate, &session, frame, sizeof(frame), &length));
	Assert(!length && !session.pending_sequence);

	binding->authorize_resume = approve_candidate;
	session.peer.endpoint++;
	Assert(!ipm_boot_begin_resume(store, candidate, &session, frame, sizeof(frame), &length));
	session.peer.endpoint--;
	session.observed.gate_closed = false;
	Assert(!ipm_boot_begin_resume(store, candidate, &session, frame, sizeof(frame), &length));
	session.observed.gate_closed = true;

	page->sequence++;
	stop_checks = 0;
	Assert(!ipm_boot_begin_resume(store, candidate, &session, frame, 1, &length));
	Assert(!length && !frame[0] && session.next_sequence == 1 && !session.publication_unknown);
	page->sequence++;
	stop_checks = 0;
	Assert(ipm_boot_begin_resume(store, candidate, &session, frame, sizeof(frame), &length));
	binding->authorize_resume = NULL;
	Assert(session.pending_kind == IpmEap1Publish && session.publication_unknown);
	const uint8_t deadline[] = {0x83, 7, 10, 0x18, 30};
	Assert(length == IpmFrameHeaderSize + 78 + sizeof(deadline));
	Assert(!memcmp(frame + length - sizeof(deadline), deadline, sizeof(deadline)));

	ipm_eap1_status_session_t closing = session;
	ipm_effect_store_t isolated = *store;
	ipm_resume_candidate_t saved = *candidate;
	saved.owner = &isolated;
	saved.digests[32]++;
	Assert(!ipm_boot_withdraw_resume(&isolated, &saved, &closing, frame, sizeof(frame), &length));
	Assert(!length && isolated.access == store->access && closing.pending_kind == IpmEap1Publish);
	saved.digests[32]--;
	Assert(ipm_boot_withdraw_resume(&isolated, &saved, &closing, frame, sizeof(frame), &length));
	Assert(closing.pending_kind == IpmEap1CloseGate && closing.publication_unknown);
	Assert(ipm_boot_effect_stopped(&isolated) && isolated.access != store->access);

	/* 応答消失時は同じ候補を送らず、公開された二つのダイジェストを照合する。 */
	ipm_eap1_status_cancel(&session);
	Assert(!ipm_boot_resume_closed(&session, &candidate->stop));
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &length) == IpmEap1StatusOk);
	uint8_t state[83] = {0x82, 0, 0x88, 11, 4, 0x82, 0x18, 25, 8, 0x58, 32,
			     [43] = 0x82, 0x18, 26, 8, 0x58, 32, [81] = 0xf4, 0xf4};
	memcpy(state + 11, candidate->digests, 32);
	memcpy(state + 49, candidate->digests + 32, 32);
	ipm_write_frame_header(frame, 'P', IpmEap1Reply, sizeof(state), session.pending_sequence);
	memcpy(frame + IpmFrameHeaderSize, state, sizeof(state));
	ipm_eap1_status_reply_t reply;
	Assert(ipm_eap1_status_accept(&session, session.peer, frame, IpmFrameHeaderSize + sizeof(state),
				      &reply) == IpmEap1StatusOk);
	Assert(reply.publication_confirmed && ipm_eap1_publication_matches(&session));
	Assert(ipm_boot_resume_published(&session, candidate));
	check_adoption(*store, page, *candidate, &session);
	check_reissue(*store, page, *candidate, &session);
	Assert(!ipm_boot_resume_closed(&session, &candidate->stop));

	ipm_resume_candidate_t other = *candidate;
	other.digests[63]++;
	Assert(!ipm_boot_resume_published(&session, &other));
	other = *candidate;
	other.new_epoch++;
	Assert(!ipm_boot_resume_published(&session, &other));
	ipm_effect_store_t retired = *store;
	other = *candidate;
	other.owner = &retired;
	Assert(!ipm_boot_retire_resume(&retired, &other, &session));
	session.observed.gate_closed = true;
	Assert(ipm_eap1_publication_matches(&session));
	Assert(!ipm_boot_resume_published(&session, candidate));
	Assert(!ipm_boot_retire_resume(&retired, &other, &session));
	ipm_boot_quarantine(&retired);
	other.stop.effect_ack--;
	Assert(!ipm_boot_retire_resume(&retired, &other, &session));
	other.stop.effect_ack++;
	other.digests[0]++;
	Assert(!ipm_boot_retire_resume(&retired, &other, &session));
	other.digests[0]--;
	Assert(ipm_boot_retire_resume(&retired, &other, &session));
	Assert(!ipm_boot_retire_resume(&retired, &other, &session));
	Assert(retired.version == 4 && retired.issue_epoch == 8 && !retired.repair_epoch);
	Assert(!retired.current.dependencies[0] && !retired.current.cost[1]);
	Assert(ipm_boot_effect_stopped(&retired) && !ipm_boot_query_current(&retired, 4));
	Assert(ipm_boot_effect_stopped(store) && store->version == 3);
}

static void check_resume_candidate(ipm_effect_store_t store, ipm_logical_repair_t binding) {
	binding.measure = inspect_resume;
	binding.seal_resume = accept_table;
	binding.global_epoch = global_epoch;
	expected_query_ack = 3;
	struct stopped_pair pair;
	bind_stops(&pair, &binding);
	binding.queries = binding.effects = NULL;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	pair.queries.query_closed = pair.effects.query_closed = false;
	pair.read.closed = pair.write.closed = false;
	pair.read.phase = pair.write.phase = IpmEa01ControlBlocked;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.effects, &pair.queries));
	pair.write.id = pair.read.id;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	Assert(!binding.gates && !binding.queries && !binding.effects);
	pair.write.id.id = BootEffectControl;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	pair.read.boundary = pair.write.boundary = (ipm_issue_boundary_t){0};
	pair.queries.config.reference_epoch = 10;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	pair.queries.config.reference_epoch = binding.boot_epoch;
	pair.effects.config.reference_epoch = 10;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	pair.effects.config.reference_epoch = binding.boot_epoch;

	pair.effects.config.envelopes = (uint8_t *)&pair.read;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	pair.effects.config.envelopes = pair.request;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	Assert(!binding.gates && !binding.queries && !binding.effects);
	pair.effects.config.envelopes = pair.effect_request;
	Assert(ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	Assert(binding.gate_count == 2 && binding.gates);
	if (!binding.gates) return;
	Assert(!ipm_boot_bind_scopes(&binding, &pair.queries, &pair.effects));
	pair.queries.query_closed = pair.effects.query_closed = true;
	pair.read.closed = pair.write.closed = true;
	pair.read.phase = pair.write.phase = IpmEa01ControlStopped;
	pair.read.boundary = (ipm_issue_boundary_t){2, 2, IpmStopRequested};
	pair.write.boundary = (ipm_issue_boundary_t){5, 5, IpmStopRequested};
	store.repair = &binding;
	ipm_resume_candidate_t candidate = {0};

	/* 完了した修復とは異なる起動、または片方の ACK の巻き戻しを受け付けない。 */
	binding.boot_epoch++;
	reject_resume(&store, &candidate);
	binding.boot_epoch--;
	reject_resume(&store, &candidate);
	pair.effects.retired_through = 25;
	pair.queries.retired_through--;
	reject_resume(&store, &candidate);
	pair.queries.retired_through++;

	/* 片側の停止、別世代の証拠、未回収の要求は受け付けない。 */
	ipm_logical_stop_t stop;
	Assert(ipm_boot_read_stop(&store, &stop) && stop.query_ack == 3 && stop.effect_ack == 25);
	pair.write.phase = IpmEa01ControlDraining;
	Assert(!ipm_boot_read_stop(&store, &stop) && !stop.boot_epoch);
	reject_resume(&store, &candidate);
	pair.write.phase = IpmEa01ControlStopped;
	pair.read.id.generation++;
	reject_resume(&store, &candidate);
	pair.read.id.generation--;

	/* 両側の番号が一致していても起動契約にない世代は使わない。 */
	pair.queries.config.scope.generation = pair.read.id.generation = pair.read.target.generation = 2;
	pair.effects.config.scope.generation = pair.write.id.generation = pair.write.target.generation = 2;
	reject_resume(&store, &candidate);
	pair.queries.config.scope.generation = pair.read.id.generation = pair.read.target.generation = 1;
	pair.effects.config.scope.generation = pair.write.id.generation = pair.write.target.generation = 1;

	pair.read.boundary.cutoff--;
	Assert(!ipm_boot_read_stop(&store, &stop));
	pair.read.boundary.cutoff++;
	pair.write.boundary.causes = 0;
	Assert(!ipm_boot_read_stop(&store, &stop));
	pair.write.boundary.causes = IpmStopRequested;
	pair.grant.uncertain = true;
	reject_resume(&store, &candidate);
	pair.grant.uncertain = false;
	pair.grant.issued.bytes = 1;
	reject_resume(&store, &candidate);
	pair.grant.issued.bytes = 0;
	pair.change.serial = 1;
	reject_resume(&store, &candidate);
	pair.change.serial = 0;
	pair.queries.query_closed = false;
	reject_resume(&store, &candidate);
	pair.queries.query_closed = true;
	binding.context = &binding;
	reject_resume(&store, &candidate);
	binding.context = &pair;

	/* 最終確認時の停止撤回と、並行する再遮断を区別する。 */
	ipm_certificates_t registry = initial;
	binding.registry = changed_registry = &registry;
	reject_resume(&store, &candidate);
	Assert(!registry.rule);
	changed_registry = NULL;
	binding.registry = &initial;

	changed_ack = &pair.queries;
	reject_resume(&store, &candidate);
	changed_ack = NULL;
	Assert(pair.queries.retired_through == 4);
	expected_query_ack = 4;

	changed_stop = &pair.write;
	reject_resume(&store, &candidate);
	Assert(pair.write.phase == IpmEa01ControlDraining);
	changed_stop = NULL;
	pair.write.phase = IpmEa01ControlStopped;
	interrupt_review = &store;
	reject_resume(&store, &candidate);
	interrupt_review = NULL;

	store.current.facts[1].state = 0;
	reject_resume(&store, &candidate);
	store.current.facts[1].state = 1;

	/* 片側の制御だけでは再開しない。表の作成途中の失敗でも全行を破棄する。 */
	const ipm_resume_gate_t *registered = binding.gates;
	ipm_resume_gate_t gates[] = {registered[0], registered[1]};
	binding.gates = NULL;
	reject_resume(&store, &candidate);
	binding.gates = gates;
	gates[1].gate.id = gates[0].gate.id;
	reject_resume(&store, &candidate);
	gates[1].gate.id = BootEffectScope;
	gates[1].control = gates[0].control;
	reject_resume(&store, &candidate);
	gates[1].control = (ipm_ea01_ref_t){BootEffectControl, 2};
	reject_resume(&store, &candidate);
	gates[1].control.generation = 1;
	binding.gate_count = 1;
	reject_resume(&store, &candidate);
	Assert(!candidate.projection_size && !candidate.projection[0]);
	binding.gate_count = 2;
	binding.gates = registered;
	check_resume_window(store, &pair);

	/* 変更が無期限の場合でも照会の期限は独立して検査する。 */
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
		.earliest = 10, .latest = 20, .boundary_delay = 2};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {7, 10, 20}};
	pair.query.limit = &limit;
	reject_resume(&store, &candidate);
	Assert(limit.closed);

	ipm_time_limit_t shared = {.clock = {.page = &page}, .deadline = {7, 10, 30}};
	store.limit = pair.query.limit = &shared;

	/* 証票を新しく作っても元の記録と閉鎖状態は変えない。 */
	store.current.dependencies[0] = 0;
	store.current.cost[1] = 0;
	stop_checks = 0;
	Assert(ipm_boot_read_stop(&store, &stop));
	ipm_logical_stop_t stale = stop;
	stale.repair_epoch++;
	Assert(ipm_boot_prepare_resume(&store, 7, &stale, &candidate) == IpmPolicyReject);
	stale = stop;
	stale.repair_serial++;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stale, &candidate) == IpmPolicyReject);
	stale = stop;
	stale.targets ^= 1;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stale, &candidate) == IpmPolicyReject);
	stale = stop;
	stale.operation_index++;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stale, &candidate) == IpmPolicyReject);
	binding.measure = reject_measurement;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyReject);
	Assert(!candidate.owner && !candidate.stop_digest[0] && !candidate.stop_digest[31]);
	binding.measure = NULL;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyReject);
	binding.measure = inspect_resume;
	binding.seal_resume = NULL;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyReject);
	Assert(!candidate.owner && !candidate.projection_size);
	binding.seal_resume = reject_table;
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyReject);
	Assert(!candidate.owner && !candidate.projection_size && !candidate.stop_digest[0]);
	binding.seal_resume = accept_table;
	stop_checks = 0;
	stale = stop;
	stale.query_ack--;
	Assert(ipm_boot_prepare_resume(&store, 7, &stale, &candidate) == IpmPolicyReject);
	Assert(!candidate.owner && !candidate.stop.boot_epoch && !shared.clock.sampled);
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyPass);
	Assert(candidate.owner == &store && candidate.stop.version == 3 && candidate.repair_serial == 2);
	check_projection(&candidate);
	check_projection_limits(binding, &candidate);
	Assert(candidate.stop.repair_epoch == candidate.old_epoch && candidate.stop.targets == binding.targets);
	Assert(candidate.stop_digest[0] == stop.stop_revision && candidate.stop_digest[31] == stop.stop_revision);
	Assert(candidate.stop.boot_epoch == 11 && candidate.old_epoch == 7 && candidate.new_epoch == 8);
	Assert(candidate.stop.query_control.id == BootQueryControl && candidate.stop.effect_control.id == BootEffectControl);
	Assert(candidate.stop.query_ack == 4 && candidate.stop.effect_ack == 25);
	Assert(candidate.issued == store.issued && candidate.retired == store.retired);
	Assert(candidate.state.dependencies[0] && candidate.state.cost[1]);
	Assert(ipm_same_projection(&candidate.state, &store.current));
	Assert(!store.current.dependencies[0] && !store.current.cost[1]);
	Assert(!ipm_boot_query_current(&store, 3) && ipm_boot_effect_stopped(&store));

	check_saved(&store, &candidate);
	Assert(candidate.deadline.clock_epoch == 7 && candidate.deadline.not_before == 10 &&
	       candidate.deadline.expires_at == 30);

	/* 時刻が有効でも、固定した期限が変わった候補は使わない。 */
	ipm_resume_candidate_t altered = candidate;
	altered.deadline.expires_at++;
	page.sequence++;
	reject_saved(&store, altered);

	/* 保存中に片側だけ期限切れになった場合と、時計が進まない場合を区別する。 */
	ipm_time_limit_t stalled = shared;
	store.limit = pair.query.limit = &stalled;
	reject_saved(&store, candidate);
	Assert(stalled.closed && stalled.clock.failed);

	ipm_time_limit_t expired = shared;
	expired.deadline.expires_at = 20;
	store.limit = &shared;
	pair.query.limit = &expired;
	page.sequence++;
	reject_saved(&store, candidate);
	Assert(expired.closed && !expired.clock.failed && !shared.closed);

	pair.query.limit = &shared;
	page.sequence++;
	stop_checks = 0;
	Assert(ipm_boot_recheck_resume(&store, &candidate) == IpmPolicyPass);
	Assert(candidate.owner == &store && ipm_boot_effect_stopped(&store));
	Assert(!ipm_boot_query_current(&store, 3) && store.version == 3);

	check_resume_frame(&store, &binding, &page, &candidate);

	/* 変更だけを再遮断しても、旧候補の停止証拠は使い回せない。 */
	ipm_boot_close_effect(&store);
	reject_saved(&store, candidate);
	stop_checks = 0;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyReject);
	Assert(!candidate.owner && !candidate.state.rule);
	const uint8_t empty[32] = {0};
	Assert(!memcmp(candidate.stop_digest, empty, sizeof(empty)));
	Assert(ipm_boot_read_stop(&store, &stop));
	stop_checks = 0;
	page.sequence++;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyPass);

	page.sequence++;
	interrupt_review = &store;
	reject_saved(&store, candidate);
	interrupt_review = NULL;
	Assert(stop_checks == 2);
	Assert(ipm_boot_read_stop(&store, &stop));

	ipm_effect_store_t exhausted = store;
	exhausted.access = ((uint64_t)(UINT32_MAX - 1) << 32) | (uint32_t)store.access;
	ipm_boot_quarantine(&exhausted);
	ipm_boot_quarantine(&exhausted);
	Assert((exhausted.access >> 32) == UINT32_MAX && ipm_boot_effect_stopped(&exhausted));
	Assert(!ipm_boot_read_stop(&exhausted, &stale) && !stale.boot_epoch);
	Assert(!ipm_boot_query_current(&exhausted, exhausted.version));
	Assert(ipm_boot_prepare_resume(&exhausted, 7, &stop, &candidate) == IpmPolicyReject);

	stop.version = 2;
	Assert(ipm_boot_prepare_resume(&store, 7, &stop, &candidate) == IpmPolicyReject);
	Assert(!candidate.owner && !candidate.state.rule && !candidate.old_epoch);
}

/* ホストでは計測に渡す正準バイト列を検査する。SHA-256 は VM で mBoot に依頼する。 */
static bool inspect_stop(const uint8_t *bytes, size_t length, uint8_t *out) {
	const uint8_t expected[] = {
		0x8a, 0x6b, 'i', 'p', 'm', '.', 's', 't', 'o', 'p', '.', 'v', '4',
		11, 2, 1, 0, 0, (uint8_t)rules.repair_index, 3, 0x87, 21, 1, 20, 1, 3, 2, 1,
		0x87, 22, 1, 0x18, 24, 1, 23, 5, 1};
	Assert(length == sizeof(expected) && !memcmp(bytes, expected, sizeof(expected)));
	memset(out, 0x5a, 32);
	if (interrupt_review) ipm_boot_quarantine(interrupt_review);
	return true;
}

static void check_stop_measurement(ipm_effect_store_t store) {
	ipm_logical_repair_t binding = *store.repair;
	binding.measure = inspect_stop;
	store.repair = &binding;
	ipm_logical_stop_t stop;
	uint8_t digest[32], cleared[32] = {0};
	Assert(ipm_boot_read_stop(&store, &stop));
	Assert(ipm_boot_measure_stop(&store, &stop, digest));
	Assert(digest[0] == 0x5a && digest[31] == 0x5a);

	/* mBoot が同じ版の閉鎖を返しても、照会中に再遮断された記録は通知しない。 */
	ipm_eap1_status_session_t session;
	Assert(ipm_eap1_status_bind(&session, (ipm_eap1_peer_t){LogicalStatus, 1}) == IpmEap1StatusOk);
	session.boot_epoch = stop.boot_epoch;
	session.observed = (ipm_eap1_state_t){
		.boot_epoch = stop.boot_epoch, .generation = stop.version, .gate_closed = true};
	Assert(ipm_boot_confirm_stop(&store, &session, &stop));
	ipm_effect_store_t interrupted = store;
	ipm_boot_quarantine(&interrupted);
	Assert(ipm_boot_resume_closed(&session, &stop));
	Assert(!ipm_boot_confirm_stop(&interrupted, &session, &stop));

	ipm_logical_stop_t changed = stop;
	changed.query_ack++;
	Assert(!ipm_boot_confirm_stop(&store, &session, &changed));
	changed = stop;
	changed.targets ^= 1;
	Assert(!ipm_boot_confirm_stop(&store, &session, &changed));
	session.observed.gate_closed = false;
	Assert(!ipm_boot_confirm_stop(&store, &session, &stop));

	interrupt_review = &store;
	Assert(!ipm_boot_measure_stop(&store, &stop, digest));
	interrupt_review = NULL;
	Assert(!memcmp(digest, cleared, sizeof(digest)));
	Assert(!ipm_boot_measure_stop(&store, &stop, digest));
	Assert(ipm_boot_effect_stopped(&store) && store.version == 1 && !store.repair_serial);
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
	const uint64_t targets = logical_bit(32) | logical_bit(33);
	Assert(!ipm_boot_register_repair(&rules, request.operation, 0));
	Assert(ipm_boot_register_repair(&rules, request.operation, targets));
	Assert(!ipm_boot_register_repair(&rules, request.operation, targets));

	ipm_logical_repair_t contract = {0};
	ipm_effect_store_t store = {.version = 1}, snapshot;
	const ipm_fact_t facts[] = {
		{.ref = {32, 1}, .kind = IpmLogical}, {.ref = {33, 1}, .kind = IpmLogical}};
	Assert(ipm_certify(&store.current, facts, 2, active));
	Assert(ipm_boot_bind_repair(&store, &contract, &rules, request.operation, targets, (ipm_cbor_span_t){0}));
	struct stopped_pair pair;
	bind_stops(&pair, &contract);
	contract.registry = &initial;
	contract.closed = check_closure;
	contract.authorize = permitted;

	Assert(ipm_boot_check_resume(&rules, &store.current, &store.current) == IpmPolicyReject);
	Assert(ipm_boot_apply(&rules, &store, &request, contract.targets) == IpmPolicyReject);
	Assert(!ipm_boot_query_current(&store, 0));
	Assert(!ipm_boot_query_current(&store, 2));
	Assert(ipm_boot_query_current(&store, 1));

	ipm_boot_close_effect(&store);
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	Assert(ipm_boot_snapshot(&store, &snapshot));
	Assert(ipm_boot_query_current(&store, snapshot.version));
	ipm_boot_quarantine(&store);
	Assert(!ipm_boot_query_current(&store, snapshot.version));
	Assert(!ipm_boot_snapshot(&store, &snapshot));
	Assert(repair_at(&store, 6, 1, &request) == IpmPolicyReject);
	request.principal.id = 1;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	request.principal.id = 6;
	request.authority.generation++;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	request.authority.generation--;
	request.version++;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	request.version--;
	Assert(!store.repair_serial && store.version == 1);

	/* 同じ判定結果でも、起動時と異なる Core 規則を修復に使わない。 */
	ipm_effect_store_t other = store;
	other.current.rule = another_rule;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&other, 7, 1, &request) == IpmPolicyReject);
	Assert(!other.repair_serial && other.version == 1);

	/* 修復後に上書きされる値でも、修復前の Core 条件違反を見逃さない。 */
	other = store;
	other.current.facts[0].state = 13;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&other, 7, 1, &request) == IpmPolicyReject);
	Assert(!other.repair_serial && other.version == 1);

	/* 同じ版でも、通知した停止記録と申請の前提が異なれば認可しない。 */
	check_stop_measurement(store);
	ipm_logical_stop_t notice;
	Assert(ipm_boot_read_stop(&store, &notice));
	stop_checks = authorization_checks = 0;
	Assert(ipm_boot_repair(&store, 7, NULL, &request) == IpmPolicyInvalid);
	notice.boot_epoch++;
	Assert(ipm_boot_repair(&store, 7, &notice, &request) == IpmPolicyReject);
	notice.boot_epoch--;
	notice.query_control.generation++;
	Assert(ipm_boot_repair(&store, 7, &notice, &request) == IpmPolicyReject);
	Assert(!authorization_checks && store.version == 1 && !store.repair_serial);
	notice.query_control.generation--;
	stop_checks = 0;
	notice.effect_control.id = BootQueryControl;
	Assert(ipm_boot_repair(&store, 7, &notice, &request) == IpmPolicyReject);
	notice.effect_control.id = BootEffectControl;
	notice.query_ack++;
	Assert(ipm_boot_repair(&store, 7, &notice, &request) == IpmPolicyReject);
	Assert(!authorization_checks && !store.repair_serial && !store.repair_boot_epoch);
	notice.query_ack--;

	/* 同じ起動・版・ACK でも、再遮断前の通知では認可に進まない。 */
	ipm_boot_quarantine(&store);
	stop_checks = authorization_checks = 0;
	Assert(ipm_boot_repair(&store, 7, &notice, &request) == IpmPolicyReject);
	Assert(!stop_checks && !authorization_checks && store.version == 1 && !store.repair_serial);
	const uint32_t previous = notice.stop_revision;
	Assert(ipm_boot_read_stop(&store, &notice) && notice.stop_revision == previous + 1);

	/* 変更の回収記録が検査中に進んだ場合は新しい証拠でやり直す。 */
	changed_ack = &pair.effects;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	changed_ack = NULL;
	Assert(pair.effects.retired_through == 24 && store.version == 1 && !store.repair_serial);
	stop_checks = authorization_checks = 0;
	Assert(ipm_boot_repair(&store, 7, &notice, &request) == IpmPolicyReject);
	Assert(!authorization_checks && store.version == 1 && !store.repair_serial);

	/* 確定前に実資源の証明が失効した場合は申請番号も消費しない。 */
	ipm_certificates_t registry = initial;
	contract.registry = changed_registry = &registry;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	Assert(!registry.rule && !store.repair_serial && store.version == 1 && !store.current.facts[0].state);
	changed_registry = NULL;
	contract.registry = &initial;

	/* 最終確認時に停止証拠または認可が失われた場合は確定しない。 */
	stop_checks = 1;
	authorization_checks = 0;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	Assert(stop_checks == 3 && authorization_checks == 2);
	stop_checks = 0;
	authorization_checks = 1;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);

	Assert(stop_checks == 1 && authorization_checks == 3);
	Assert(!store.repair_serial && store.version == 1 && !store.current.facts[0].state);

	/* 資源制約、操作制約、先行する偽の後の評価障害を区別する。 */
	stop_checks = authorization_checks = 0;
	args[2] = 9;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	args[2] = 16;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	stop_checks = authorization_checks = 0;
	args[1] = 1;
	args[2] = 8;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyError);
	Assert(store.version == 1 && store.current.facts[1].state == 0 && !store.repair_serial);

	stop_checks = authorization_checks = 0;
	args[1] = 0;
	args[2] = 1;

	/* 最後の停止確認中に再遮断された場合、変更も申請番号も確定しない。 */
	interrupt_review = &store;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	interrupt_review = NULL;
	Assert(!store.repair_serial && store.version == 1 && !store.current.facts[0].state);
	Assert(!ipm_boot_snapshot(&store, &snapshot));

	stop_checks = authorization_checks = 0;
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyPass);
	Assert(store.version == 2 && store.current.facts[0].state == 1);

	/* 再利用した出力先に以前の証票を残さず、入力と同一のときは元の状態を保つ。 */
	ipm_certificates_t rebuilt = initial;
	Assert(ipm_boot_rebuild_repaired(NULL, &store.current, &rebuilt) == IpmPolicyInvalid);
	Assert(!rebuilt.rule && !rebuilt.count);
	rebuilt = initial;
	Assert(ipm_boot_rebuild_repaired(&rules, &store.current, &rebuilt) == IpmPolicyReject);
	Assert(!rebuilt.rule && !rebuilt.count);
	Assert(ipm_boot_rebuild_repaired(&rules, &store.current, &store.current) == IpmPolicyInvalid);
	Assert(store.current.rule == active && store.current.count == 2);

	stop_checks = 0;
	Assert(ipm_boot_review_repaired(&store, 7, 2) == IpmPolicyReject);
	Assert(stop_checks == 1);
	Assert(!ipm_boot_snapshot(&store, &snapshot));
	Assert(ipm_boot_check_resume(&rules, &store.current, &store.current) == IpmPolicyReject);

	stop_checks = authorization_checks = 0;
	args[1] = 1;
	Assert(repair_at(&store, 7, 2, &request) == IpmPolicyReject);
	request.serial++;

	/* 申請番号を進めても、更新前の版や未公開の版は認可の対象にしない。 */
	Assert(repair_at(&store, 7, 0, &request) == IpmPolicyInvalid);
	Assert(repair_at(&store, 7, 1, &request) == IpmPolicyReject);
	Assert(repair_at(&store, 7, 3, &request) == IpmPolicyReject);
	Assert(!stop_checks && !authorization_checks && store.repair_serial == 1);
	Assert(store.version == 2 && !store.current.facts[1].state);

	/* 新しい停止証拠が有効でも、修復の途中で世代を付け替えない。 */
	stopped_epoch = 8;
	Assert(repair_at(&store, 8, 2, &request) == IpmPolicyReject);
	Assert(!stop_checks && !authorization_checks && store.version == 2);
	stopped_epoch = 7;

	/* 登録表と契約の両方が同じ範囲に変わっても初回の対象を広げない。 */
	contract.targets = rules.repair_targets = targets | logical_bit(34);
	Assert(!ipm_boot_read_stop(&store, &notice));
	Assert(repair_at(&store, 7, 2, &request) == IpmPolicyReject);
	Assert(!authorization_checks && store.repair_serial == 1);
	contract.targets = rules.repair_targets = targets;

	/* 二段目の評価前に、初回修復からの停止記録の連続性を検査する。 */
	stop_checks = authorization_checks = 0;
	contract.boot_epoch++;
	other = store;
	Assert(repair_at(&other, 7, 2, &request) == IpmPolicyReject);
	contract.boot_epoch--;
	stop_checks = authorization_checks = 0;
	pair.effects.retired_through--;
	other = store;
	Assert(repair_at(&other, 7, 2, &request) == IpmPolicyReject);
	Assert(!authorization_checks && other.version == 2 && other.repair_serial == 1);
	pair.effects.retired_through = 25;
	stop_checks = authorization_checks = 0;
	Assert(repair_at(&store, 7, 2, &request) == IpmPolicyPass);
	Assert(store.version == 3 && store.current.facts[1].state == 1);
	Assert(ipm_boot_rebuild_repaired(&rules, &store.current, &rebuilt) == IpmPolicyPass);
	Assert(ipm_same_projection(&store.current, &rebuilt));
	Assert(store.repair_boot_epoch == 11 && store.repair_query_ack == 3 && store.repair_effect_ack == 25);
	Assert(ipm_boot_check_resume(&rules, &store.current, &store.current) == IpmPolicyPass);

	stop_checks = 0;
	Assert(ipm_boot_review_repaired(&store, 7, 2) == IpmPolicyReject);
	Assert(ipm_boot_review_repaired(&store, 6, 3) == IpmPolicyReject);
	stopped_epoch = 8;
	Assert(ipm_boot_review_repaired(&store, 8, 3) == IpmPolicyReject);
	stopped_epoch = 7;
	Assert(!stop_checks);

	/* 検査中の再遮断と、確定直前に停止証拠が失われる場合を分ける。 */
	interrupt_review = &store;
	Assert(ipm_boot_review_repaired(&store, 7, 3) == IpmPolicyReject);
	interrupt_review = NULL;
	Assert(stop_checks == 2 && !ipm_boot_snapshot(&store, &snapshot));
	stop_checks = 1;
	Assert(ipm_boot_review_repaired(&store, 7, 3) == IpmPolicyReject);
	Assert(stop_checks == 3);

	stop_checks = 0;
	Assert(ipm_boot_review_repaired(&store, 7, 3) == IpmPolicyPass);
	Assert(stop_checks == 2 && store.version == 3 && store.repair_serial == 2);
	Assert(!ipm_boot_snapshot(&store, &snapshot) && ipm_boot_effect_stopped(&store));

	check_resume_candidate(store, contract);

	/* 次の版を表せない状態や期限に達した状態でも閉鎖を保持する。 */
	ipm_effect_store_t exhausted = store;
	exhausted.version = UINT64_MAX;
	stop_checks = 0;
	Assert(ipm_boot_review_repaired(&exhausted, 7, UINT64_MAX) == IpmPolicyLimit);
	Assert(ipm_boot_review_repaired(&exhausted, 7, UINT64_MAX) == IpmPolicyReject);
	Assert(!ipm_boot_snapshot(&exhausted, &snapshot));

	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
		.earliest = 10, .latest = 20, .boundary_delay = 2};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {7, 10, 20}};
	store.limit = &limit;
	stop_checks = 0;
	Assert(ipm_boot_review_repaired(&store, 7, 3) == IpmPolicyReject);
	Assert(limit.closed && store.version == 3 && store.repair_serial == 2);
	Assert(!ipm_boot_snapshot(&store, &snapshot));
}

static void automatic_retirement(void) {
	const uint64_t item = logical_bit(32), first = logical_bit(33), second = logical_bit(34);
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(batch(&store, "::ipm::Ops::gen", item | first, 0, 7) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::use", item | second, 0, 0) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::cut", item | first, 0, 0) == IpmPolicyPass);
	Assert(store.version == 3 && store.retired == first && store.current.count == 3);

	/* 最後の参照解除には、対象の権限と署名済みの書込み宣言が両方必要。 */
	Assert(batch(&store, "::ipm::Ops::zap", second, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::cut", item | second, 0, 0) == IpmPolicyReject);
	Assert(store.version == 3 && store.retired == first && store.current.count == 3);
	Assert(batch(&store, "::ipm::Ops::zap", item | second, 0, 0) == IpmPolicyPass);
	Assert(store.version == 4 && store.retired == (item | first | second));
	Assert(store.current.count == initial.count);
	Assert(batch(&store, "::ipm::Ops::gen", item | first, 0, 7) == IpmPolicyReject);

	/* 資源制約が破棄を拒否した場合、参照の解除も確定しない。 */
	store = (ipm_effect_store_t){.current = initial};
	Assert(batch(&store, "::ipm::Ops::gen", item | first, 0, 12) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::zap", item | first, 0, 0) == IpmPolicyReject);
	Assert(store.version == 1 && !store.retired && store.current.count == 3);
}

static void weak_retirement(void) {
	const uint64_t both = logical_bit(32) | logical_bit(33);
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(batch(&store, "::ipm::Ops::gen", both, 0, 7) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::aud", both, 0, 1) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::aud", both, 0, 2) == IpmPolicyPass);

	/* 弱い辺の除去にも明示した書込み範囲が必要。 */
	for (size_t i = 0; i < rules.query_count; i++)
		rules.queries[i].writes &= ~(1u << IpmEdge);
	Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyReject);
	Assert(store.version == 3 && store.current.count == 5 && !store.retired);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);

	/* 保持が弱くても依存契約は退役と一緒に消してはならない。 */
	rules.dependency |= 1u << IpmEdge;
	Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyReject);
	Assert(store.version == 3 && store.current.count == 5 && !store.retired);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);

	Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyPass);
	Assert(store.current.count == initial.count && store.retired == both);
	Assert(store.version == 4 && store.issued == 2);
}

static void dependency_wait(void) {
	const uint64_t item = logical_bit(32), both = item | logical_bit(33);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (int preserve = 0; preserve <= 1; preserve++) {
		ipm_effect_store_t store = {.current = initial};
		Assert(batch(&store, "::ipm::Ops::gen", both, 0, preserve ? 12 : 7) == IpmPolicyPass);
		Assert(batch(&store, "::ipm::Ops::dep", item, 0, 1) == IpmPolicyPass);
		Assert(batch(&store, "::ipm::Ops::dep", item, 0, 2) == IpmPolicyPass);
		const uint8_t args[] = {0x82, 0, 0};
		const ipm_ea01_submit_t request = {
			.version = 1, .arguments = {args, sizeof(args)},
			.operation = {(const uint8_t *)"::ipm::Ops::use", 15}};
		ipm_effect_candidate_t stale;
		Assert(ipm_boot_prepare_effect(&rules, &store, &request, item | logical_bit(34), &stale) == IpmPolicyPass);
		Assert(batch(&store, "::ipm::Ops::cut", both, 0, 0) == IpmPolicyReject);
		Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyPass);
		Assert(store.current.facts[1].retiring && store.retired == logical_bit(33));
		Assert(ipm_boot_commit_effect(&store, &stale) == IpmPolicyReject);

		Assert(batch(&store, "::ipm::Ops::use", item | logical_bit(34), 0, 0) == IpmPolicyReject);
		Assert(batch(&store, "::ipm::Ops::dep", item, 0, 3) == IpmPolicyReject);
		Assert(batch(&store, "::ipm::Ops::off", item, 0, 0) == IpmPolicyPass);
		Assert(store.current.count == 3 && store.current.facts[1].retiring && store.version == 5);

		const ipm_policy_result_t result = batch(&store, "::ipm::Ops::off", item, 0, 0);
		Assert(result == (preserve ? IpmPolicyReject : IpmPolicyPass));
		Assert(store.version == (preserve ? 5u : 6u));
		Assert(store.current.count == (preserve ? 3u : 1u));
		Assert(store.retired == (preserve ? logical_bit(33) : both));
	}
}

static void retirement_races(void) {
	const uint64_t item = logical_bit(32), first = logical_bit(33), second = logical_bit(34);
	const uint8_t args[] = {0x82, 0, 0};
	ipm_ea01_submit_t request = {.version = 1, .arguments = {args, sizeof(args)}};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);

	for (int retire = 0; retire <= 1; retire++) {
		ipm_effect_store_t store = {.current = initial};
		Assert(batch(&store, "::ipm::Ops::gen", item | first, 0, 7) == IpmPolicyPass);
		ipm_effect_candidate_t release, acquire;
		request.operation = (ipm_cbor_span_t){(const uint8_t *)"::ipm::Ops::zap", 15};
		Assert(ipm_boot_prepare_effect(&rules, &store, &request, item | first, &release) == IpmPolicyPass);
		request.operation = (ipm_cbor_span_t){(const uint8_t *)"::ipm::Ops::use", 15};
		Assert(ipm_boot_prepare_effect(&rules, &store, &request, item | second, &acquire) == IpmPolicyPass);

		Assert(ipm_boot_commit_effect(&store, retire ? &release : &acquire) == IpmPolicyPass);
		Assert(ipm_boot_commit_effect(&store, retire ? &acquire : &release) == IpmPolicyReject);
		Assert(store.current.count == (retire ? 1u : 4u));
		Assert(store.retired == (retire ? item | first : 0));
	}
}

static void explicit_retirement(void) {
	const uint64_t item = logical_bit(32), watch = logical_bit(33), both = item | watch;
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(batch(&store, "::ipm::Ops::gen", both, 0, 7) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::pin", watch, 0, 1) == IpmPolicyPass);
	Assert(batch(&store, "::ipm::Ops::cut", both, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyPass);
	Assert(store.current.facts[2].retiring && !store.current.facts[1].retiring);
	Assert(store.version == 3 && !store.retired);
	Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::pin", watch, 0, 2) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::rel", watch, 0, 0) == IpmPolicyReject);
	Assert(store.version == 3 && store.current.count == 4);
	Assert(batch(&store, "::ipm::Ops::rel", both, 0, 0) == IpmPolicyPass);
	Assert(store.version == 4 && store.retired == both && store.current.count == initial.count);
}

static void held_retirement(uint8_t mode) {
	const uint64_t item = logical_bit(32), both = item | logical_bit(33);
	ipm_effect_store_t store = {.current = initial};
	Assert(batch(&store, "::ipm::Ops::gen", both, 0, 7) == IpmPolicyPass);
	ipm_certificates_t waiting = store.current;
	waiting.facts[1].retiring = true;
	Assert(ipm_boot_graph(&waiting, &rules) == (mode == 1 || mode == 2));
	Assert(batch(&store, "::ipm::Ops::del", both, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::end", item, 0, 0) == IpmPolicyReject);
	if (mode == 0 || mode == 3) {
		Assert(batch(&store, "::ipm::Ops::end", both, 0, 0) == IpmPolicyReject);
		Assert(store.version == 1 && !store.current.facts[1].retiring);
		return;
	}

	Assert(batch(&store, "::ipm::Ops::end", both, 0, 0) == IpmPolicyPass);
	Assert(store.version == 2 && store.current.facts[1].retiring && !store.retired);
	Assert(batch(&store, "::ipm::Ops::use", item | logical_bit(34), 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::cut", both, 0, 0) == IpmPolicyReject);
	Assert(batch(&store, "::ipm::Ops::zap", both, 0, 0) == IpmPolicyPass);
	Assert(store.version == 3 && store.retired == both && store.current.count == initial.count);
}

static void lifecycle_modes(void) {
	uint8_t *logical = descriptor_after("::ipm::Logical\x84\x06", 20);
	if (!logical || logical[18] != 0) {
		Assert(false);
		return;
	}
	const uint64_t targets = logical_bit(32) | logical_bit(33);
	check_change(logical + 18, 4, IpmBootType);
	for (uint8_t mode = 0; mode < 4; mode++) {
		logical[18] = mode;
		ipm_certificates_t unheld = initial;
		unheld.facts[unheld.count++] = (ipm_fact_t){.ref = {32, 1}, .kind = IpmLogical, .state = 1};
		ipm_effect_store_t store = {.current = initial};
		Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
		held_retirement(mode);
		Assert(batch(&store, "::ipm::Ops::gen", targets, 0, 7) == IpmPolicyPass);
		Assert(batch(&store, "::ipm::Ops::zap", targets, 0, 0) == IpmPolicyPass);
		const bool automatic = mode == 0 || mode == 2;
		Assert(ipm_boot_graph(&unheld, &rules) == !automatic);
		Assert(store.current.count == (automatic ? 1u : 2u));
		if (!automatic) {
			const ipm_policy_result_t expected = mode == 1 ? IpmPolicyPass : IpmPolicyReject;
			Assert(change(&store, "::ipm::Ops::del", 32, 0, 0) == expected);
		}
	}
	logical[18] = 0;
}

static bool append_module(const char *path, size_t digest) {
	FILE *file = fopen(path, "rb");
	if (!file) return false;
	const size_t bytes = fread(image + size, 1, sizeof(image) - size, file);
	const bool complete = feof(file) && !ferror(file);
	fclose(file);
	if (!complete || bytes < 128 + 64) return false;

	memcpy(image + digest, image + size + 24, 32);
	size += bytes;
	return true;
}

static size_t catalog_entry(const char *name) {
	const size_t length = strlen(name);
	image[size++] = 0x84;
	image[size++] = (uint8_t)(0x60 + length);
	memcpy(image + size, name, length);
	size += length;
	memcpy(image + size, "\x83\x01\x00\x00\x58\x20", 6);
	size += 6;
	const size_t digest = size;
	size += 32;
	image[size++] = 0x58;
	image[size++] = 32;
	size += 32;
	return digest;
}

static bool load_pair(const char *owner, const char *consumer, const char *first, const char *second) {
	memset(image, 0, sizeof(image));
	image[0] = 0x82;
	size = 1;
	const size_t provider = catalog_entry(first);
	const size_t user = catalog_entry(second);
	return append_module(owner, provider) && append_module(consumer, user);
}

/* 参照名の順序に関係なく、未登録の対象や異なる参照種別を拒否する。 */
static void imported_references(void) {
	static const char item[] = "::contract::Item";
	const size_t tag = 3 + sizeof(item) - 1;
	uint8_t *ref = descriptor_after("::contract::Handle", tag + 1);
	if (!ref || memcmp(ref + 3, item, sizeof(item) - 1)) {
		Assert(false);
		return;
	}

	check_change(ref + tag - 1, 'X', IpmBootType);
	check_change(ref + tag, 1, IpmBootType);
	check_change(ref + tag, 2, IpmBootType);
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
}

/* 定義元では Counter の後、利用側では先頭になる Item の識別を確認する。 */
static void imported_objects(void) {
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk) {
		Assert(false);
		return;
	}
	Assert(rules.count == 3 && rules.query_count == 3);
	Assert(rules.external_count == 2);
	Assert(rules.reads[0] == (3u << IpmExternal));
	Assert(rules.reads[1] == (2u << IpmExternal));

	ipm_fact_t facts[] = {
		initial.facts[0],
		{.ref = {32, 1}, .kind = IpmExternal, .state = 100},
		{.ref = {33, 1}, .kind = IpmExternal + 1, .state = 10},
		{.ref = {34, 1}, .kind = IpmExternal, .state = 1}};
	ipm_certificates_t base = {0};
	Assert(ipm_certify(&base, facts, 3, active));
	Assert(ipm_check_boot_modules(image, size, &base, &rules) == IpmBootOk);
	Assert(ipm_boot_check_candidate(&rules, &base, &base) == IpmPolicyPass);

	ipm_certificates_t changed = base;
	changed.facts[2].state = 9;
	Assert(ipm_boot_check_candidate(&rules, &base, &changed) == IpmPolicyReject);
	Assert(ipm_boot_check_repair(&rules, &base, &changed) == IpmPolicyReject);
	changed = base;
	changed.count--;
	Assert(ipm_boot_check_candidate(&rules, &base, &changed) == IpmPolicyReject);
	Assert(ipm_certify(&changed, facts, 4, active));
	Assert(!ipm_boot_graph(&changed, &rules));
	changed = base;
	changed.facts[2].ref.generation++;
	Assert(!ipm_boot_graph(&changed, &rules));
	changed = base;
	changed.facts[2].links[0] = facts[1].ref;
	Assert(!ipm_boot_graph(&changed, &rules));

	/* 利用側だけの上限と定義元だけの件数制約はそれぞれ独立に拒否する。 */
	facts[2].state = 11;
	Assert(ipm_certify(&changed, facts, 3, active));
	Assert(ipm_boot_recheck(&rules, &changed) == IpmPolicyReject);
	Assert(ipm_check_boot_modules(image, size, &changed, &rules) == IpmBootInitialState);
	Assert(!rules.external_count && !rules.count && !rules.query_count);
	facts[2].state = 10;
	Assert(ipm_certify(&changed, facts, 4, active));
	Assert(ipm_check_boot_modules(image, size, &changed, &rules) == IpmBootInitialState);
	facts[2].kind = IpmExternal + 2;
	Assert(ipm_certify(&changed, facts, 3, active));
	Assert(ipm_check_boot_modules(image, size, &changed, &rules) == IpmBootInitialState);
}

/* 読取り専用の初期値を実際のメモリ台帳と一緒に再検査する。 */
static void external_boot_profile(void) {
	ipm_memory_object_t memory[] = {
		{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{2, 1}, 1, IpmMemoryRegion, IpmActive, {.region = {{{1, 1}, 0, 4096}, {1, 1}, true}}},
		{{8, 1}, 1, IpmCapability, IpmActive, {.capability = {.holder = {1, 1}, .target = {2, 1}}}}};
	ipm_memory_policy_t policy = {.objects = memory, .count = 3};
	Assert(ipm_memory_certify(&policy));
	ipm_boot_object_t objects[] = {
		{{(const uint8_t *)"::contract::Counter", 19}, 32, UINT64_MAX},
		{{(const uint8_t *)"::contract::Item", 16}, 95, 10}};
	const ipm_boot_profile_t profile = {.objects = objects, .count = 2};

	objects[1].type.len--;
	Assert(ipm_bind_memory_modules(image, size, &policy, &rules, profile) == IpmBootType);
	objects[1].type.len++;
	objects[1].id = 32;
	Assert(ipm_bind_memory_modules(image, size, &policy, &rules, profile) == IpmBootInitialState);
	objects[1].id = 95;
	objects[1].state = 11;
	Assert(ipm_bind_memory_modules(image, size, &policy, &rules, profile) == IpmBootInitialState);
	Assert(!policy.rules && policy.registry.count == 3 && !rules.external_count);

	objects[1].state = 10;
	Assert(ipm_bind_memory_modules(image, size, &policy, &rules, profile) == IpmBootOk);
	Assert(policy.rules == &rules && policy.registry.count == 5);
	Assert(policy.registry.facts[3].state == UINT64_MAX);
	Assert(policy.registry.facts[4].ref.id == 95 && policy.registry.facts[4].state == 10);

	objects[1].state = 0;
	Assert(ipm_bind_memory_modules(image, size, &policy, &rules, profile) == IpmBootPolicy);
	Assert(ipm_memory_certify(&policy));
	Assert(ipm_same_projection(&policy.registry, &rules.initial));
	Assert(ipm_boot_graph(&policy.registry, &rules));
	Assert(policy.registry.facts[4].state == 10);
}

static void shared_values_alone(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootDependency);
	Assert(!rules.query_count && !rules.count && !rules.code.count);
}

static void shared_values(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(rules.query_count == 3 && rules.count == 1);
	ipm_boot_set_t set;
	if (ipm_link_boot_modules(image, size, &set) != IpmBootOk) {
		Assert(false);
		return;
	}

	/* 関数、操作、制約、不変条件、資源契約はどれも空でなければならない。 */
	ipm_cbor_reader_t reader = set.modules[0].definitions;
	Assert(ipm_cbor_skip_value(&reader) == IpmCborOk);
	uint8_t *tables = image + (reader.buf - image) + reader.offset;
	Assert(reader.len - reader.offset == 5);
	for (size_t i = 0; i < 5; i++) {
		Assert(tables[i] == 0x80);
		check_change(tables + i, 0xf6, IpmBootFormat);
		if (i) check_change(tables + i, 0x81, IpmBootFormat);
	}
}

/* 同じ二つの候補に対し、拒否した規則を個別に確認する。 */
static void check_pair_rules(uint64_t x, uint64_t y, ipm_policy_result_t equal,
			     ipm_policy_result_t conserved) {
	const ipm_fact_t pair[] = {
		{.ref = {32, 1}, .kind = IpmLogical, .state = x},
		{.ref = {33, 1}, .kind = IpmLogical, .state = y}};
	ipm_certificates_t candidate = {0};
	Assert(ipm_certify(&candidate, pair, 2, active));
	Assert(ipm_boot_recheck(&rules, &candidate) == equal);

	ipm_observation_t view = {.before = &candidate, .candidate = &candidate, .remaining = InitialFuel};
	Assert(ipm_boot_call(rules.constraints[0], &view, NULL, NULL) == conserved);
}

static void composed_pair(void) {
	const ipm_fact_t root = {.ref = {1, 1}, .kind = IpmPrincipal, .state = 1};
	Assert(ipm_certify(&initial, &root, 1, active));
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk) {
		Assert(false);
		return;
	}

	Assert(rules.resource_count == 1 && rules.query_count == 1 && rules.count == 1);
	check_pair_rules(40, 60, IpmPolicyReject, IpmPolicyPass);
	check_pair_rules(51, 51, IpmPolicyPass, IpmPolicyReject);
	check_pair_rules(50, 50, IpmPolicyPass, IpmPolicyPass);
	Assert(pair_preserved(&rules));
}

static void cross_module_seal(void) {
	const ipm_fact_t document = {.ref = {32, 1}, .kind = IpmLogical, .state = 0};
	Assert(ipm_certify(&initial, &document, 1, active));
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootAccess);
	Assert(ipm_check_boot_operation(image, size, &initial, &rules, "::maintenance::Ops::other") == IpmBootAccess);
	Assert(!rules.count && !rules.query_count && !rules.resource_count);
	Assert(ipm_check_boot_operation(image, size, &initial, &rules, "::ipm::Ops::edit") == IpmBootAccess);
	if (ipm_check_boot_operation(image, size, &initial, &rules, maintenance_operation) != IpmBootOk) {
		Assert(false);
		return;
	}

	Assert(rules.resource_count == 1 && rules.query_count == 2 && rules.count == 2);
	Assert(seal_preserved(&rules, "::ipm::Ops::edit"));
	Assert(seal_preserved(&rules, maintenance_operation));
}

#include "boot_delegation_cases.h"
#include "boot_delegated_query.h"

static ipm_policy_result_t prepare_scan(ipm_effect_store_t *store, ipm_effect_candidate_t *candidate,
					bool exhaust) {
	static const uint8_t name[] = "::ipm::Ops::add";
	const uint8_t short_scan[] = {0x82, 3, 7};
	const uint8_t long_scan[] = {0x82, 0x1a, 0, 0x0f, 0x42, 0x40, 7};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1,
		.arguments = {exhaust ? long_scan : short_scan, exhaust ? sizeof(long_scan) : sizeof(short_scan)}};

	return ipm_boot_prepare_effect(&rules, store, &request, logical_bit(32), candidate);
}

static void scan_limit(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	ipm_effect_store_t store = {.current = initial, .version = 1};
	ipm_effect_candidate_t candidate;
	Assert(prepare_scan(&store, &candidate, true) == IpmPolicyLimit);
	Assert(ipm_boot_commit_effect(&store, &candidate) == IpmPolicyInvalid);
	Assert(store.version == 1 && ipm_same_projection(&store.current, &initial));
	Assert(prepare_scan(&store, &candidate, false) == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(&store, &candidate) == IpmPolicyPass);
	Assert(store.version == 2 && store.current.count == initial.count + 1);
}

#ifdef IPM_TEST_CONCURRENCY
void interrupt_next_scan(ipm_effect_store_t *store, bool quarantine);
unsigned finish_scan(void);

static void stop_during_scan(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (unsigned mode = 0; mode < 4; mode++) {
		ipm_effect_store_t store = {.current = initial, .version = 1};
		ipm_effect_candidate_t prior, pending;
		Assert(prepare_scan(&store, &prior, false) == IpmPolicyPass);

		/* 停止だけの場合と隔離の場合で、短い評価と燃料切れの両方を確認する。 */
		const bool exhaust = mode & 1;
		interrupt_next_scan(&store, mode & 2);
		const ipm_policy_result_t result = prepare_scan(&store, &pending, exhaust);
		const unsigned scans = finish_scan();
		Assert(exhaust ? (scans > 3 && scans < 1000000) : scans == 3);
		Assert(result == (exhaust ? IpmPolicyLimit : IpmPolicyPass));
		Assert(ipm_boot_effect_stopped(&store));
		Assert(ipm_boot_commit_effect(&store, &prior) == IpmPolicyReject);
		Assert(ipm_boot_commit_effect(&store, &pending) == (exhaust ? IpmPolicyInvalid : IpmPolicyReject));
		Assert(store.version == 1 && !store.issued && !store.retired);
		Assert(ipm_same_projection(&store.current, &initial));
		Assert(store.current.cost[0] == initial.cost[0] && store.current.dependencies[0] == initial.dependencies[0]);
	}
}
#endif

/* 同じ規則を起動時と候補の再検査で実行し、命令数の上限を区別する。 */
static void initial_rule_limit(void) {
	const ipm_fact_t facts[] = {
		{.ref = {1, 1}, .kind = IpmCapability, .state = 1},
		{.ref = {2, 1}, .kind = IpmCapability, .state = 1}};
	ipm_certificates_t before = {0};
	Assert(ipm_certify(&before, facts, 2, active));
	Assert(ipm_check_boot_modules(image, size, &before, &rules) == IpmBootOk);
	Assert(rules.count == 1);

	ipm_certificates_t exhausted = before;
	exhausted.facts[1].exhausted = true;
	Assert(ipm_boot_recheck(&rules, &exhausted) == IpmPolicyLimit);
	Assert(ipm_check_boot_modules(image, size, &exhausted, &rules) == IpmBootLimit);
	Assert(!rules.count && !rules.code.count && !rules.initial.count);

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootInitialState);
	Assert(!rules.count && !rules.code.count && !rules.initial.count);
	Assert(ipm_check_boot_modules(image, size, &before, &rules) == IpmBootOk);
}

int main(int argc, char **argv) {
	if (argc != 18 || !load(argv[1])) return 1;
	if (!load_pair(argv[16], argv[17], "::contract", "::ipm")) return 1;
	RunTest(imported_references);
	RunTest(imported_objects);
	RunTest(external_boot_profile);
	if (!load_pair(argv[14], argv[15], "::contract", "::ipm")) return 1;
	RunTest(shared_values);
	memset(image, 0, sizeof(image));
	image[0] = 0x81;
	size = 1;
	const size_t digest = catalog_entry("::contract");
	if (!append_module(argv[14], digest)) return 1;
	RunTest(shared_values_alone);
	if (!load(argv[1])) return 1;
	RunTest(registration);
	RunTest(query_candidate);
	RunTest(malformed_constraints);
	RunTest(operation_constraints);
	RunTest(nested_report);
	RunTest(rejects_initial_state);
	RunTest(rejects_partial_registration);
	RunTest(rejects_invalid_function_body);
	if (!load(argv[2])) return 1;
	RunTest(resource_constraints);
	RunTest(relation_free_state);
	RunTest(shifted_instances);
	if (!load(argv[3])) return 1;
	RunTest(malformed_effects);
	RunTest(effect_candidate);
	RunTest(logical_effects);
	RunTest(issue_boundary_is_fixed_per_generation);
	RunTest(effect_gate_after_withdrawal);
	RunTest(repair_registration);
	RunTest(repair_binding_after_selection);
	RunTest(repair_forbids_creation_and_removal);
	RunTest(deadline_after_effect_authorization);
	RunTest(interleaved_effects);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(parallel_effects);
#endif
	RunTest(atomic_effects);
	RunTest(malformed_relations);
	RunTest(reversed_endpoint_signature);
	RunTest(thread_integrity);
	RunTest(edge_integrity);
	RunTest(remote_setting_constraint);
	RunTest(endpoint_constraint);
	RunTest(relations);
	RunTest(strong_graphs);
	RunTest(distinct_relations);
	RunTest(relation_order);
	RunTest(relation_variants);
	RunTest(relation_constraint_limits);
	RunTest(malformed_reference_fields);
	RunTest(typed_endpoints);
	RunTest(reference_fields);
	if (!load(argv[4])) return 1;
	RunTest(relation_limit);
	if (!load(argv[5])) return 1;
	RunTest(enum_query);
	RunTest(nested_array_query);
	RunTest(malformed_enum);
	if (!load(argv[6])) return 1;
	RunTest(drain_both_scopes);
	RunTest(logical_repair);
	if (!load(argv[7])) return 1;
	RunTest(automatic_retirement);
	RunTest(dependency_wait);
	RunTest(explicit_retirement);
	RunTest(weak_retirement);
	RunTest(retirement_races);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(parallel_retirement);
#endif
	RunTest(lifecycle_modes);
	if (!load_pair(argv[8], argv[9], "::ipm", "::maintenance")) return 1;
	RunTest(cross_module_seal);
	if (!load(argv[10])) return 1;
	RunTest(authenticated_mode);
	RunTest(delegated_creation);
	RunTest(delegated_registration);
	RunTest(delegated_boot_epochs);
	RunTest(stale_document_creation);
	RunTest(denied_delegated_creation);
	RunTest(delegated_effect_deadline);
	RunTest(delegated_query_registration);
	RunTest(delegated_query_binding);
	RunTest(delegated_query_budget);
	RunTest(delegated_query_cutoff);
	RunTest(delegated_query_deadline);
	RunTest(delegated_query_status_only);
	RunTest(delegated_query_status_deadline);
	RunTest(delegated_query_pending);
	RunTest(delegated_receipt_binding);
	RunTest(delegated_query_receipt);
	RunTest(delegated_query_repeated_receipt);
	RunTest(delegated_query_lost_reply);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(concurrent_delegated_creation);
#endif
	if (!load(argv[11])) return 1;
	RunTest(scan_limit);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(stop_during_scan);
#endif
	if (!load(argv[12])) return 1;
	RunTest(composed_pair);
	if (!load(argv[13])) return 1;
	RunTest(initial_rule_limit);
	return ipm_test_end();
}
