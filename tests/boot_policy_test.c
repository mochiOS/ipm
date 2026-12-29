/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/boot_policy.h"
#include "framework/test.h"
#include <string.h>

/* Canonical CBOR instruction arrays, independent of eac. */
#define Const(type, value) 0x83, 1, type, value
#define Pass Const(7, 0)
#define Reject Const(7, 1)
#define Return 0x81, 0x18, 0x33
#define Branch(pc) 0x82, 0x18, 0x31, pc
#define Jump(pc) 0x82, 0x18, 0x30, pc
#define Check(code, fuel, result) do { \
	ipm_cbor_reader_t reader = {code, sizeof(code), 0}; \
	ipm_boot_code_t pool; \
	pool.count = 0; \
	const ipm_instruction_t *entry = ipm_boot_verify(&reader, &pool); \
	Assert((entry ? ipm_boot_execute(entry, fuel) : IpmPolicyInvalid) == result); \
	Assert(entry || pool.count == 0); \
} while (0)

#define Address(slot) 0x82, 4, slot
#define LoadLocal 0x81, 5
#define StoreLocal 0x81, 6

static void test_local_references(void) {
	const uint8_t code[] = {
		0x81, 7, 7, 0x86,
		Address(1), 0x81, 8, Reject, StoreLocal, LoadLocal, Return,
	};
	Check(code, 6, IpmPolicyReject);
	Check(code, 5, IpmPolicyLimit);

	const uint8_t uninitialized[] = {0x81, 7, 7, 0x83, Address(1), LoadLocal, Return};
	const uint8_t outside[] = {0x81, 7, 7, 0x83, Address(2), LoadLocal, Return};
	const uint8_t mismatch[] = {0x81, 7, 7, 0x85, Address(1), Const(0, 0), StoreLocal, Pass, Return};
	const uint8_t escape[] = {0x81, 7, 7, 0x82, Address(1), Return};
	const uint8_t scalar[] = {0x80, 7, 0x83, Pass, LoadLocal, Return};
	const uint8_t ambiguous[] = {
		0x82, 7, 7, 7, 0x89,
		Const(1, 0xf5), Branch(4), Address(1), Jump(5), Address(2),
		Pass, StoreLocal, 0x82, 2, 1, Return,
	};
	Check(uninitialized, 20, IpmPolicyInvalid);
	Check(outside, 20, IpmPolicyInvalid);
	Check(mismatch, 20, IpmPolicyInvalid);
	Check(escape, 20, IpmPolicyInvalid);
	Check(scalar, 20, IpmPolicyInvalid);
	Check(ambiguous, 20, IpmPolicyInvalid);
}

static void test_last_local_reference(void) {
	/* 引数 0 とローカル 255 個を宣言し、最後のスロットを読み書きする。 */
	const uint8_t body[] = {
		7, 0x86, 0x82, 4, 0x18, 255, 0x81, 8, Pass, StoreLocal, LoadLocal, Return,
	};
	uint8_t code[2 + 255 + sizeof(body)] = {0x98, 255};
	memset(code + 2, 7, 255);
	memcpy(code + 257, body, sizeof(body));
	Check(code, 6, IpmPolicyPass);
}

static void test_branches(void) {
	uint8_t code[] = {
		0x81, 7, 7, 0x89,
		Const(1, 0xf4), Branch(5),
		Pass, 0x82, 3, 1, Jump(7),
		Reject, 0x82, 3, 1,
		0x82, 2, 1, Return,
	};
	Check(code, 6, IpmPolicyReject);
	code[7] = 0xf5;
	Check(code, 7, IpmPolicyPass);
	Check(code, 6, IpmPolicyLimit);

	const uint8_t loop[] = {0x80, 7, 0x81, Jump(0)};
	Check(loop, 1000, IpmPolicyLimit);
}

static void test_invalid_flow(void) {
	const uint8_t uninitialized[] = {
		0x81, 7, 7, 0x86, Const(1, 0xf5), Branch(4), Pass, 0x82, 3, 1, 0x82, 2, 1, Return,
	};
	const uint8_t conflict[] = {
		0x80, 7, 0x86, Const(1, 0xf5), Branch(4), Pass, Jump(5), Const(0, 0), Return,
	};
	const uint8_t residual[] = {0x80, 7, 0x83, Pass, Pass, Return};
	const uint8_t bad_target[] = {0x80, 7, 0x81, Jump(1)};
	const uint8_t fallthrough[] = {0x80, 7, 0x81, Pass};
	const uint8_t hidden[] = {0x80, 7, 0x83, Pass, Return, 0x81, 0x18, 0xff};
	const uint8_t forged[] = {0x80, 7, 0x82, Const(14, 0), Return};
	const uint8_t wrong_role[] = {0x80, 7, 0x82, Const(0, 0), Return};
	const uint8_t invalid_enum[] = {0x80, 7, 0x82, Const(7, 4), Return};
	const uint8_t extra[] = {0x80, 7, 0x82, Pass, 0x82, 0x18, 0x33, 0};

	Check(uninitialized, 20, IpmPolicyInvalid);
	Check(conflict, 20, IpmPolicyInvalid);
	Check(residual, 20, IpmPolicyInvalid);
	Check(bad_target, 20, IpmPolicyInvalid);
	Check(fallthrough, 20, IpmPolicyInvalid);
	Check(hidden, 20, IpmPolicyInvalid);
	Check(forged, 20, IpmPolicyInvalid);
	Check(wrong_role, 20, IpmPolicyInvalid);
	Check(invalid_enum, 20, IpmPolicyInvalid);
	Check(extra, 20, IpmPolicyInvalid);
}

static void test_staging_capacity(void) {
	const uint8_t code[] = {0x80, 7, 0x82, Pass, Return};
	ipm_boot_code_t pool;
	pool.count = MaxBootCode - 2;

	for (size_t i = 0; i < sizeof(code); i++) {
		ipm_cbor_reader_t truncated = {code, i, 0};
		Assert(!ipm_boot_verify(&truncated, &pool));
		Assert(pool.count == MaxBootCode - 2);
	}

	ipm_cbor_reader_t reader = {code, sizeof(code), 0};
	const ipm_instruction_t *entry = ipm_boot_verify(&reader, &pool);
	Assert(entry && pool.count == MaxBootCode);
	reader.offset = 0;
	Assert(!ipm_boot_verify(&reader, &pool));
	Assert(pool.count == MaxBootCode);
	Assert(ipm_boot_execute(entry, 2) == IpmPolicyPass);
}

static void test_arithmetic(void) {
	const uint8_t wrap[] = {
		0x80, 7, 0x8a,
		0x83, 1, 13, 0x18, 255, Const(13, 1), 0x82, 0x10, 13,
		Const(13, 0), 0x82, 0x18, 0x20, 13, Branch(8), Pass, Return, Reject, Return,
	};
	const uint8_t overflow[] = {
		0x80, 7, 0x86, 0x83, 1, 6, 0x18, 127, Const(6, 1), 0x82, 0x10, 6, 0x81, 7, Pass, Return,
	};
	const uint8_t remainder[] = {
		0x80, 7, 0x86, 0x83, 1, 6, 0x38, 127, Const(6, 0x20), 0x82, 0x14, 6, 0x81, 7, Pass, Return,
	};
	const uint8_t zero[] = {
		0x80, 7, 0x86, Const(5, 1), Const(5, 0), 0x82, 0x13, 5, 0x81, 7, Pass, Return,
	};
	const uint8_t shift[] = {
		0x80, 7, 0x86, Const(13, 1), Const(12, 8), 0x82, 0x18, 0x1a, 13, 0x81, 7, Pass, Return,
	};
	const uint8_t cast[] = {
		0x80, 7, 0x85, 0x83, 1, 13, 0x18, 128, 0x82, 0x18, 0x1c, 6, 0x81, 7, Pass, Return,
	};

	Check(wrap, 20, IpmPolicyPass);
	Check(overflow, 20, IpmPolicyError);
	Check(remainder, 20, IpmPolicyError);
	Check(zero, 20, IpmPolicyError);
	Check(shift, 20, IpmPolicyError);
	Check(cast, 20, IpmPolicyError);
}

#define Call(index) 0x82, 0x18, 0x32, index
#define ViewArg 0x81, 14
#define Load(index) 0x82, 2, index

static ipm_policy_result_t run_pair(const uint8_t *bytes, size_t length, uint32_t fuel) {
	ipm_cbor_reader_t reader = {bytes, length, 0};
	ipm_boot_function_t functions[2];
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare(&reader, &functions[0]) ||
	    !ipm_boot_declare(&reader, &functions[1]) ||
	    ipm_cbor_finish(&reader) != IpmCborOk ||
	    !ipm_boot_is_invariant(&functions[0])) return IpmPolicyInvalid;
	if (!ipm_boot_verify_functions(functions, 2, &pool)) {
		Assert(pool.count == 0);
		return IpmPolicyInvalid;
	}
	return ipm_boot_execute(functions[0].entry, fuel);
}

static void test_direct_calls(void) {
	/* 呼び出し元に残した参照は、呼び出し先の同じ番号の変数と独立する。 */
	const uint8_t local[] = {
		ViewArg, 0x81, 7, 7, 0x88,
		Address(1), 0x81, 8, Pass, StoreLocal, Call(1), 0x81, 7, LoadLocal, Return,
		0x80, 0x82, 7, 7, 7, 0x86, Address(1), 0x81, 8, Reject, StoreLocal, LoadLocal, Return,
	};
	Assert(run_pair(local, sizeof(local), 14) == IpmPolicyPass);

	const uint8_t forwarded[] = {
		ViewArg, 0x81, 7, 7, 0x83, Address(1), Call(1), Return,
		0x81, 7, 0x80, 7, 0x82, Load(0), Return,
	};
	Assert(run_pair(forwarded, sizeof(forwarded), 20) == IpmPolicyInvalid);

	/* 呼び出し元のスタックに残した値と、引数順を保った減算結果を比較する。 */
	const uint8_t scalar[] = {
		ViewArg, 0x80, 7, 0x8a, Const(13, 3), Const(13, 5), Const(13, 2),
		Call(1), 0x82, 0x18, 0x20, 13, Branch(8), Pass, Return, Reject, Return,
		0x82, 13, 13, 0x80, 13, 0x84, Load(0), Load(1), 0x82, 0x11, 13, Return,
	};
	Assert(run_pair(scalar, sizeof(scalar), 12) == IpmPolicyPass);
	Assert(run_pair(scalar, sizeof(scalar), 11) == IpmPolicyLimit);

	const uint8_t nested[] = {
		ViewArg, 0x80, 7, 0x83, Load(0), Call(1), Return,
		ViewArg, 0x80, 7, 0x82, Reject, Return,
	};
	Assert(run_pair(nested, sizeof(nested), 5) == IpmPolicyReject);

	const uint8_t bad_type[] = {
		ViewArg, 0x80, 7, 0x83, Load(0), Call(1), Return,
		0x81, 12, 0x80, 7, 0x82, Pass, Return,
	};
	const uint8_t cycle[] = {
		ViewArg, 0x80, 7, 0x83, Load(0), Call(1), Return,
		ViewArg, 0x80, 7, 0x83, Load(0), Call(0), Return,
	};
	const uint8_t unreachable_cycle[] = {
		ViewArg, 0x80, 7, 0x82, Pass, Return,
		ViewArg, 0x80, 7, 0x83, Load(0), Call(1), Return,
	};
	const uint8_t missing[] = {
		ViewArg, 0x80, 7, 0x83, Load(0), Call(2), Return,
		ViewArg, 0x80, 7, 0x82, Pass, Return,
	};
	const uint8_t wrong_result[] = {
		ViewArg, 0x80, 7, 0x82, Call(1), Return,
		0x80, 0x80, 0, 0x82, Const(0, 0), Return,
	};
	const uint8_t fault[] = {
		ViewArg, 0x80, 7, 0x82, Call(1), Return,
		0x80, 0x80, 7, 0x86, Const(5, 1), Const(5, 0), 0x82, 0x13, 5, 0x81, 7, Pass, Return,
	};
	Assert(run_pair(wrong_result, sizeof(wrong_result), 10) == IpmPolicyInvalid);
	Assert(run_pair(fault, sizeof(fault), 10) == IpmPolicyError);
	Assert(run_pair(bad_type, sizeof(bad_type), 10) == IpmPolicyInvalid);
	Assert(run_pair(cycle, sizeof(cycle), 10) == IpmPolicyInvalid);
	Assert(run_pair(unreachable_cycle, sizeof(unreachable_cycle), 10) == IpmPolicyInvalid);
	Assert(run_pair(missing, sizeof(missing), 10) == IpmPolicyInvalid);
}

static ipm_boot_result_t check_function(const uint8_t *bytes, size_t length, ipm_boot_code_t *pool,
					const ipm_boot_types_t *types) {
	ipm_boot_function_t function;
	ipm_cbor_reader_t reader = {bytes, length, 0};
	const ipm_boot_order_t order = {.count = MaxModuleTypes};
	const ipm_boot_result_t result = ipm_boot_read_declaration(&reader, &function, order);
	if (result != IpmBootOk) return result;
	if (ipm_cbor_finish(&reader) != IpmCborOk) return IpmBootFormat;
	return ipm_boot_check_functions(&function, 1, pool, types);
}

/* 命令領域の残りと関数ごとの上限を別々に検査する。 */
static void test_instruction_limits(void) {
	const uint8_t leaf[] = {ViewArg, 0x80, 7, 0x82, Pass, Return};
	const uint8_t cycle[] = {ViewArg, 0x80, 7, 0x83, Load(0), Call(0), Return};
	ipm_boot_code_t pool;
	pool.count = 0;
	Assert(check_function(cycle, sizeof(cycle), &pool, NULL) == IpmBootBytecode);

	uint8_t body[528] = {ViewArg, 0x80, 7, 0x99, 1, 1};
	const uint8_t end[] = {Pass, Return};
	size_t offset = 7;
	for (size_t i = 0; i < 255; i++) {
		body[offset++] = 0x81;
		body[offset++] = 0;
	}
	memcpy(body + offset, end, sizeof(end));
	Assert(check_function(body, offset + sizeof(end), &pool, NULL) == IpmBootLimit);
	Assert(!pool.count);

	body[6] = 0;
	offset -= 2;
	memcpy(body + offset, end, sizeof(end));
	pool.count = MaxBootCode - 256;
	Assert(check_function(body, offset + sizeof(end), &pool, NULL) == IpmBootOk);
	Assert(pool.count == MaxBootCode);

	pool.count = MaxBootCode - 1;
	Assert(check_function(leaf, sizeof(leaf), &pool, NULL) == IpmBootLimit);
	Assert(pool.count == MaxBootCode - 1);
}

static void test_frame_limits(void) {
	ipm_boot_code_t pool;
	pool.count = 0;
	uint8_t params[268] = {0x99, 1, 1};
	const uint8_t leaf[] = {0x80, 7, 0x82, Pass, Return};
	memcpy(params + 260, leaf, sizeof(leaf));
	Assert(check_function(params, 260 + sizeof(leaf), &pool, NULL) == IpmBootLimit);

	uint8_t locals[268] = {ViewArg, 0x99, 1, 0};
	const uint8_t end[] = {7, 0x82, Pass, Return};
	memcpy(locals + 261, end, sizeof(end));
	Assert(check_function(locals, 261 + sizeof(end), &pool, NULL) == IpmBootLimit);

	/* 64語の引数を8個並べると512語。9個目でフレームを超える。 */
	ipm_boot_types_t types = {0};
	types.records[15].count = 64;
	memset(types.records[15].fields, Bool, sizeof(types.records[15].fields));
	const uint8_t frames[] = {0x89, 15, 15, 15, 15, 15, 15, 15, 15, 15, 0x80, 7, 0x82, Pass, Return};
	Assert(check_function(frames, sizeof(frames), &pool, &types) == IpmBootLimit);
	const uint8_t stack[] = {
		0x81, 15, 0x80, 7, 0x94, Load(0), Load(0), Load(0), Load(0), Load(0),
		Load(0), Load(0), Load(0), Load(0),
		0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7,
		0x81, 7, 0x81, 7, 0x81, 7, 0x81, 7, Pass, Return,
	};
	Assert(check_function(stack, sizeof(stack), &pool, &types) == IpmBootLimit);
	Assert(!pool.count);

	/* 同じ型表で、展開幅の上限と循環参照を区別する。 */
	const uint8_t simple[] = {ViewArg, 0x80, 7, 0x82, Pass, Return};
	types.records[16] = (ipm_boot_record_t){.count = 2, .fields = {15, Bool}};
	Assert(check_function(simple, sizeof(simple), &pool, &types) == IpmBootLimit);
	types.records[16].fields[0] = 16;
	Assert(check_function(simple, sizeof(simple), &pool, &types) == IpmBootType);
	Assert(!pool.count);
	types.records[16].count = 0;

	uint8_t exact[sizeof(frames) - 1];
	memcpy(exact, frames + 1, sizeof(exact));
	exact[0] = 0x88;
	Assert(check_function(exact, sizeof(exact), &pool, &types) == IpmBootOk);
	Assert(pool.count == 2);
}

static void test_depth_of_shared_calls(void) {
	const uint8_t leaf[] = {ViewArg, 0x80, 7, 0x82, Pass, Return};
	uint8_t bodies[MaxBootDepth][16];
	ipm_boot_function_t functions[MaxBootDepth + 1];
	ipm_cbor_reader_t reader = {leaf, sizeof(leaf), 0};
	Assert(ipm_boot_declare(&reader, functions));
	for (unsigned i = 0; i < MaxBootDepth; i++) {
		const uint8_t prefix[] = {ViewArg, 0x80, 7, 0x83, Load(0), 0x82, 0x18, 0x32};
		uint8_t *out = bodies[i];
		memcpy(out, prefix, sizeof(prefix));
		size_t n = sizeof(prefix);
		if (i >= 24) out[n++] = 0x18;
		out[n++] = (uint8_t)i;
		out[n++] = 0x81;
		out[n++] = 0x18;
		out[n++] = 0x33;
		reader = (ipm_cbor_reader_t){out, n, 0};
		Assert(ipm_boot_declare(&reader, &functions[i + 1]));
	}
	ipm_boot_code_t pool;
	pool.count = 0;
	Assert(ipm_boot_check_functions(functions, MaxBootDepth + 1, &pool, NULL) == IpmBootLimit);
	Assert(pool.count == 0);
	Assert(ipm_boot_verify_functions(functions, MaxBootDepth, &pool));
	Assert(ipm_boot_execute(functions[MaxBootDepth - 1].entry, 95) == IpmPolicyPass);
}

#define HostRead(op, type) 0x83, 0x18, 0x34, op, 0x81, type
#define Store(index) 0x82, 3, index
#define DropValue 0x81, 7

static const ipm_boot_types_t exposed_types = {
	.kind = {[15] = 1, [17] = 2},
	.reference = {[15] = 16, [17] = 18},
	.is_reference = {[16] = true, [18] = true},
};

static bool verify_state_rule(ipm_boot_code_t *pool, const uint8_t *bytes, size_t size) {
	ipm_boot_function_t function;
	ipm_cbor_reader_t reader = {bytes, size, 0};
	pool->count = 0;
	return ipm_boot_declare(&reader, &function) && ipm_cbor_finish(&reader) == IpmCborOk &&
	       ipm_boot_is_invariant(&function) &&
	       ipm_boot_verify_typed(&function, 1, pool, &exposed_types);
}

static bool verify_principal_field(ipm_boot_code_t *pool, uint8_t field) {
	const uint8_t bytes[] = {
		ViewArg, 0x82, 16, 12, 7, 0x93,
		Load(0), Const(12, 0), HostRead(11, 15), Store(1), DropValue,
		Load(0), Load(1), HostRead(13, 15), 0x83, 9, 15, field,
		Store(2), DropValue, Load(2), Const(12, 7), 0x82, 0x18, 0x20, 12,
		Branch(17), Pass, Return, Reject, Return,
	};
	return verify_state_rule(pool, bytes, sizeof(bytes));
}

static bool check_subject(ipm_observation_t *view, const ipm_fact_t *subject) {
	return ipm_observe(view, subject->ref) == subject;
}

/* 同じ公開状態なら、証票の有無や依存索引で判定・読取り・消費量を変えない。 */
static void test_verification_view(void) {
	ipm_boot_code_t pool;
	if (!verify_principal_field(&pool, 0)) {
		Assert(false);
		return;
	}

	const ipm_fact_t fact = {.ref = {1, 1}, .kind = 1, .state = 7};
	ipm_certificates_t registry = {.count = 1, .facts = {fact}};
	ipm_observation_t initial = {.candidate = &registry, .remaining = 100};
	Assert(ipm_boot_call(pool.instructions, &initial, NULL, NULL) == IpmPolicyPass);
	Assert(initial.reads == 1 && !initial.fault);

	ipm_certificates_t certified = {0};
	Assert(ipm_certify(&certified, &fact, 1, check_subject));
	Assert(certified.dependencies[0] == 1 && certified.cost[0]);
	registry = certified;

	ipm_observation_t repeated = {.candidate = &registry, .remaining = 100};
	Assert(ipm_boot_call(pool.instructions, &repeated, NULL, NULL) == IpmPolicyPass);
	Assert(repeated.reads == initial.reads && repeated.remaining == initial.remaining && !repeated.fault);

	registry.facts[0].state++;
	Assert(ipm_boot_evaluate(pool.instructions, 100, &registry) == IpmPolicyReject);

	/* 宣言外のフィールドを選ぶ命令は、実行前に拒否する。 */
	for (uint8_t field = 1; field <= 5; field++)
		Assert(!verify_principal_field(&pool, field) && !pool.count);
}

static void test_read_cost_and_view(void) {
	const uint8_t bytes[] = {
		ViewArg, 0x80, 7, 0x83, Load(0), Call(1), Return,
		ViewArg, 0x81, 12, 7, 0x8c,
		Load(0), HostRead(10, 15), Store(1), DropValue, Load(1), Const(12, 2),
		0x82, 0x18, 0x20, 12, Branch(10), Pass, Return, Reject, Return,
	};
	ipm_boot_function_t functions[2];
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_code_t pool;
	pool.count = 0;
	Assert(ipm_boot_declare(&reader, &functions[0]));
	Assert(ipm_boot_declare(&reader, &functions[1]));
	if (!ipm_boot_verify_typed(functions, 2, &pool, &exposed_types)) {
		Assert(false);
		return;
	}
	Assert(!functions[0].referenced && functions[1].referenced);
	Assert(functions[0].reads == 2 && functions[1].reads == 2);

	ipm_certificates_t view = {
		.count = 2,
		.facts = {{.ref = {1, 1}, .kind = 1}, {.ref = {4, 1}, .kind = 1}},
	};
	const ipm_instruction_t *entry = functions[0].entry;
	/* 入口の3命令、呼び出し先の10命令、2要素の走査。 */
	Assert(ipm_boot_evaluate(entry, 20, &view) == IpmPolicyPass);
	Assert(ipm_boot_evaluate(entry, 19, &view) == IpmPolicyLimit);
	Assert(ipm_boot_evaluate(entry, 20, NULL) == IpmPolicyError);
	view.facts[1].kind = 2;
	Assert(ipm_boot_evaluate(entry, 20, &view) == IpmPolicyReject);
}

/* 呼び出し先の AFTER を二段先の入口にも伝え、同じ署名の別関数とは区別する。 */
static void test_candidate_calls(void) {
	const uint8_t bytes[] = {
		0x81, Context, 0x80, PolicyResult, 0x83, Load(0), Call(2), Return,
		0x81, Context, 0x80, PolicyResult, 0x85,
		Load(0), 0x83, 0x18, 0x34, 4, 0x80, DropValue, Pass, Return,
		0x81, Context, 0x80, PolicyResult, 0x83, Load(0), Call(1), Return,
		0x81, Context, 0x80, PolicyResult, 0x85,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, DropValue, Pass, Return,
	};
	ipm_boot_function_t functions[4];
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_code_t pool;
	pool.count = 0;
	for (size_t i = 0; i < 4; i++) Assert(ipm_boot_declare(&reader, &functions[i]));
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	Assert(ipm_boot_verify_typed(functions, 4, &pool, &exposed_types));
	Assert(functions[0].uses_after && functions[1].uses_after && functions[2].uses_after);
	Assert(!functions[3].uses_after);
}

static void test_child_fault(void) {
	/* 親も子も結果を捨てて成功を返す。列挙の範囲外は上位の評価に残す。 */
	const uint8_t bytes[] = {
		ViewArg, 0x80, 7, 0x85, Load(0), Call(1), DropValue, Pass, Return,
		ViewArg, 0x80, 7, 0x87,
		Load(0), Const(12, 1), HostRead(11, 15), DropValue, DropValue, Pass, Return,
		ViewArg, 0x80, 7, 0x82, Pass, Return,
		0x81, Context, 0x80, 7, 0x86,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, Call(1), DropValue, Pass, Return,
		0x81, Context, 0x80, 7, 0x86,
		Load(0), 0x83, 0x18, 0x34, 4, 0x80, Call(1), DropValue, Pass, Return,
	};
	ipm_boot_function_t functions[5];
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_code_t pool;
	pool.count = 0;
	for (size_t i = 0; i < 5; i++) Assert(ipm_boot_declare(&reader, &functions[i]));
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	if (!ipm_boot_verify_typed(functions, 5, &pool, &exposed_types)) {
		Assert(false);
		return;
	}

	ipm_certificates_t state = {
		.count = 1, .facts = {{.ref = {1, 1}, .kind = 1}, {.ref = {2, 1}, .kind = 1}}};
	ipm_observation_t view = {.candidate = &state, .remaining = 100};
	Assert(ipm_boot_call(functions[0].entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault);
	const uint32_t remaining = view.remaining;
	Assert(ipm_boot_call(functions[2].entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault && view.remaining == remaining);

	const ipm_certificates_t prior = state;
	state.count = 2;
	Assert(ipm_boot_evaluate(functions[0].entry, 100, &state) == IpmPolicyPass);

	/* 変更前の範囲外を、変更後の有効な位置で取り消せない。 */
	view = (ipm_observation_t){.before = &prior, .candidate = &state, .remaining = 100};
	Assert(ipm_boot_call(functions[3].entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupOutOfRange);
	Assert(ipm_boot_call(functions[4].entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupOutOfRange && !view.reads);

	view = (ipm_observation_t){.before = &prior, .candidate = &state, .remaining = 100};
	Assert(ipm_boot_call(functions[4].entry, &view, NULL, NULL) == IpmPolicyPass);
	Assert(!view.fault && view.reads == 2);

	view = (ipm_observation_t){.candidate = &state, .remaining = 7};
	Assert(ipm_boot_call(functions[0].entry, &view, NULL, NULL) == IpmPolicyLimit);
	Assert(view.fault);
	Assert(ipm_boot_call(functions[2].entry, &view, NULL, NULL) == IpmPolicyLimit);
}

static void test_typed_host_failures(void) {
	const uint8_t wrong_type[] = {
		ViewArg, 0x81, 16, 7, 0x8c,
		Load(0), Const(12, 0), HostRead(11, 15), Store(1), DropValue,
		Load(0), Load(1), HostRead(13, 17), DropValue, DropValue, Pass, Return,
	};
	const uint8_t forged[] = {
		ViewArg, 0x80, 7, 0x87,
		Load(0), Const(12, 1), HostRead(12, 15), DropValue, DropValue, Pass, Return,
	};
	const uint8_t unknown_type[] = {
		ViewArg, 0x80, 7, 0x86, Load(0), HostRead(10, 19), DropValue, DropValue, Pass, Return,
	};
	const uint8_t mutating[] = {
		ViewArg, 0x80, 7, 0x86, Load(0), HostRead(20, 15), DropValue, DropValue, Pass, Return,
	};
	const uint8_t out_of_range[] = {
		ViewArg, 0x80, 7, 0x87,
		Load(0), Const(12, 1), HostRead(11, 15), DropValue, DropValue, Pass, Return,
	};
	ipm_boot_code_t pool;
	Assert(!verify_state_rule(&pool, wrong_type, sizeof(wrong_type)));
	Assert(!verify_state_rule(&pool, forged, sizeof(forged)));
	Assert(!verify_state_rule(&pool, unknown_type, sizeof(unknown_type)));
	Assert(!verify_state_rule(&pool, mutating, sizeof(mutating)));
	if (!verify_state_rule(&pool, out_of_range, sizeof(out_of_range))) {
		Assert(false);
		return;
	}
	ipm_certificates_t view = {.count = 1, .facts = {{.ref = {1, 1}, .kind = 1}}};
	Assert(ipm_boot_evaluate(pool.instructions, 20, &view) == IpmPolicyError);
}

static void test_target_authority(void) {
	/* 候補側から選んだ対象も権限の基準は変更前の状態。 */
	uint8_t bytes[] = {
		0x81, 2, 0x81, 16, 7, 0x8b,
		Load(0), Load(0), 0x83, 0x18, 0x34, 4, 0x80,
		Const(12, 0), HostRead(11, 15), Store(1), DropValue,
		Load(1), Const(12, 2), HostRead(5, 15), Return,
	};
	ipm_boot_types_t types = exposed_types;
	types.kind[15] = IpmLogical;
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare(&reader, &function) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}
	Assert(function.reads == (1u << IpmLogical) && !function.writes);

	const ipm_ea01_submit_t request = {.serial = 7, .principal = {1, 1}, .authority = {23, 1}};
	const ipm_certificates_t before = {.count = 1, .facts = {{.ref = {95, 1}, .kind = IpmLogical}}};
	ipm_certificates_t candidate = before;
	ipm_observation_t view = {
		.request = &request, .before = &before, .candidate = &candidate, .remaining = 100,
		.logical_writes = logical_bit(32)};
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyReject);
	Assert(!view.fault && view.reads == 1);
	view.logical_writes = logical_bit(95);
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyPass);
	Assert(view.logical_writes == logical_bit(95));

	candidate.facts[0].ref.generation++;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupInvalid);
	candidate = before;

	/* 未定義の権限を含む要求は一部だけ許可しない。 */
	const uint8_t tail[] = {HostRead(5, 15), Return};
	bytes[sizeof(bytes) - sizeof(tail) - 1] = 6;
	reader.offset = 0;
	pool.count = 0;
	if (!ipm_boot_declare(&reader, &function) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}
	ipm_observation_t mixed = {
		.request = &request, .before = &before, .candidate = &candidate, .remaining = 100,
		.logical_writes = logical_bit(95)};
	Assert(ipm_boot_call(function.entry, &mixed, NULL, NULL) == IpmPolicyReject);
	Assert(!mixed.fault);
}

static void test_subject_context(void) {
	const uint8_t bytes[] = {
		0x81, 2, 0x80, 8, 0x89,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80,
		Load(0), 0x83, 0x18, 0x34, 1, 0x80,
		HostRead(7, 18), DropValue, DropValue, Const(8, 0), Return,
	};
	ipm_boot_types_t types = exposed_types;
	types.order = (ipm_boot_order_t){0, 22, true};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare_in(&reader, &function, types.order) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}
	Assert(function.reads == 2);

	/* 同じ型の事実が複数あっても、委任元の世代だけを参照する。 */
	const ipm_certificates_t registry = {.count = 2, .facts = {
		{.ref = {1, 1}, .kind = 1}, {.ref = {3, 2}, .kind = 1}}};
	const ipm_ea01_submit_t request = {
		.principal = {3, 2}, .authority = {1, 1}, .scope = {15, 1}, .serial = 7, .delegated = true};
	ipm_observation_t view = {.candidate = &registry, .request = &request, .remaining = 50};
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyPass);
	Assert(view.reads == 2 && !view.fault);

	view = (ipm_observation_t){.candidate = &registry, .remaining = 50};
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupInvalid && !view.reads);

	/* View から主体を取得する命令列は読み込み時に拒否する。 */
	const uint8_t wrong_view[] = {
		0x81, 17, 0x80, 8, 0x85,
		Load(0), 0x83, 0x18, 0x34, 1, 0x80, DropValue, Const(8, 0), Return,
	};
	reader = (ipm_cbor_reader_t){wrong_view, sizeof(wrong_view), 0};
	pool.count = 0;
	Assert(ipm_boot_declare_in(&reader, &function, types.order));
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &types));
	Assert(!pool.count);
}

/* 変更前と変更後で位置の異なる同一の参照を、型付きと型消去後の両方で比較する。 */
static void check_reference_equality(const uint8_t *bytes, size_t size) {
	ipm_boot_types_t types = exposed_types;
	types.order = (ipm_boot_order_t){0, 22, true};
	ipm_cbor_reader_t reader = {bytes, size, 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare_in(&reader, &function, types.order) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}

	const ipm_certificates_t prior = {.count = 1, .facts = {{.ref = {7, 3}, .kind = 1}}};
	ipm_certificates_t current = {.count = 2, .facts = {
		{.ref = {5, 1}, .kind = 2}, {.ref = {7, 3}, .kind = 1}}};
	const ipm_observation_t initial = {.before = &prior, .candidate = &current, .remaining = 100};
	ipm_observation_t view = initial;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyPass);
	Assert(!view.fault && view.reads == 3);

	current.facts[1].ref.generation++;
	view = initial;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyReject);
	Assert(!view.fault && view.reads == 3);

	current.facts[1].ref = (ipm_ea01_ref_t){8, 3};
	view = initial;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyReject);
	Assert(!view.fault && view.reads == 3);
}

static void test_reference_equality(void) {
	const uint8_t typed[] = {
		0x81, 2, 0x82, 19, 19, 8, 0x94,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, Const(15, 0), HostRead(11, 18), Store(1), DropValue,
		Load(0), 0x83, 0x18, 0x34, 4, 0x80, Const(15, 0), HostRead(11, 18), Store(2), DropValue,
		Load(1), Load(2), 0x82, 0x18, 0x20, 19, Branch(18),
		Const(8, 0), Return, Const(8, 1), Return,
	};
	const uint8_t erased[] = {
		0x81, 2, 0x82, 19, 19, 8, 0x96,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, Const(15, 0), HostRead(11, 18), Store(1), DropValue,
		Load(0), 0x83, 0x18, 0x34, 4, 0x80, Const(15, 0), HostRead(11, 18), Store(2), DropValue,
		Load(1), HostRead(8, 18), Load(2), HostRead(8, 18), 0x82, 0x18, 0x20, 7, Branch(20),
		Const(8, 0), Return, Const(8, 1), Return,
	};
	check_reference_equality(typed, sizeof(typed));
	check_reference_equality(erased, sizeof(erased));

	/* 宣言の違う参照同士と、参照先の構造体同士は比較できない。 */
	const uint8_t mixed[] = {
		ViewArg, 0x82, 16, 18, PolicyResult, 0x92,
		Load(0), Const(12, 0), HostRead(11, 15), Store(1), DropValue,
		Load(0), Const(12, 0), HostRead(11, 17), Store(2), DropValue,
		Load(1), Load(2), 0x82, 0x18, 0x20, 16, Branch(16), Pass, Return, Reject, Return,
	};
	const uint8_t records[] = {
		ViewArg, 0x82, 16, 15, PolicyResult, 0x92,
		Load(0), Const(12, 0), HostRead(11, 15), Store(1), DropValue,
		Load(0), Load(1), HostRead(13, 15), Store(2), DropValue,
		Load(2), Load(2), 0x82, 0x18, 0x20, 15, Branch(16), Pass, Return, Reject, Return,
	};
	ipm_boot_code_t pool;
	Assert(!verify_state_rule(&pool, mixed, sizeof(mixed)));
	Assert(!verify_state_rule(&pool, records, sizeof(records)));
}

static void test_reference_conversion(void) {
	/* 変更前の参照から型を消し、変更後のビューで再照合する。 */
	const uint8_t bytes[] = {
		0x81, 2, 0x81, 19, 8, 0x8f,
		Load(0), 0x83, 0x18, 0x34, 4, 0x80,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80,
		Const(15, 0), HostRead(11, 18), Store(1), DropValue,
		Load(1), HostRead(8, 18), HostRead(7, 18), DropValue, DropValue,
		Const(8, 0), Return,
	};
	ipm_boot_types_t types = exposed_types;
	types.order = (ipm_boot_order_t){0, 22, true};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare_in(&reader, &function, types.order) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}
	Assert(function.reads == 2);
	ipm_certificates_t prior = {.count = 1, .facts = {{.ref = {7, 3}, .kind = 1}}};
	ipm_certificates_t current = {.count = 2, .facts = {
		{.ref = {5, 1}, .kind = 2}, {.ref = {7, 3}, .kind = 1}}};
	const ipm_observation_t initial = {.before = &prior, .candidate = &current, .remaining = 100};
	ipm_observation_t view = initial;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyPass);
	Assert(view.reads == 3 && !view.fault);

	/* 11命令と変更前の列挙で15単位。残り6単位では2件の照合に届かない。 */
	view = initial;
	view.remaining = 21;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyLimit);
	Assert(view.fault == IpmLookupLimitExceeded && view.reads == 1);

	view = initial;
	current.count = 1;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupInvalid);
	current.count = 2;

	view = initial;
	current.facts[1].ref.generation++;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupInvalid);
	current.facts[1].ref.generation--;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);

	view = initial;
	current.facts[1].kind = 2;
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupInvalid);
}

static void test_request_core_types(void) {
	const uint8_t core[] = {
		ApiStatus, Bool, Context, I16, I32, I64, I8, BootObjectRef, PolicyResult,
		BootRequestKey, RequestMode, BootResourceRef, Transition, U16, U32, U64, U8, View,
	};
	/* 名前順で Core の前後に独自型が並んでも全番号が一対一に対応する。 */
	for (uint8_t start = 0; start <= MaxBootTypes - sizeof(core); start++) {
		const ipm_boot_order_t order = {start, MaxBootTypes, true};
		uint8_t next = CoreTypes;
		for (unsigned index = 0; index < order.count; index++) {
			const unsigned offset = index - start;
			const uint8_t expected = offset < sizeof(core) ? core[offset] : next++;
			Assert(ipm_boot_type(order, index) == expected);
		}
		Assert(next == MaxModuleTypes);
		Assert(ipm_boot_type(order, order.count) == UINT8_MAX);
	}
}

static void test_shifted_core_types(void) {
	/* 先頭に独自型が10個あると View は24になり、CBOR では2バイトになる。 */
	const ipm_boot_order_t order = {.core = 10, .count = 25};
	uint8_t bytes[] = {
		0x81, 0x18, 24, 0x81, 17, 17, 0x84,
		Const(17, 0), Store(1), Load(1), Return,
	};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	Assert(ipm_boot_declare_in(&reader, &function, order));
	Assert(ipm_boot_is_invariant(&function));
	Assert(ipm_boot_verify_functions(&function, 1, &pool));
	Assert(pool.count && ipm_boot_execute(function.entry, 16) == IpmPolicyPass);

	/* 内部の View 番号や範囲外の型をそのまま使わせない。 */
	Assert(ipm_boot_type(order, View) != View);
	Assert(ipm_boot_type(order, 0) == CoreTypes);
	Assert(ipm_boot_type(order, UINT64_MAX) == UINT8_MAX);
	bytes[2] = 25;
	reader.offset = 0;
	Assert(!ipm_boot_declare_in(&reader, &function, order));
}

static void test_distinct_enums(void) {
	/* 同じ値を持つ列挙型でも、型の異なる値は比較できない。 */
	const ipm_boot_types_t types = {.enums = {
		[15] = {.values = {0, 7, UINT32_MAX}, .count = 3},
		[16] = {.values = {0, 7}, .count = 2},
	}};
	Assert(ipm_boot_enum_contains(&types.enums[15], UINT32_MAX));
	Assert(!ipm_boot_enum_contains(&types.enums[15], UINT64_C(1) << 32));
	Assert(!ipm_boot_enum_contains(&types.enums[15], 1));

	uint8_t bytes[] = {
		ViewArg, 0x80, 7, 0x86, Const(15, 7), Const(15, 7),
		0x82, 0x18, 0x20, 15, DropValue, Pass, Return,
	};
	ipm_boot_function_t function;
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_code_t pool;
	pool.count = 0;
	Assert(ipm_boot_declare(&reader, &function));
	Assert(ipm_boot_verify_typed(&function, 1, &pool, &types));
	Assert(pool.count && ipm_boot_execute(function.entry, 16) == IpmPolicyPass);

	bytes[11] = 16;
	pool.count = 0;
	reader.offset = 0;
	Assert(ipm_boot_declare(&reader, &function));
	Assert(!ipm_boot_verify_typed(&function, 1, &pool, &types));
	Assert(!pool.count);
}

/* 変更命令までの燃料を1単位だけ不足させ、発行枠も変更案も残さない。 */
static void check_change_cost(const uint8_t *bytes, size_t size, uint8_t action, bool projected) {
	ipm_boot_types_t types = exposed_types;
	types.kind[15] = IpmLogical;
	types.kind[17] = IpmProjection;
	types.logical_ref = 16;
	ipm_cbor_reader_t reader = {bytes, size, 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare(&reader, &function) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}

	const bool create = action == BootCreate;
	const ipm_certificates_t state = {.count = 1, .facts = {{.ref = {32, 1}, .kind = IpmLogical}}};
	const ipm_boot_value_t args = {.count = 1, .words = {7}};
	ipm_boot_change_t change = {.allowed = 3, .available = 2};
	const uint32_t scan = create && !projected ? 0 : 4;
	const uint32_t fuel = function.length + (projected ? 64 : 32) + scan;
	const uint32_t tail = create ? 4 : 3;
	ipm_observation_t view = {.change = &change, .candidate = &state, .remaining = fuel - tail - 1};
	Assert(ipm_boot_call(function.entry, &view, &args, NULL) == IpmPolicyLimit);
	Assert(view.fault == IpmLookupLimitExceeded && !view.remaining);
	Assert(!change.touched && !change.created && !change.removed && change.available == 2);

	view = (ipm_observation_t){.change = &change, .candidate = &state, .remaining = fuel};
	Assert(ipm_boot_call(function.entry, &view, &args, NULL) == IpmPolicyPass);
	Assert(!view.fault && !view.remaining && change.touched == (create ? 2u : 1u));
	Assert(change.created == (create ? 2u : 0u) && change.removed == (action == BootDestroy));
	Assert(change.state[create] == (action == BootDestroy ? 0u : 7u));
	Assert(change.target[create] == (projected ? LogicalFirst : 0));
}

static void test_change_cost(void) {
	const uint8_t create[] = {
		0x83, Context, U64, Transition, 0x80, PolicyResult, 0x88,
		Load(2), Load(1), 0x82, 0x0b, 15, HostRead(BootCreate, 15),
		DropValue, DropValue, Pass, Return,
	};
	const uint8_t update[] = {
		0x83, Context, U64, Transition, 0x81, 16, PolicyResult, 0x8e,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, Const(12, 0), HostRead(11, 15), Store(3), DropValue,
		Load(2), Load(3), Load(1), 0x82, 0x0b, 15, HostRead(BootUpdate, 15), DropValue, Pass, Return,
	};
	const uint8_t destroy[] = {
		0x83, Context, U64, Transition, 0x81, 16, PolicyResult, 0x8c,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, Const(12, 0), HostRead(11, 15), Store(3), DropValue,
		Load(2), Load(3), HostRead(BootDestroy, 15), DropValue, Pass, Return,
	};
	const uint8_t projected[] = {
		0x83, Context, U64, Transition, 0x81, 16, PolicyResult, 0x8f,
		Load(0), 0x83, 0x18, 0x34, 3, 0x80, Const(12, 0), HostRead(11, 15), Store(3), DropValue,
		Load(2), Load(1), Load(3), 0x82, 0x0b, 17, HostRead(BootCreate, 17),
		DropValue, DropValue, Pass, Return,
	};

	check_change_cost(create, sizeof(create), BootCreate, false);
	check_change_cost(update, sizeof(update), BootUpdate, false);
	check_change_cost(destroy, sizeof(destroy), BootDestroy, false);
	check_change_cost(projected, sizeof(projected), BootCreate, true);
}

/* EA-T34。変更先を二段先に置いても、入口には変更対象が集約される。 */
static void test_transitive_change_authority(void) {
	uint8_t bytes[] = {
		0x83, Context, U64, Transition, 0x80, PolicyResult, 0x85,
		Load(0), Load(1), Load(2), Call(1), Return,
		0x83, Context, U64, Transition, 0x80, PolicyResult, 0x85,
		Load(0), Load(1), Load(2), Call(2), Return,
		0x83, Context, U64, Transition, 0x80, PolicyResult, 0x88,
		Load(2), Load(1), 0x82, 0x0b, 15, HostRead(BootCreate, 15),
		DropValue, DropValue, Pass, Return,
	};
	ipm_boot_types_t types = exposed_types;
	types.kind[15] = IpmLogical;
	types.logical_ref = 16;
	ipm_boot_function_t functions[3];
	ipm_boot_code_t code = {0};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};

	for (size_t i = 0; i < 3; i++)
		Assert(ipm_boot_declare(&reader, &functions[i]));
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	Assert(ipm_boot_check_functions(functions, 3, &code, &types) == IpmBootOk);
	Assert(functions[0].writes == (1u << IpmLogical));
	Assert(functions[1].writes == functions[0].writes);
	Assert(functions[2].writes == functions[0].writes);

	/* 照会入口では変更用ハンドルを渡せない。 */
	bytes[3] = View;
	reader.offset = 0;
	code.count = 0;
	for (size_t i = 0; i < 3; i++)
		Assert(ipm_boot_declare(&reader, &functions[i]));
	Assert(ipm_boot_check_functions(functions, 3, &code, &types) != IpmBootOk);
	Assert(code.count == 0);
}

static void test_projection_read_cost(void) {
	const uint8_t bytes[] = {
		ViewArg, 0x81, 18, PolicyResult, 0x8c,
		Load(0), Const(12, 0), HostRead(11, 17), Store(1), DropValue,
		Load(0), Load(1), HostRead(13, 17), DropValue, DropValue, Pass, Return,
	};
	ipm_boot_types_t types = exposed_types;
	types.kind[15] = IpmLogical;
	types.kind[17] = IpmProjection;
	types.logical_ref = 16;
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	ipm_boot_code_t pool;
	pool.count = 0;
	if (!ipm_boot_declare(&reader, &function) ||
	    !ipm_boot_verify_typed(&function, 1, &pool, &types)) {
		Assert(false);
		return;
	}

	ipm_certificates_t state = {.count = 2, .facts = {
		{.ref = {32, 1}, .kind = IpmLogical},
		{.ref = {33, 1}, .kind = IpmProjection, .links = {{32, 1}}}}};
	/* 列挙、本体、参照先の各走査は7単位。失敗しても済んだ走査を取り消さない。 */
	const uint32_t cost = 8 + 3 * 7;
	ipm_observation_t view = {.candidate = &state, .remaining = cost - 1};
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyLimit);
	Assert(view.fault == IpmLookupLimitExceeded && view.reads == 2 && view.remaining == 6);

	view = (ipm_observation_t){.candidate = &state, .remaining = cost + 4};
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyPass);
	Assert(!view.fault && view.reads == 3 && !view.remaining);

	state.facts[1].links[0].generation++;
	view = (ipm_observation_t){.candidate = &state, .remaining = cost};
	Assert(ipm_boot_call(function.entry, &view, NULL, NULL) == IpmPolicyError);
	Assert(view.fault == IpmLookupInvalid && view.reads == 2 && !view.remaining);
}

int main(void) {
	RunTest(test_change_cost);
	RunTest(test_transitive_change_authority);
	RunTest(test_projection_read_cost);
	RunTest(test_target_authority);
	RunTest(test_subject_context);
	RunTest(test_reference_conversion);
	RunTest(test_reference_equality);
	RunTest(test_request_core_types);
	RunTest(test_shifted_core_types);
	RunTest(test_distinct_enums);
	RunTest(test_local_references);
	RunTest(test_last_local_reference);
	RunTest(test_branches);
	RunTest(test_invalid_flow);
	RunTest(test_staging_capacity);
	RunTest(test_arithmetic);
	RunTest(test_direct_calls);
	RunTest(test_instruction_limits);
	RunTest(test_frame_limits);
	RunTest(test_depth_of_shared_calls);
	RunTest(test_verification_view);
	RunTest(test_read_cost_and_view);
	RunTest(test_typed_host_failures);
	RunTest(test_candidate_calls);
	RunTest(test_child_fault);
	return ipm_test_end();
}
