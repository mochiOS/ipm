/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/boot_policy.h"
#include "framework/test.h"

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

int main(void) {
	RunTest(test_branches);
	RunTest(test_invalid_flow);
	RunTest(test_staging_capacity);
	RunTest(test_arithmetic);
	return ipm_test_end();
}
