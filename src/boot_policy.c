/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_policy.h"

#include <stdbool.h>
#include <string.h>

/* Type indexes are valid only after checking the complete Core table. */
enum {
	ApiStatus, Bool, Context, I16, I32, I64, I8, PolicyResult, RequestMode,
	Transition, U16, U32, U64, U8, View
};

enum {
	Nop, Constant, Get, Set, Drop = 7, Dup,
	Add = 0x10, Sub, Mul, Div, Rem, Neg, And, Or, Xor, Not, Shl, Shr, Cast,
	Eq = 0x20, Lt, Le, BoolNot, BoolAnd, BoolOr,
	Jump = 0x30, JumpFalse, Return = 0x33
};

enum { MaxCode = 256, MaxSlots = 256, MaxStack = 256 };

struct program {
	uint8_t slots[MaxSlots];
	ipm_instruction_t *code;
	size_t count;
};

static bool is_signed(uint8_t type) {
	return type >= I16 && type <= I8;
}

static bool integer(uint8_t type) {
	return is_signed(type) || (type >= U16 && type <= U8);
}

static bool scalar(uint8_t type) {
	return integer(type) || type == Bool || type == ApiStatus ||
	       type == PolicyResult || type == RequestMode;
}

static unsigned width(uint8_t type) {
	static const unsigned widths[] = {16, 32, 64, 8};
	return widths[is_signed(type) ? type - I16 : type - U16];
}

static uint64_t mask(uint8_t type) {
	return UINT64_MAX >> (64 - width(type));
}

static bool fits(uint8_t type, int64_t value) {
	const int64_t max = (int64_t)(mask(type) >> 1);
	return value >= -max - 1 && value <= max;
}

static bool read_constant(ipm_cbor_reader_t *reader, ipm_instruction_t *ins) {
	const uint8_t type = ins->arg;
	if (type == Bool) {
		int value;
		if (ipm_cbor_read_bool(reader, &value) != IpmCborOk) return false;
		ins->value = (uint64_t)value;
		return true;
	}
	if (is_signed(type)) {
		int64_t value;
		if (ipm_cbor_read_int(reader, &value) != IpmCborOk || !fits(type, value)) return false;
		ins->value = (uint64_t)value;
		return true;
	}

	if (ipm_cbor_read_uint(reader, &ins->value) != IpmCborOk) return false;
	switch (type) {
	case ApiStatus: return ins->value <= 6;
	case PolicyResult: return ins->value <= 3;
	case RequestMode: return ins->value <= 1;
	default: return integer(type) && ins->value <= mask(type);
	}
}

static bool read_byte(ipm_cbor_reader_t *reader, uint8_t *byte) {
	uint64_t value;
	if (ipm_cbor_read_uint(reader, &value) != IpmCborOk || value > UINT8_MAX) return false;
	*byte = (uint8_t)value;
	return true;
}

static bool decode(ipm_cbor_reader_t *reader, struct program *program, size_t available) {
	uint64_t locals, count;
	if (ipm_cbor_read_array(reader, &locals) != IpmCborOk || locals >= MaxSlots) return false;
	program->slots[0] = View;
	for (size_t i = 1; i <= locals; i++) {
		if (!read_byte(reader, &program->slots[i]) || !scalar(program->slots[i])) return false;
	}

	uint8_t result;
	if (!read_byte(reader, &result) || result != PolicyResult ||
	    ipm_cbor_read_array(reader, &count) != IpmCborOk || count == 0 || count > MaxCode || count > available)
		return false;
	program->count = (size_t)count;

	for (size_t i = 0; i < count; i++) {
		ipm_instruction_t *ins = &program->code[i];
		uint64_t length;
		if (ipm_cbor_read_array(reader, &length) != IpmCborOk || length == 0 ||
		    !read_byte(reader, &ins->op)) return false;

		const uint8_t op = ins->op;
		ins->arg = 0;
		if (op == Nop || op == Return || op == Drop || op == Dup ||
		    (op >= BoolNot && op <= BoolOr)) {
			if (length != 1) return false;
			continue;
		}
		if (length != (op == Constant ? 3u : 2u) || !read_byte(reader, &ins->arg))
			return false;

		const uint8_t arg = ins->arg;
		if (op == Constant) {
			if (!read_constant(reader, ins)) return false;
		} else if (op == Get || op == Set) {
			if (arg > locals) return false;
		} else if (op == Jump || op == JumpFalse) {
			if (arg >= count) return false;
		} else if (op == Eq) {
			if (!scalar(arg)) return false;
		} else if (op == Cast) {
			if (!integer(arg) && arg != Bool) return false;
		} else if ((op >= Add && op <= Shr) || op == Lt || op == Le) {
			if (!integer(arg)) return false;
		} else {
			return false;
		}
	}
	return true;
}

struct state {
	uint64_t initialized[4];
	uint8_t types[MaxStack];
	size_t depth;
};

struct flow {
	struct state entry[MaxCode];
	bool seen[MaxCode], pending[MaxCode];
	uint8_t work[MaxCode];
	size_t count;
};

static void copy_state(struct state *to, const struct state *from) {
	to->depth = from->depth;
	memcpy(to->types, from->types, from->depth);
	memcpy(to->initialized, from->initialized, sizeof(to->initialized));
}

/* At a join, only slots assigned on every incoming path remain initialized. */
static bool merge(struct flow *flow, size_t pc, const struct state *state) {
	struct state *entry = &flow->entry[pc];
	if (flow->seen[pc]) {
		if (entry->depth != state->depth || memcmp(entry->types, state->types, state->depth))
			return false;
		bool changed = false;
		for (size_t i = 0; i < 4; i++) {
			const uint64_t common = entry->initialized[i] & state->initialized[i];
			changed |= common != entry->initialized[i];
			entry->initialized[i] = common;
		}
		if (!changed) return true;
	} else {
		copy_state(entry, state);
		flow->seen[pc] = true;
	}

	if (!flow->pending[pc]) {
		flow->pending[pc] = true;
		flow->work[flow->count++] = (uint8_t)pc;
	}
	return true;
}

static bool pop(struct state *state, uint8_t type) {
	return state->depth && state->types[--state->depth] == type;
}

static bool push(struct state *state, uint8_t type) {
	if (state->depth == MaxStack) return false;
	state->types[state->depth++] = type;
	return true;
}

static bool transfer(struct state *state, ipm_instruction_t *ins, const uint8_t *slots) {
	const uint8_t arg = ins->arg;
	const uint64_t bit = UINT64_C(1) << (arg % 64);
	switch (ins->op) {
	case Nop: case Jump: return true;
	case JumpFalse: return pop(state, Bool);
	case Return: return state->depth == 1 && pop(state, PolicyResult);
	case Constant: return push(state, arg);
	case Get: return (state->initialized[arg / 64] & bit) && push(state, slots[arg]);
	case Set:
		state->initialized[arg / 64] |= bit;
		return pop(state, slots[arg]);
	case Drop:
		if (!state->depth) return false;
		state->depth--;
		return true;
	case Dup: return state->depth && push(state, state->types[state->depth - 1]);
	case BoolNot: return pop(state, Bool) && push(state, Bool);
	case BoolAnd: case BoolOr: return pop(state, Bool) && pop(state, Bool) && push(state, Bool);
	case Cast:
		if (!state->depth) return false;
		ins->source = state->types[--state->depth];
		return (integer(ins->source) || ins->source == Bool) && push(state, arg);
	case Neg: case Not: return pop(state, arg) && push(state, arg);
	case Shl: case Shr: return pop(state, U64) && pop(state, arg) && push(state, arg);
	case Eq: case Lt: case Le: return pop(state, arg) && pop(state, arg) && push(state, Bool);
	default: return pop(state, arg) && pop(state, arg) && push(state, arg);
	}
}

static bool verify(struct program *program) {
	struct flow flow;
	flow.count = 0;
	memset(flow.seen, 0, sizeof(flow.seen));
	memset(flow.pending, 0, sizeof(flow.pending));

	struct state state = {.initialized = {1}};
	if (!merge(&flow, 0, &state)) return false;
	while (flow.count) {
		const size_t pc = flow.work[--flow.count];
		flow.pending[pc] = false;
		copy_state(&state, &flow.entry[pc]);
		ipm_instruction_t *ins = &program->code[pc];
		if (!transfer(&state, ins, program->slots)) return false;
		if (ins->op == Return) continue;
		if (ins->op == Jump || ins->op == JumpFalse) {
			if (!merge(&flow, ins->arg, &state)) return false;
			if (ins->op == Jump) continue;
		}
		if (pc + 1 == program->count || !merge(&flow, pc + 1, &state)) return false;
	}

	/* No instruction may escape the type and initialization checks. */
	for (size_t i = 0; i < program->count; i++) {
		if (!flow.seen[i]) return false;
	}
	return true;
}

/* Signed values are sign-extended. Unsigned values are reduced to their width. */
static bool arithmetic(uint8_t op, uint8_t type, uint64_t a, uint64_t b, uint64_t *out) {
	const bool sign = is_signed(type);
	const int64_t x = (int64_t)a, y = (int64_t)b;
	const uint64_t bits = mask(type);
	int64_t result;

	switch (op) {
	case Add:
		if (!sign) { *out = (a + b) & bits; return true; }
		if (__builtin_add_overflow(x, y, &result)) return false;
		break;
	case Sub:
	case Neg:
		if (!sign) { *out = (a - b) & bits; return true; }
		if (__builtin_sub_overflow(x, y, &result)) return false;
		break;
	case Mul:
		if (!sign) { *out = (a * b) & bits; return true; }
		if (__builtin_mul_overflow(x, y, &result)) return false;
		break;
	case Div:
	case Rem:
		if (b == 0) return false;
		if (!sign) {
			*out = op == Div ? a / b : a % b;
			return true;
		}
		if (x == -(int64_t)(bits >> 1) - 1 && y == -1) return false;
		result = op == Div ? x / y : x % y;
		break;
	case And: *out = a & b; return true;
	case Or: *out = a | b; return true;
	case Xor: *out = a ^ b; return true;
	case Not: *out = sign ? ~b : ~b & bits; return true;
	case Shl:
	case Shr:
		if (b >= width(type) || (sign && x < 0)) return false;
		if (op == Shl && sign && a > ((bits >> 1) >> b)) return false;
		*out = op == Shl ? (a << b) & bits : a >> b;
		return true;
	default: return false;
	}

	if (!fits(type, result)) return false;
	*out = (uint64_t)result;
	return true;
}

static bool convert(const ipm_instruction_t *ins, uint64_t *value) {
	if (ins->arg == Bool) {
		*value = *value != 0;
		return true;
	}
	if (!is_signed(ins->arg)) {
		*value &= mask(ins->arg);
		return true;
	}
	if (!is_signed(ins->source) && *value > INT64_MAX) return false;
	return fits(ins->arg, (int64_t)*value);
}

/* Verification proves stack bounds and slot initialization for every path.
 * The initial View is opaque and cannot be dereferenced by this profile. */
ipm_policy_result_t ipm_boot_execute(const ipm_instruction_t *code, uint32_t fuel) {
	uint64_t slots[MaxSlots], stack[MaxStack];
	size_t pc = 0, depth = 0;
	slots[0] = 0;

	while (fuel) {
		fuel--;
		const ipm_instruction_t *ins = &code[pc++];
		const uint8_t arg = ins->arg;
		switch (ins->op) {
		case Nop: break;
		case Constant: stack[depth++] = ins->value; break;
		case Get: stack[depth++] = slots[arg]; break;
		case Set: slots[arg] = stack[--depth]; break;
		case Drop: depth--; break;
		case Dup:
			stack[depth] = stack[depth - 1];
			depth++;
			break;
		case Jump: pc = arg; break;
		case JumpFalse:
			if (!stack[--depth]) pc = arg;
			break;
		case Return: return (ipm_policy_result_t)stack[0];
		case Cast:
			if (!convert(ins, &stack[depth - 1])) return IpmPolicyError;
			break;
		case BoolNot: stack[depth - 1] ^= 1; break;
		case Neg: case Not:
			if (!arithmetic(ins->op, arg, 0, stack[depth - 1], &stack[depth - 1]))
				return IpmPolicyError;
			break;
		default: {
			const uint64_t b = stack[--depth], a = stack[depth - 1];
			uint64_t *out = &stack[depth - 1];
			switch (ins->op) {
			case BoolAnd: *out = a & b; break;
			case BoolOr: *out = a | b; break;
			case Eq: *out = a == b; break;
			case Lt: *out = is_signed(arg) ? (int64_t)a < (int64_t)b : a < b; break;
			case Le: *out = is_signed(arg) ? (int64_t)a <= (int64_t)b : a <= b; break;
			default:
				if (!arithmetic(ins->op, arg, a, b, out)) return IpmPolicyError;
			}
			break;
		}
		}
	}
	return IpmPolicyLimit;
}

const ipm_instruction_t *ipm_boot_verify(ipm_cbor_reader_t *reader, ipm_boot_code_t *code) {
	if (code->count >= MaxBootCode) return NULL;
	struct program program;
	program.code = code->instructions + code->count;
	if (!decode(reader, &program, MaxBootCode - code->count) || !verify(&program)) return NULL;
	code->count += program.count;
	return program.code;
}
