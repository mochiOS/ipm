/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_policy.h"
#include "ea01_ref.h"
#include "memory_claim.h"

#include <stdbool.h>
#include <string.h>

enum {
	Nop, Constant, Get, Set, Address, Load, Store, Drop, Dup, Field, WithField, Construct = 0x0b, Index, WithIndex, MakeArray,
	Add = 0x10, Sub, Mul, Div, Rem, Neg, And, Or, Xor, Not, Shl, Shr, Cast,
	Eq = 0x20, Lt, Le, BoolNot, BoolAnd, BoolOr,
	Jump = 0x30, JumpFalse, Call, Return, Host = 0x34
};

enum { Subject = 1, Mode, Before, After, Authority, RequestKey, RefCheck, RefErase, Count = 10, At, Exists, Read, Overlap = 16 };

enum { MaxCode = 256, MaxSlots = 256, MaxStack = 256, FrameWords = 512 };

struct program {
	ipm_boot_order_t order;
	uint8_t slots[MaxSlots];
	uint16_t offsets[MaxSlots];
	uint8_t words[MaxBootTypes];
	const ipm_boot_types_t *types;
	uint64_t reads;
	uint8_t result;
	uint16_t arity;
	const ipm_boot_function_t *functions;
	size_t function_count;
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

static bool enum_type(const ipm_boot_types_t *types, uint8_t type) {
	return types && type >= CoreTypes && type < MaxBootTypes && types->enums[type].count;
}

bool ipm_boot_enum_contains(const ipm_boot_enum_t *variants, uint64_t value) {
	if (!variants->count || variants->count > MaxBootVariants || value > UINT32_MAX) return false;
	/* eac が生成する0始まりの連番は、重複と並びを起動時に検査済み。 */
	if (variants->values[variants->count - 1] == variants->count - 1u)
		return value < variants->count;

	size_t low = 0, high = variants->count;
	while (low < high) {
		const size_t mid = low + (high - low) / 2;
		if (variants->values[mid] == value) return true;
		if (variants->values[mid] < value) low = mid + 1;
		else high = mid;
	}
	return false;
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
		ins->operand.value = (uint64_t)value;
		return true;
	}
	if (is_signed(type)) {
		int64_t value;
		if (ipm_cbor_read_int(reader, &value) != IpmCborOk || !fits(type, value)) return false;
		ins->operand.value = (uint64_t)value;
		return true;
	}

	if (ipm_cbor_read_uint(reader, &ins->operand.value) != IpmCborOk) return false;
	switch (type) {
	case ApiStatus: return ins->operand.value <= 6;
	case PolicyResult: return ins->operand.value <= 3;
	case RequestMode: return ins->operand.value <= 1;
	default: return integer(type) && ins->operand.value <= mask(type);
	}
}

bool ipm_boot_read_scalar(ipm_cbor_reader_t *reader, uint8_t type, uint64_t *value) {
	ipm_instruction_t constant = {.arg = type};
	if ((!integer(type) && type != Bool) || !read_constant(reader, &constant)) return false;
	*value = constant.operand.value;
	return true;
}

static bool read_byte(ipm_cbor_reader_t *reader, uint8_t *byte) {
	uint64_t value;
	if (ipm_cbor_read_uint(reader, &value) != IpmCborOk || value > UINT8_MAX) return false;
	*byte = (uint8_t)value;
	return true;
}

static bool read_type(ipm_cbor_reader_t *reader, ipm_boot_order_t order, uint8_t *type) {
	uint64_t index;
	if (ipm_cbor_read_uint(reader, &index) != IpmCborOk) return false;
	*type = ipm_boot_type(order, index);
	return *type < MaxBootTypes;
}

ipm_boot_result_t ipm_boot_read_declaration(ipm_cbor_reader_t *reader, ipm_boot_function_t *function,
					    ipm_boot_order_t order) {
	if (order.count > MaxBootTypes) return IpmBootLimit;
	if (order.core + CoreTypes > order.count) return IpmBootType;
	uint64_t arity;
	if (ipm_cbor_read_array(reader, &arity) != IpmCborOk) return IpmBootBytecode;
	if (arity > MaxSlots) return IpmBootLimit;

	/* 引数型をすべて検査し、検査済みの列を直接保持する。 */
	const size_t start = reader->offset;
	for (size_t i = 0; i < arity; i++) {
		uint8_t type;
		if (!read_type(reader, order, &type) || !(scalar(type) || type == View || type == Context || type == Transition ||
						  (type >= CoreTypes && type < MaxBootTypes))) return IpmBootType;
	}

	const size_t body = reader->offset;
	*function = (ipm_boot_function_t){
		.order = order, .params = reader->buf + start, .arity = (uint16_t)arity,
	};
	if (ipm_cbor_skip_value(reader) != IpmCborOk) return IpmBootBytecode;
	if (!read_type(reader, order, &function->result) ||
	    !(scalar(function->result) || (function->result >= CoreTypes && function->result < MaxBootTypes)))
		return IpmBootType;
	if (ipm_cbor_skip_value(reader) != IpmCborOk) return IpmBootBytecode;
	function->body_size = reader->offset - body;
	return IpmBootOk;
}

bool ipm_boot_is_invariant(const ipm_boot_function_t *function) {
	return function->arity == 1 && ipm_boot_first_param(function) == View && function->result == PolicyResult;
}

static bool resource(const ipm_boot_types_t *types, uint8_t type) {
	return types && type >= CoreTypes && type == types->memory_resource;
}

static bool alias_type(const ipm_boot_types_t *types, uint8_t type) {
	return types && type >= CoreTypes && type == types->resource_alias;
}

static bool object(const ipm_boot_types_t *types, uint8_t type) {
	return types && type < MaxBootTypes && types->kind[type];
}

static bool record_type(const ipm_boot_types_t *types, uint8_t type) {
	return types && type >= CoreTypes && type < MaxBootTypes && types->records[type].count;
}

static uint8_t member_type(const ipm_boot_types_t *types, uint8_t type, uint8_t index) {
	if (alias_type(types, type)) return index < 2 ? types->reference[types->memory_resource] : U64;
	if (resource(types, type)) return U64;
	if (type == BootRequestKey) return index ? U64 : BootObjectRef;
	if (object(types, type)) {
		if (!index) return U64;
		return ipm_projected_kind(types->kind[type]) ? types->logical_ref : Bool;
	}
	return types->records[type].fields[index];
}

static bool local_type(const ipm_boot_types_t *types, uint8_t type) {
	return ((type == BootRequestKey || type == BootObjectRef) && types && types->order.extended) ||
	       scalar(type) || enum_type(types, type) || resource(types, type) || alias_type(types, type) ||
	       object(types, type) || record_type(types, type) ||
	       (types && type < MaxBootTypes && types->is_reference[type]);
}

/* 構造体と配列を宣言順の連続した語として扱う。型の循環と過大な展開をここで拒否する。 */
static ipm_boot_result_t record_layout(const ipm_boot_types_t *types, uint8_t type, uint8_t *widths) {
	if (widths[type]) return widths[type] == UINT8_MAX ? IpmBootType : IpmBootOk;
	const ipm_boot_record_t *record = &types->records[type];
	if (!record->count) return IpmBootType;
	if (record->count > MaxBootFields) return IpmBootLimit;

	widths[type] = UINT8_MAX;
	const bool result = record->fields[0] == PolicyResult;
	if (result && (record->count != 2 || types->is_array[type])) return IpmBootType;
	unsigned words = 0;
	for (size_t i = 0; i < record->count; i++) {
		const uint8_t field = record->fields[i];
		if (field >= MaxBootTypes) return IpmBootType;
		if (types->is_array[type] && field != record->fields[0]) return IpmBootType;
		if (record_type(types, field)) {
			if (types->records[field].fields[0] == PolicyResult) return IpmBootType;
			const ipm_boot_result_t status = record_layout(types, field, widths);
			if (status != IpmBootOk) return status;
		} else if (field != Bool && !integer(field) && !enum_type(types, field) && !(result && i == 0)) return IpmBootType;
		words += widths[field];
		if (words > MaxBootFields + (unsigned)result) return IpmBootLimit;
	}
	widths[type] = (uint8_t)words;
	return IpmBootOk;
}

static ipm_boot_result_t layout(const ipm_boot_types_t *types, uint8_t *widths) {
	memset(widths, 1, MaxBootTypes);
	widths[BootObjectRef] = 2;
	widths[BootRequestKey] = 3;
	if (!types) return IpmBootOk;
	for (uint8_t type = CoreTypes; type < MaxBootTypes; type++) {
		if (alias_type(types, type)) widths[type] = 5;
		else if (record_type(types, type)) widths[type] = 0;
		else if (object(types, type) && (types->has_exhausted[type] ||
			 ipm_projected_kind(types->kind[type]))) widths[type] = 2;
	}
	for (uint8_t type = CoreTypes; type < MaxBootTypes; type++) {
		if (widths[type]) continue;
		const ipm_boot_result_t status = record_layout(types, type, widths);
		if (status != IpmBootOk) return status;
	}
	return IpmBootOk;
}

ipm_boot_result_t ipm_boot_check_layout(const ipm_boot_types_t *types) {
	uint8_t widths[MaxBootTypes];
	return layout(types, widths);
}

/* 検証中だけ型番号の外側に参照先のスロット番号を保持する。 */
static uint16_t value_words(const struct program *program, uint16_t type) {
	return type < MaxBootTypes ? program->words[type] : 1;
}

static unsigned words_in(const struct program *program, const uint16_t *types, size_t count) {
	unsigned total = 0;
	for (size_t i = 0; i < count; i++) total += value_words(program, types[i]);
	return total;
}

/* 既存の16バイトの値を1単位とし、追加のコピー量を命令に固定する。 */
static void copy_cost(ipm_instruction_t *ins, unsigned words) {
	ins->extra = words ? (uint8_t)((words - 1) / 2) : 0;
}

static bool decode_member(ipm_cbor_reader_t *reader, const struct program *program,
			  ipm_instruction_t *ins, uint64_t length) {
	if (length != (ins->op == Construct ? 2u : 3u) || !read_type(reader, program->order, &ins->arg)) return false;
	const uint8_t type = ins->arg;
	const ipm_boot_types_t *types = program->types;
	if (type == BootRequestKey) {
		if (!types || !types->order.extended || ins->op != Field) return false;
	} else if (resource(types, type) || alias_type(types, type)) {
		if (ins->op != Field) return false;
	} else if (!object(types, type) && !record_type(types, type)) return false;
	if (types->is_array[type]) return false;
	const uint8_t fields = type == BootRequestKey ? 2 :
		(object(types, type) || resource(types, type) || alias_type(types, type)) ? program->words[type] : types->records[type].count;
	ins->arity = fields;
	ins->operand.value = program->words[type];
	if (ins->op == Construct) {
		copy_cost(ins, program->words[type]);
		return true;
	}

	if (!read_byte(reader, &ins->source) || ins->source >= fields) return false;
	if (ins->op == WithField && object(types, type)) return false;
	unsigned offset = 0;
	for (uint8_t i = 0; i < ins->source; i++)
		offset += program->words[member_type(types, type, i)];

	ins->target = (uint16_t)offset;
	ins->arity = program->words[member_type(types, type, ins->source)];
	copy_cost(ins, ins->op == Field ? ins->arity : program->words[type]);
	return true;
}

static bool decode_array(ipm_cbor_reader_t *reader, const struct program *program,
			 ipm_instruction_t *ins) {
	if (!read_type(reader, program->order, &ins->arg)) return false;
	const uint8_t type = ins->arg;
	const ipm_boot_types_t *types = program->types;
	if (!record_type(types, type) || !types->is_array[type]) return false;

	const ipm_boot_record_t *record = &types->records[type];
	ins->target = record->count;
	ins->arity = ins->op == MakeArray ? record->count : program->words[record->fields[0]];
	ins->operand.value = program->words[type];
	copy_cost(ins, ins->op == Index ? ins->arity : program->words[type]);
	return true;
}

static bool decode_host(ipm_cbor_reader_t *reader, struct program *program, ipm_instruction_t *ins) {
	uint64_t count;
	uint8_t type;
	if (!read_byte(reader, &ins->arg) || ipm_cbor_read_array(reader, &count) != IpmCborOk)
		return false;
	if (ins->arg == Subject || ins->arg == RequestKey) {
		copy_cost(ins, program->words[ins->arg == Subject ? BootObjectRef : BootRequestKey]);
		return count == 0 && program->order.extended;
	}
	if (ins->arg == Mode || ins->arg == Before || ins->arg == After) return count == 0;
	const bool mutation = ins->arg >= BootCreate && ins->arg <= BootEdgeUpdate;
	const bool conversion = ins->arg == RefCheck || ins->arg == RefErase;
	if (conversion && !program->order.extended) return false;
	if (count != (ins->arg == Overlap ? 2u : 1u) || !read_type(reader, program->order, &type))
		return false;

	/* 実資源は読取り専用。依存マスクのビット0は固定台帳に割り当てる。 */
	if (alias_type(program->types, type)) {
		if (ins->arg != BootEdgeCount && ins->arg != BootEdgeAt) return false;
		ins->target = type;
		ins->source = 0;
		ins->arity = program->types->reference[type];
		program->reads |= BootAliasRead;
		return ins->arity && ins->arity < MaxBootTypes;
	}
	if (resource(program->types, type)) {
		uint8_t other;
		if (ins->arg == Overlap) {
			if (!read_type(reader, program->order, &other) || other != type) return false;
		} else if (ins->arg != Count && ins->arg != At && ins->arg != Read) return false;

		ins->target = type;
		ins->source = 0;
		ins->arity = program->types->reference[type];
		program->reads |= 1u;
		return ins->arg == Count || (ins->arity && ins->arity < MaxBootTypes);
	}

	if ((!mutation && !conversion && ins->arg != Authority && (ins->arg < Count || ins->arg > BootEdgeAt)) ||
	    !object(program->types, type)) return false;

	ins->source = program->types->kind[type];
	ins->operand.value = program->words[type];
	ins->target = type;
	ins->arity = program->types->reference[type];
	if (ins->source >= IpmKindLimit || ins->arity >= MaxBootTypes) return false;
	if (ins->arg != Count && !ins->arity) return false;
	const bool edge = ins->arg == BootEdgeCount || ins->arg == BootEdgeAt || ins->arg >= BootLink;
	if (edge != ipm_edge_kind(ins->source)) return false;
	if (ins->arg == RefErase) return true;
	if (edge) {
		const ipm_boot_types_t *types = program->types;
		const ipm_edge_types_t pair = types->endpoints[ins->source - IpmEdge];
		if (pair.source >= MaxBootTypes || pair.target >= MaxBootTypes || program->words[type] != 1)
			return false;
		ins->operand.endpoints = (ipm_edge_types_t){types->kind[pair.source], types->kind[pair.target]};
		if (!mutation) program->reads |= 1u << ins->source;
		return true;
	}
	if (mutation) {
		/* 発行枠、型、世代、権限と二重変更の照合を変更前に課金する。
		 * 参照属性のある型では新旧の端点照合も含める。 */
		const bool projected = ipm_projected_kind(ins->source);
		ins->extra = projected ? 64 : 32;
		if (projected) return ins->operand.value == 2;
		return ins->source == IpmLogical && ins->operand.value == 1;
	}
	program->reads |= 1u << ins->source;
	return true;
}

static bool decode_equality(const ipm_boot_types_t *types, ipm_instruction_t *ins) {
	const uint8_t type = ins->arg;
	ins->source = 0;
	if (scalar(type) || enum_type(types, type)) return true;
	if (!types) return false;
	if (type == BootObjectRef) {
		ins->arity = 2;
		return types->order.extended;
	}
	if (!types->is_reference[type]) return false;

	/* 固定台帳の資源と別名は、評価中に変わらない位置と端点の組で比較できる。 */
	for (uint8_t i = CoreTypes; i < MaxBootTypes; i++) {
		if (types->reference[i] != type) continue;
		if (resource(types, i) || alias_type(types, i)) return true;
		ins->source = types->kind[i];
		return ins->source && ins->source < IpmKindLimit;
	}
	return false;
}

static bool decode_constant(ipm_cbor_reader_t *reader, const ipm_boot_types_t *types,
			    ipm_instruction_t *ins) {
	const uint8_t type = ins->arg;
	/* 端点の型付き空参照は検索時にワイルドカードとして扱う。 */
	if (types && type < MaxBootTypes && types->endpoint_ref[type]) {
		ins->operand.value = 0;
		return ipm_cbor_read_null(reader) == IpmCborOk;
	}
	if (!enum_type(types, type)) return read_constant(reader, ins);
	return ipm_cbor_read_uint(reader, &ins->operand.value) == IpmCborOk &&
		ipm_boot_enum_contains(&types->enums[type], ins->operand.value);
}

static ipm_boot_result_t decode(ipm_cbor_reader_t *reader, struct program *program, size_t available) {
	uint64_t locals, count;
	if (ipm_cbor_read_array(reader, &locals) != IpmCborOk) return IpmBootBytecode;
	if (locals > (uint64_t)MaxSlots - program->arity) return IpmBootLimit;
	const size_t slots = program->arity + (size_t)locals;
	for (size_t i = program->arity; i < slots; i++) {
		if (!read_type(reader, program->order, &program->slots[i]) || !local_type(program->types, program->slots[i])) return IpmBootBytecode;
	}

	unsigned used = 0;
	for (size_t i = 0; i < slots; i++) {
		program->offsets[i] = (uint16_t)used;
		used += program->words[program->slots[i]];
		if (used > FrameWords) return IpmBootLimit;
	}

	uint8_t result;
	if (!read_type(reader, program->order, &result) || result != program->result ||
	    ipm_cbor_read_array(reader, &count) != IpmCborOk || count == 0)
		return IpmBootBytecode;
	if (count > MaxCode || count > available) return IpmBootLimit;
	program->count = (size_t)count;

	for (size_t i = 0; i < count; i++) {
		ipm_instruction_t *ins = &program->code[i];
		uint64_t length;
		if (ipm_cbor_read_array(reader, &length) != IpmCborOk || length == 0 ||
		    !read_byte(reader, &ins->op)) return IpmBootBytecode;

		const uint8_t op = ins->op;
		ins->arity = 0;
		ins->arg = 0;
		ins->extra = 0;
		if (op == Host) {
			if (length != 3 || !decode_host(reader, program, ins)) return IpmBootBytecode;
			continue;
		}
		if (op == Index || op == WithIndex || op == MakeArray) {
			if (length != 2 || !decode_array(reader, program, ins)) return IpmBootBytecode;
			continue;
		}
		if (op == Field || op == WithField || op == Construct) {
			if (!decode_member(reader, program, ins, length)) return IpmBootBytecode;
			continue;
		}
		if (op == Call) {
			uint64_t index;
			if (length != 2 || ipm_cbor_read_uint(reader, &index) != IpmCborOk ||
			    index >= program->function_count) return IpmBootBytecode;
			ins->target = (uint16_t)index;
			ins->arity = program->functions[index].arity;
			continue;
		}
		if (op == Nop || op == Load || op == Store || op == Return || op == Drop || op == Dup ||
		    (op >= BoolNot && op <= BoolOr)) {
			if (length != 1) return IpmBootBytecode;
			continue;
		}
		if (length != (op == Constant ? 3u : 2u) || !read_byte(reader, &ins->arg))
			return IpmBootBytecode;

		/* スロット番号と分岐先は型番号ではない。 */
		if (op != Get && op != Set && op != Address && op != Jump && op != JumpFalse) {
			ins->arg = ipm_boot_type(program->order, ins->arg);
			if (ins->arg >= MaxBootTypes) return IpmBootBytecode;
		}
		const uint8_t arg = ins->arg;
		if (op == Constant) {
			if (!decode_constant(reader, program->types, ins)) return IpmBootBytecode;
		} else if (op == Get || op == Set || op == Address) {
			if (arg >= slots) return IpmBootBytecode;
			if (op == Address) continue;
			ins->target = program->offsets[arg];
			ins->arity = program->words[program->slots[arg]];
			copy_cost(ins, ins->arity);
		} else if (op == Jump || op == JumpFalse) {
			if (arg >= count) return IpmBootBytecode;
		} else if (op == Eq) {
			if (!decode_equality(program->types, ins)) return IpmBootBytecode;
		} else if (op == Cast) {
			if (!integer(arg) && arg != Bool) return IpmBootBytecode;
		} else if ((op >= Add && op <= Shr) || op == Lt || op == Le) {
			if (!integer(arg)) return IpmBootBytecode;
		} else {
			return IpmBootBytecode;
		}
	}
	return IpmBootOk;
}

struct state {
	uint64_t initialized[4];
	uint16_t types[MaxStack];
	size_t depth;
	bool limit_exceeded;
};

struct flow {
	struct state entry[MaxCode];
	bool seen[MaxCode], pending[MaxCode];
	uint8_t work[MaxCode];
	size_t count;
};

static void copy_state(struct state *to, const struct state *from) {
	to->depth = from->depth;
	memcpy(to->types, from->types, from->depth * sizeof(*from->types));
	memcpy(to->initialized, from->initialized, sizeof(to->initialized));
}

/* At a join, only slots assigned on every incoming path remain initialized. */
static bool merge(struct flow *flow, size_t pc, const struct state *state) {
	struct state *entry = &flow->entry[pc];
	if (flow->seen[pc]) {
		if (entry->depth != state->depth || memcmp(entry->types, state->types, state->depth * sizeof(*state->types)))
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

/* 容量超過はその場で検査を終了するため、合流先には伝播させない。 */
static bool stack_limit(struct state *state) {
	state->limit_exceeded = true;
	return false;
}

static bool push(struct state *state, uint16_t type) {
	if (state->depth == MaxStack) return stack_limit(state);
	state->types[state->depth++] = type;
	return true;
}

static bool edge_signature(struct state *state, const ipm_instruction_t *ins,
			   const ipm_boot_types_t *types) {
	const ipm_edge_types_t pair = ins->source ? types->endpoints[ins->source - IpmEdge] :
		(ipm_edge_types_t){types->memory_resource, types->memory_resource};
	const uint8_t source = types->reference[pair.source];
	const uint8_t target = types->reference[pair.target];
	const uint8_t edge = (uint8_t)ins->arity;
	const uint8_t attrs = (uint8_t)ins->target;
	switch (ins->arg) {
	case BootEdgeCount:
		return pop(state, target) && pop(state, source) && pop(state, View) &&
		       push(state, ApiStatus) && push(state, U64);
	case BootEdgeAt:
		return pop(state, U64) && pop(state, target) && pop(state, source) &&
		       pop(state, View) && push(state, ApiStatus) && push(state, edge) &&
		       push(state, source) && push(state, target) && push(state, attrs);
	case BootLink:
		return pop(state, attrs) && pop(state, target) && pop(state, source) &&
		       pop(state, Transition) && push(state, ApiStatus) && push(state, edge);
	case BootUnlink: case BootEdgeUpdate:
		return (ins->arg == BootUnlink || pop(state, attrs)) && pop(state, edge) &&
		       pop(state, Transition) && push(state, ApiStatus);
	default: return false;
	}
}

static bool local_access(struct state *state, ipm_instruction_t *ins, const struct program *program) {
	const bool store = ins->op == Store;
	if (state->depth < (store ? 2u : 1u)) return false;
	const size_t index = state->depth - (store ? 2 : 1);
	const uint16_t reference = state->types[index];
	if (reference < MaxBootTypes) return false;

	/* 合流時にも同じスロットを指す。実行時の値からアドレスを作らない。 */
	const unsigned slot = reference - MaxBootTypes;
	const uint8_t type = program->slots[slot];
	const uint64_t bit = UINT64_C(1) << (slot % 64);
	ins->target = program->offsets[slot];
	ins->arity = program->words[type];
	copy_cost(ins, ins->arity);

	if (store) {
		if (!pop(state, type)) return false;
		state->depth--;
		state->initialized[slot / 64] |= bit;
		return true;
	}
	if (!(state->initialized[slot / 64] & bit)) return false;
	state->types[index] = type;
	return true;
}

static bool transfer(struct state *state, ipm_instruction_t *ins, const struct program *program) {
	const uint8_t *slots = program->slots;
	const uint8_t arg = ins->arg;
	const uint64_t bit = UINT64_C(1) << (arg % 64);
	switch (ins->op) {
	case Nop: case Jump: return true;
	case JumpFalse: return pop(state, Bool);
	case Return:
		ins->arity = program->words[program->result];
		copy_cost(ins, ins->arity);
		return state->depth == 1 && pop(state, program->result);
	case Call: {
		const ipm_boot_function_t *target = &program->functions[ins->target];
		if (target->result >= MaxBootTypes || state->depth < target->arity) return false;
		state->depth -= target->arity;
		const uint8_t *params = target->params;
		const uint16_t *arguments = state->types + state->depth;
		for (size_t i = 0; i < target->arity; i++) {
			if (arguments[i] != ipm_boot_param(target, &params)) return false;
		}
		ins->arity = (uint16_t)words_in(program, arguments, target->arity);
		if (ins->arity > FrameWords) return stack_limit(state);
		copy_cost(ins, ins->arity);
		return push(state, target->result);
	}
	case Field: return pop(state, arg) && push(state, member_type(program->types, arg, ins->source));
	case WithField:
		return pop(state, member_type(program->types, arg, ins->source)) &&
		       pop(state, arg) && push(state, arg);
	case Index:
		return pop(state, U64) && pop(state, arg) && push(state, member_type(program->types, arg, 0));
	case WithIndex:
		return pop(state, member_type(program->types, arg, 0)) &&
		       pop(state, U64) && pop(state, arg) && push(state, arg);
	case MakeArray: case Construct:
		for (uint16_t i = ins->arity; i; i--) {
			if (!pop(state, member_type(program->types, arg, (uint8_t)(i - 1)))) return false;
		}
		return push(state, arg);
	case Host: {
		if (arg == Subject) return pop(state, Context) && push(state, BootObjectRef);
		if (arg == RequestKey) return pop(state, Context) && push(state, BootRequestKey);
		if (arg == Mode || arg == Before || arg == After)
			return pop(state, Context) && push(state, arg == Mode ? RequestMode : View);
		if (ipm_edge_kind(ins->source) || arg == BootEdgeCount || arg == BootEdgeAt)
			return edge_signature(state, ins, program->types);
		const uint8_t reference = (uint8_t)ins->arity;
		if (arg == Overlap)
			return pop(state, U64) && pop(state, U64) && pop(state, reference) &&
			       pop(state, U64) && pop(state, U64) && pop(state, reference) &&
			       pop(state, View) && push(state, ApiStatus) && push(state, Bool);
		if (arg == Authority)
			return pop(state, U64) && pop(state, reference) &&
			       pop(state, Context) && push(state, PolicyResult);
		if (arg == RefErase) return pop(state, reference) && push(state, BootObjectRef);
		if (arg == RefCheck)
			return pop(state, BootObjectRef) && pop(state, View) &&
			       push(state, ApiStatus) && push(state, reference);
		if (arg >= BootCreate) {
			if (arg != BootDestroy && !pop(state, (uint8_t)ins->target)) return false;
			if (arg != BootCreate && !pop(state, reference)) return false;
			if (!pop(state, Transition) || !push(state, ApiStatus)) return false;
			return arg != BootCreate || push(state, reference);
		}
		if (arg == At && !pop(state, U64)) return false;
		if ((arg == Exists || arg == Read) && !pop(state, reference)) return false;
		if (!pop(state, View) || !push(state, ApiStatus)) return false;
		if (arg == At) return push(state, reference);
		if (arg == Read) return push(state, (uint8_t)ins->target);
		return push(state, arg == Count ? U64 : Bool);
	}
	case Constant: return push(state, arg);
	case Address: return push(state, MaxBootTypes + arg);
	case Load: case Store: return local_access(state, ins, program);
	case Get: return (state->initialized[arg / 64] & bit) && push(state, slots[arg]);
	case Set:
		state->initialized[arg / 64] |= bit;
		return pop(state, slots[arg]);
	case Drop: case Dup:
		if (!state->depth) return false;
		ins->arity = value_words(program, state->types[state->depth - 1]);
		if (ins->op == Dup) {
			copy_cost(ins, ins->arity);
			return push(state, state->types[state->depth - 1]);
		}
		state->depth--;
		return true;
	case BoolNot: return pop(state, Bool) && push(state, Bool);
	case BoolAnd: case BoolOr: return pop(state, Bool) && pop(state, Bool) && push(state, Bool);
	case Cast:
		if (!state->depth || state->types[state->depth - 1] >= MaxBootTypes) return false;
		ins->source = (uint8_t)state->types[--state->depth];
		return (integer(ins->source) || ins->source == Bool) && push(state, arg);
	case Neg: case Not: return pop(state, arg) && push(state, arg);
	case Shl: case Shr: return pop(state, U64) && pop(state, arg) && push(state, arg);
	case Eq: case Lt: case Le: return pop(state, arg) && pop(state, arg) && push(state, Bool);
	default: return pop(state, arg) && pop(state, arg) && push(state, arg);
	}
}

static ipm_boot_result_t verify(struct program *program) {
	struct flow flow;
	flow.count = 0;
	memset(flow.seen, 0, sizeof(flow.seen));
	memset(flow.pending, 0, sizeof(flow.pending));

	struct state state = {0};
	for (size_t i = 0; i < program->arity; i++)
		state.initialized[i / 64] |= UINT64_C(1) << (i % 64);
	if (!merge(&flow, 0, &state)) return IpmBootBytecode;
	while (flow.count) {
		const size_t pc = flow.work[--flow.count];
		flow.pending[pc] = false;
		copy_state(&state, &flow.entry[pc]);
		ipm_instruction_t *ins = &program->code[pc];
		if (!transfer(&state, ins, program))
			return state.limit_exceeded ? IpmBootLimit : IpmBootBytecode;
		if (words_in(program, state.types, state.depth) > FrameWords) return IpmBootLimit;
		if (ins->op == Return) continue;
		if (ins->op == Jump || ins->op == JumpFalse) {
			if (!merge(&flow, ins->arg, &state)) return IpmBootBytecode;
			if (ins->op == Jump) continue;
		}
		if (pc + 1 == program->count || !merge(&flow, pc + 1, &state)) return IpmBootBytecode;
	}

	/* 未到達の命令も型と初期化の検査から外さない。 */
	for (size_t i = 0; i < program->count; i++) {
		if (!flow.seen[i]) return IpmBootBytecode;
	}
	return IpmBootOk;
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

/* 第2フィールドは明示的に宣言された権限レコードだけで使用する。 */
struct frame {
	const ipm_instruction_t *entry;
	uint64_t slots[FrameWords], stack[FrameWords];
	size_t pc, depth;
};

/* 参照の発行元と位置は評価中だけ有効。別のビューでは識別子と世代で再解決する。 */
const ipm_fact_t *ipm_boot_source(const ipm_observation_t *view, uint64_t handle) {
	const bool prior = handle > IpmInvariantCapacity;
	const ipm_certificates_t *source = prior ? view->before : view->candidate;
	const uint64_t index = handle - (prior ? IpmInvariantCapacity : 0);
	if (!source || source->count > IpmInvariantCapacity || !index || index > source->count)
		return NULL;
	return &source->facts[index - 1];
}

/* 空参照と候補内で新規発行した参照はそれぞれ一意で、既存の参照とは重ならない。 */
static bool equal_handles(const ipm_observation_t *view, uint64_t left, uint64_t right) {
	if (left == right) return true;
	const ipm_fact_t *a = ipm_boot_source(view, left);
	const ipm_fact_t *b = ipm_boot_source(view, right);
	return a && b && same_ref(a->ref, b->ref);
}

/* 状態本体への書込みは行わず、同じ発行枠への二重変更も拒否する。 */
static bool host_change(const ipm_instruction_t *ins, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	ipm_boot_change_t *change = view->change;
	if (!change) return false;
	const uint8_t action = ins->arg;
	const bool projected = ipm_projected_kind(ins->source);
	uint64_t target = 0;
	if (projected && action != BootDestroy) {
		target = ipm_boot_endpoint(view, stack[--*depth]);
		if (!(logical_bit(target) & change->allowed)) return false;
	}
	const uint64_t value = action == BootDestroy ? 0 : stack[--*depth];
	uint64_t bit;
	if (action == BootCreate) {
		if (!change->available) return false;
		bit = UINT64_C(1) << __builtin_ctzll(change->available);
		change->available ^= bit;
		change->created |= bit;
	} else {
		const ipm_fact_t *source = ipm_boot_source(view, stack[--*depth]);
		if (!source || source->kind != ins->source || source->ref.generation != 1) return false;
		if (projected && !(logical_bit(source->links[0].id) & change->allowed)) return false;
		bit = logical_bit(source->ref.id);
		if (!(change->allowed & bit) || (change->touched & bit)) return false;
		if (action == BootDestroy) change->removed |= bit;
	}

	const unsigned slot = (unsigned)__builtin_ctzll(bit);
	change->touched |= bit;
	change->state[slot] = value;
	change->kind[slot] = ins->source;
	change->target[slot] = (uint8_t)target;
	stack[*depth - 1] = IpmLookupOk;
	if (action == BootCreate) stack[(*depth)++] = 2 * IpmInvariantCapacity + 1 + slot;
	return true;
}

/* 許可は今回の割り当て範囲に限る。親が持つ追加の権限は含めない。 */
static bool mapping_authority(const ipm_observation_t *view, const ipm_fact_t *fact, uint64_t rights) {
	const ipm_memory_mapping_t *mapping = view->mapping;
	return fact->kind == IpmMemoryRegion && fact->state == IpmActive &&
	       same_ref(fact->ref, mapping->region) && same_ref(view->request->principal, mapping->principal) &&
	       mapping->count && rights && (rights & (IpmMemoryMap | mapping->rights)) == rights;
}

/* 権限の照会は発行枠を消費しない。候補側で作成した対象には権限を推定しない。 */
static bool host_authority(const ipm_instruction_t *ins, ipm_observation_t *view,
			   uint64_t *stack, size_t *depth) {
	enum { LogicalWrite = 1u << 1 };
	const uint64_t rights = stack[--*depth];
	const ipm_fact_t *source = ipm_boot_source(view, stack[--*depth]);
	if (!view->request || !source || source->kind != ins->source) return false;

	ipm_observation_t current = *view;
	if (view->before) current.candidate = view->before;
	const ipm_fact_t *fact = ipm_observe(&current, source->ref);
	view->remaining = current.remaining;
	view->reads = current.reads;
	view->fault = current.fault;
	if (!fact || fact->kind != ins->source) return false;

	const bool allowed = view->mapping
		? mapping_authority(view, fact, rights)
		: fact->kind == IpmLogical && fact->ref.generation == 1 &&
		  rights == LogicalWrite && (view->logical_writes & logical_bit(fact->ref.id));
	stack[*depth - 1] = allowed ? IpmPolicyPass : IpmPolicyReject;
	return true;
}

/* 評価中は台帳を固定する。型付き参照には検査済みの位置を1始まりで保持する。 */
static bool resource_table(ipm_observation_t *view, bool *checked) {
	const ipm_memory_policy_t *policy = view->resources;
	if (!policy || (policy->backing_count && !policy->backings)) return false;
	const size_t count = policy->backing_count;
	if (count > IpmMemoryBackingCapacity || view->remaining < 16u + 8u * count) {
		ipm_observation_fail(view, IpmLookupLimitExceeded);
		return false;
	}

	/* 固定台帳の検査は呼び出し内で一度だけ行い、論理コストは毎回引く。 */
	view->remaining -= 16u + 8u * (uint32_t)count;
	if (*checked) return true;

	if (!ipm_current_backings(policy)) return false;
	view->resource_reads |= count == 32 ? UINT32_MAX : (UINT32_C(1) << count) - 1;
	*checked = true;
	return true;
}

static bool resource_overlap(ipm_observation_t *view, const uint64_t *args, uint64_t *result) {
	const ipm_memory_policy_t *policy = view->resources;
	if (!args[0] || args[0] > policy->backing_count || !args[3] || args[3] > policy->backing_count)
		return false;

	const ipm_memory_range_t left = {policy->backings[args[0] - 1].resource, args[1], args[2]};
	const ipm_memory_range_t right = {policy->backings[args[3] - 1].resource, args[4], args[5]};
	bool overlap;
	if (ipm_memory_overlap(view, left, right, &overlap) != IpmLookupOk) return false;
	*result = overlap;
	return true;
}

static bool host_alias(uint8_t arg, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	const bool at = arg == BootEdgeAt;
	const size_t base = *depth - (at ? 4 : 3);
	if (stack[base] ? !view->before : !view->candidate) return false;

	uint64_t count;
	ipm_memory_alias_t alias;
	const uint64_t index = at ? stack[base + 3] : 0;
	if (!ipm_memory_aliases(view, stack[base + 1], stack[base + 2], index, at ? &alias : NULL, &count))
		return false;

	stack[base] = IpmLookupOk;
	if (!at) {
		stack[base + 1] = count;
		*depth = base + 2;
		return true;
	}

	/* 評価中の辺の識別子は絞り込みに依存しない。続けて端点と属性を返す。 */
	stack[base + 1] = (alias.source << 32) | alias.target;
	stack[base + 2] = stack[base + 4] = alias.source;
	stack[base + 3] = stack[base + 5] = alias.target;
	stack[base + 6] = alias.source_offset;
	stack[base + 7] = alias.target_offset;
	stack[base + 8] = alias.length;
	*depth = base + 9;
	return true;
}

static bool host_resource(uint8_t arg, ipm_observation_t *view, uint64_t *stack, size_t *depth) {
	if (arg == BootEdgeCount || arg == BootEdgeAt) return host_alias(arg, view, stack, depth);
	const size_t inputs = arg == Overlap ? 6 : arg == Count ? 0 : 1;
	const size_t base = *depth - inputs - 1;
	if (stack[base] ? !view->before : !view->candidate) return false;

	const ipm_memory_policy_t *policy = view->resources;
	uint64_t output = policy->backing_count;
	if (arg == Overlap) {
		if (!resource_overlap(view, stack + base + 1, &output)) return false;
	} else if (arg == At) {
		if (stack[base + 1] >= output) return false;
		output = stack[base + 1] + 1;
	} else if (arg == Read) {
		const uint64_t ref = stack[base + 1];
		if (!ref || ref > output) return false;
		output = policy->backings[ref - 1].size;
	} else if (arg != Count) return false;

	stack[base] = IpmLookupOk;
	stack[base + 1] = output;
	*depth = base + 2;
	return true;
}

static bool host_read(const ipm_instruction_t *ins, ipm_observation_t *view,
		      uint64_t *stack, size_t *depth) {
	const uint64_t generation = ins->arg == RefCheck ? stack[--*depth] : 0;
	const uint64_t input = ins->arg == Count ? 0 : stack[--*depth];
	const uint64_t selection = stack[*depth - 1];
	const ipm_certificates_t *registry = selection ? view->before : view->candidate;
	if (selection > 1 || !registry || registry->count > IpmInvariantCapacity) return false;

	ipm_observation_t selected = *view;
	selected.candidate = registry;
	uint64_t output = 0;
	const ipm_fact_t *fact = NULL;
	switch (ins->arg) {
	case Count:
		ipm_count(&selected, ins->source, &output);
		break;
	case RefCheck:
		/* 型を消したときの位置は使わず、指定ビューで識別子と世代を照合する。 */
		fact = ipm_observe(&selected, (ipm_ea01_ref_t){input, generation});
		if (!fact || fact->kind != ins->source) {
			ipm_observation_fail(&selected, IpmLookupInvalid);
			break;
		}
		output = (uint64_t)(fact - registry->facts) + 1 + selection * IpmInvariantCapacity;
		break;
	case At:
		fact = ipm_enumerate(&selected, ins->source, (size_t)input);
		if (fact) output = (uint64_t)(fact - registry->facts) + 1 + selection * IpmInvariantCapacity;
		break;
	case Exists:
	case Read: {
		const ipm_fact_t *source = ipm_boot_source(view, input);
		if (!source || source->kind != ins->source) return false;
		fact = ipm_observe(&selected, source->ref);
		if (fact && fact->kind != ins->source) {
			ipm_observation_fail(&selected, IpmLookupInvalid);
			break;
		}
		output = ins->arg == Read && fact ? fact->state : (uint64_t)(fact != NULL);
		break;
	}
	default: return false;
	}

	uint64_t second = 0;
	if (!selected.fault && ins->arg == Read && fact && ipm_projected_kind(ins->source)) {
		const ipm_fact_t *target = ipm_observe(&selected, fact->links[0]);
		if (!target || target->kind != IpmLogical)
			ipm_observation_fail(&selected, IpmLookupInvalid);
		else
			second = (uint64_t)(target - registry->facts) + 1 + selection * IpmInvariantCapacity;
	} else if (fact) second = fact->exhausted;

	/* 実在確認だけは正常な不在を許す。探索の失敗は不在に変換しない。 */
	view->remaining = selected.remaining;
	view->reads = selected.reads;
	view->fault = selected.fault;
	if (selected.fault || (!fact && (ins->arg == Read || ins->arg == At))) return false;
	stack[*depth - 1] = IpmLookupOk;
	stack[(*depth)++] = output;
	if (ins->arg == Read && ins->operand.value == 2) stack[(*depth)++] = second;
	return true;
}

ipm_policy_result_t ipm_boot_execute(const ipm_instruction_t *code, uint32_t fuel) {
	return ipm_boot_evaluate(code, fuel, NULL);
}

ipm_policy_result_t ipm_boot_evaluate(const ipm_instruction_t *code, uint32_t fuel,
				      const ipm_certificates_t *registry) {
	ipm_observation_t view = {.candidate = registry, .remaining = fuel};
	return ipm_boot_call(code, &view, NULL, NULL);
}

/* FIELD は同じスタックの下位へ詰めるため、常に先頭から転送する。 */
static void copy_words(uint64_t *to, const uint64_t *from, size_t count) {
	for (size_t i = 0; i < count; i++) to[i] = from[i];
}

static ipm_policy_result_t observation_error(const ipm_observation_t *view) {
	return view->fault == IpmLookupLimitExceeded ? IpmPolicyLimit : IpmPolicyError;
}

static ipm_policy_result_t execute(const ipm_instruction_t *code, ipm_observation_t *view,
				   const ipm_boot_value_t *args, ipm_boot_value_t *value) {
	struct frame frames[MaxBootDepth];
	bool resources_checked = false;
	size_t level = 0;
	frames[0].slots[0] = 0;
	if (args) {
		if (args->count > MaxBootFields) return IpmPolicyInvalid;
		copy_words(frames[0].slots + 1, args->words, args->count);
		if (view->change) frames[0].slots[1 + args->count] = 0;
	}
	size_t pc = 0, depth = 0;

	while (view->remaining) {
		struct frame *frame = &frames[level];
		uint64_t *slots = frame->slots, *stack = frame->stack;
		const ipm_instruction_t *ins = &code[pc++];
		if (view->remaining <= ins->extra) {
			view->remaining = 0;
			return IpmPolicyLimit;
		}
		view->remaining -= 1u + ins->extra;
		const uint8_t arg = ins->arg;
		switch (ins->op) {
		/* MAKE の入力は既に宣言順で連続している。 */
		case Nop: case Construct: case MakeArray: break;
		case Index: case WithIndex: {
			/* 添字を64ビットのまま検査してから、検証済みの要素幅で位置を求める。 */
			const bool update = ins->op == WithIndex;
			if (update) depth -= ins->arity;
			const uint64_t index = stack[--depth];
			if (index >= ins->target) return IpmPolicyError;

			uint64_t *base = stack + depth - ins->operand.value;
			uint64_t *element = base + index * ins->arity;
			if (update) copy_words(element, stack + depth + 1, ins->arity);
			else {
				copy_words(base, element, ins->arity);
				depth = depth - ins->operand.value + ins->arity;
			}
			break;
		}
		case Field:
			depth -= ins->operand.value;
			copy_words(stack + depth, stack + depth + ins->target, ins->arity);
			depth += ins->arity;
			break;
		case WithField:
			depth -= ins->arity;
			copy_words(stack + depth - ins->operand.value + ins->target, stack + depth, ins->arity);
			break;
		case Host:
			if (arg == Authority) {
				if (!host_authority(ins, view, stack, &depth)) return observation_error(view);
				break;
			}
			if (arg == RefErase) {
				const ipm_fact_t *source = ipm_boot_source(view, stack[depth - 1]);
				if (!source || source->kind != ins->source) return IpmPolicyError;
				stack[depth - 1] = source->ref.id;
				stack[depth++] = source->ref.generation;
				break;
			}
			if (arg == Subject || arg == RequestKey) {
				const ipm_ea01_submit_t *request = view->request;
				if (!request || (arg == RequestKey && !request->serial)) return IpmPolicyError;
				const ipm_ea01_ref_t ref = arg == Subject ? request->principal : request->scope;
				if (!valid_ref(ref)) return IpmPolicyError;
				stack[depth - 1] = ref.id;
				stack[depth++] = ref.generation;
				if (arg == RequestKey) stack[depth++] = request->serial;
				break;
			}
			/* 候補のない認可や照会本体から変更後の状態は参照できない。 */
			if (arg == Mode || arg == Before || arg == After) {
				if (arg == After && !view->before) return IpmPolicyError;
				stack[depth - 1] = arg == Mode ? (view->request && view->request->delegated) :
				                   (arg == Before && view->before);
				break;
			}
			if (!ins->source) {
				if (!resource_table(view, &resources_checked) || !host_resource(arg, view, stack, &depth))
					return observation_error(view);
				break;
			}
			if (ipm_edge_kind(ins->source)) {
				if (ipm_boot_edge(ins, view, stack, &depth)) break;
				if (view->fault) return observation_error(view);
				ipm_observation_fail(view, IpmLookupInvalid);
				return arg >= BootLink ? IpmPolicyReject : IpmPolicyError;
			}
			if (arg >= BootCreate) {
				if (host_change(ins, view, stack, &depth)) break;
				ipm_observation_fail(view, IpmLookupInvalid);
				return IpmPolicyReject;
			}
			if (!host_read(ins, view, stack, &depth))
				return observation_error(view);
			break;
		case Constant: stack[depth++] = ins->operand.value; break;
		case Address: stack[depth++] = 0; break;
		case Load:
		case Get:
			if (ins->op == Load) depth--;
			copy_words(stack + depth, slots + ins->target, ins->arity);
			depth += ins->arity;
			break;
		case Store:
		case Set:
			depth -= ins->arity;
			copy_words(slots + ins->target, stack + depth, ins->arity);
			if (ins->op == Store) depth--;
			break;
		case Drop: depth -= ins->arity; break;
		case Dup:
			copy_words(stack + depth, stack + depth - ins->arity, ins->arity);
			depth += ins->arity;
			break;
		case Jump: pc = arg; break;
		case JumpFalse:
			if (!stack[--depth]) pc = arg;
			break;
		case Call:
			if (level + 1 >= MaxBootDepth || ins->arity > depth) return IpmPolicyError;
			frame->entry = code;
			frame->pc = pc;
			frame->depth = depth - ins->arity;
			level++;
			copy_words(frames[level].slots, stack + frame->depth, ins->arity);
			code = ins->operand.callee;
			pc = depth = 0;
			break;
		case Return:
			if (!level) {
				if (value) {
					if (depth < 2 || depth - 1 > MaxBootFields) return IpmPolicyInvalid;
					value->count = depth - 1;
					copy_words(value->words, stack + 1, value->count);
				}
				return (ipm_policy_result_t)stack[0];
			}
			frame = &frames[--level];
			code = frame->entry;
			pc = frame->pc;
			depth = frame->depth;
			copy_words(frame->stack + depth, stack, ins->arity);
			depth += ins->arity;
			break;
		case Eq: {
			if (ins->arity == 2) {
				depth -= 3;
				uint64_t *pair = stack + depth - 1;
				pair[0] = pair[0] == pair[2] && pair[1] == pair[3];
				break;
			}
			const uint64_t right = stack[--depth], left = stack[depth - 1];
			stack[depth - 1] = ins->source ? equal_handles(view, left, right) : left == right;
			break;
		}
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

/* 全フレームで一つの評価記録を使う。失敗した要求では次の判定を開始しない。 */
ipm_policy_result_t ipm_boot_call(const ipm_instruction_t *code, ipm_observation_t *view,
				  const ipm_boot_value_t *args, ipm_boot_value_t *value) {
	const ipm_policy_result_t result = view->fault ? observation_error(view) : execute(code, view, args, value);
	if (result == IpmPolicyPass && !view->fault) return result;

	if (value) value->count = 0;
	if (result == IpmPolicyLimit) ipm_observation_fail(view, IpmLookupLimitExceeded);
	if (result == IpmPolicyError || result == IpmPolicyInvalid) ipm_observation_fail(view, IpmLookupInvalid);
	return result == IpmPolicyPass ? observation_error(view) : result;
}

const ipm_instruction_t *ipm_boot_verify(ipm_cbor_reader_t *reader, ipm_boot_code_t *code) {
	if (code->count >= MaxBootCode) return NULL;
	struct program program = {
		.order = {.count = CoreTypes}, .arity = 1, .slots = {View}, .result = PolicyResult,
	};
	if (layout(NULL, program.words) != IpmBootOk) return NULL;
	program.code = code->instructions + code->count;
	if (decode(reader, &program, MaxBootCode - code->count) != IpmBootOk) return NULL;
	if (verify(&program) != IpmBootOk) return NULL;
	code->count += program.count;
	return program.code;
}

/* 呼び出し元の深さを含めて検査する。検証済みの共有先でも上限を再確認する。 */
static ipm_boot_result_t link_calls(ipm_boot_function_t *functions, size_t index, unsigned remaining) {
	ipm_boot_function_t *function = &functions[index];
	if (function->visiting) return IpmBootBytecode;
	if (!remaining || function->height > remaining) return IpmBootLimit;
	if (function->height) return IpmBootOk;

	function->visiting = true;
	uint8_t height = 1;
	for (size_t i = 0; i < function->length; i++) {
		ipm_instruction_t *ins = &function->entry[i];
		if (ins->op == Host && ins->arg == After) function->uses_after = true;
		if (ins->op == Host && ins->arg >= BootCreate) function->writes |= 1u << ins->source;
		if (ins->op != Call) continue;
		const ipm_boot_result_t result = link_calls(functions, ins->target, remaining - 1);
		if (result != IpmBootOk) return result;

		ipm_boot_function_t *target = &functions[ins->target];
		target->referenced = true;
		function->reads |= target->reads;
		function->writes |= target->writes;
		function->uses_after |= target->uses_after;
		ins->operand.callee = target->entry;
		if (target->height >= height) height = (uint8_t)(target->height + 1);
	}
	function->height = height;
	function->visiting = false;
	return IpmBootOk;
}

bool ipm_boot_verify_functions(ipm_boot_function_t *functions, size_t count, ipm_boot_code_t *code) {
	return ipm_boot_verify_typed(functions, count, code, NULL);
}

ipm_boot_result_t ipm_boot_check_functions(ipm_boot_function_t *functions, size_t count,
					   ipm_boot_code_t *code, const ipm_boot_types_t *types) {
	if (!count) return IpmBootBytecode;
	if (count > MaxBootFunctions || code->count >= MaxBootCode) return IpmBootLimit;
	uint8_t widths[MaxBootTypes];
	ipm_boot_result_t result = layout(types, widths);
	if (result != IpmBootOk) return result;
	size_t next = code->count;

	for (size_t i = 0; i < count; i++) {
		ipm_boot_function_t *function = &functions[i];
		struct program program = {
			.functions = functions, .function_count = count, .types = types, .order = function->order,
			.code = code->instructions + next,
			.arity = function->arity, .result = function->result,
		};
		if (function->arity > MaxSlots) return IpmBootLimit;
		if (!scalar(function->result) && !enum_type(types, function->result) &&
		    !record_type(types, function->result)) return IpmBootType;
		const uint8_t *params = function->params;
		for (size_t j = 0; j < function->arity; j++) {
			const uint8_t type = ipm_boot_param(function, &params);
			program.slots[j] = type;
			if (type == Context && !j && types) continue;
			if (type == Transition && j == 2 && function->arity == 3 &&
			    program.slots[0] == Context && types) continue;
			if (!scalar(type) && type != View && !enum_type(types, type) && !record_type(types, type)) return IpmBootType;
		}
		memcpy(program.words, widths, sizeof(widths));
		ipm_cbor_reader_t body = {.buf = params, .len = function->body_size};
		result = decode(&body, &program, MaxBootCode - next);
		if (result != IpmBootOk) return result;
		if (ipm_cbor_finish(&body) != IpmCborOk) return IpmBootBytecode;
		result = verify(&program);
		if (result != IpmBootOk) return result;

		function->entry = program.code;
		function->length = (uint16_t)program.count;
		function->reads = program.reads;
		function->writes = 0;
		function->uses_after = false;
		function->referenced = false;
		function->height = 0;
		function->visiting = false;
		next += program.count;
	}

	for (size_t i = 0; i < count; i++) {
		result = link_calls(functions, i, MaxBootDepth);
		if (result != IpmBootOk) return result;
	}
	code->count = next;
	return IpmBootOk;
}
