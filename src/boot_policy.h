/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_POLICY_H
#define IPM_BOOT_POLICY_H

#include "boot_modules.h"
#include "cbor.h"
#include "observation.h"

#include <stdbool.h>

typedef enum {
	IpmPolicyPass,
	IpmPolicyReject,
	IpmPolicyError,
	IpmPolicyLimit,
	IpmPolicyInvalid,
} ipm_policy_result_t;

static inline ipm_ea01_reason_t ipm_policy_reason(ipm_policy_result_t result) {
	switch (result) {
	case IpmPolicyPass: return IpmEa01ReasonNone;
	case IpmPolicyReject: return IpmEa01ReasonDenied;
	case IpmPolicyLimit: return IpmEa01ReasonEvaluationLimit;
	case IpmPolicyInvalid: return IpmEa01ReasonInvalid;
	default: return IpmEa01ReasonEvaluationError;
	}
}

enum { MaxBootCode = 16384, MaxBootFunctions = 4096, MaxBootDepth = 32 };

enum { CoreTypes = 15, MaxModuleTypes = 40, MaxBootFields = 64 };
/* 追加の Core 型は既存のモジュール型番号の外に置く。 */
enum { BootObjectRef = MaxModuleTypes, BootRequestKey, BootResourceRef, MaxBootTypes };

/* Core 型番号は起動時に宣言順と内容を照合する。 */
enum {
	ApiStatus, Bool, Context, I16, I32, I64, I8, PolicyResult, RequestMode,
	Transition, U16, U32, U64, U8, View
};

typedef struct ipm_boot_record {
	uint8_t count;
	uint8_t fields[MaxBootFields];
} ipm_boot_record_t;

/* 署名対象は名前順。内部では Core 型を先頭に揃える。 */
typedef struct ipm_boot_order {
	uint8_t core, count;
	bool extended;
} ipm_boot_order_t;

static inline uint8_t ipm_boot_type(ipm_boot_order_t order, uint64_t index) {
	if (index >= order.count) return UINT8_MAX;
	if (index < order.core) return (uint8_t)(index + CoreTypes);
	const uint64_t offset = index - order.core;
	if (order.extended) {
		/* 汎用参照と要求キーを含む型表でも従来の内部番号を保つ。 */
		if (offset == 7) return BootObjectRef;
		if (offset == 9) return BootRequestKey;
		if (offset == 11) return BootResourceRef;
		index -= (offset > 7) + (offset > 9) + (offset > 11);
	}
	if (index - order.core < CoreTypes) return (uint8_t)(index - order.core);
	return (uint8_t)index;
}

enum { MaxBootVariants = 64 };

typedef struct ipm_boot_enum {
	uint32_t values[MaxBootVariants];
	uint8_t count;
} ipm_boot_enum_t;

bool ipm_boot_enum_contains(const ipm_boot_enum_t *variants, uint64_t value);

/* 論理オブジェクトの候補は実資源の射影と分け、対象ごとに変更を一度だけ記録する。 */
enum {
	IpmLogical = 5, IpmEdge = 6, IpmProjection = 16, IpmExternal = 28, IpmKindLimit = 32,
	LogicalFirst = 32, LogicalLast = 95, EdgeFirst = 96,
};

/* 初期スレッドは公開型のビット集合に含めず、起動世代ごとに一つだけ保持する。 */
enum { IpmExecutionContext = 33, InitialThread = 30 };
enum { ThreadRunning = 1, ThreadSuspended, ThreadStopped };

/* 参照属性付きの型には自身と参照型のほかに Logical と LogicalRef が必要。 */
_Static_assert((MaxModuleTypes - CoreTypes - 2) / 2 <= IpmExternal - IpmProjection,
	       "projection capacity");

typedef struct ipm_edge_types {
	uint8_t source, target;
} ipm_edge_types_t;

typedef struct ipm_boot_types {
	ipm_boot_order_t order;
	ipm_boot_record_t records[MaxBootTypes];
	ipm_boot_enum_t enums[MaxBootTypes];
	ipm_cbor_span_t names[MaxBootTypes];
	uint8_t kind[MaxBootTypes];
	uint8_t reference[MaxBootTypes];
	bool is_reference[MaxBootTypes];
	bool endpoint_ref[MaxBootTypes];
	bool is_array[MaxBootTypes];
	bool has_exhausted[MaxBootTypes];
	uint8_t logical_ref, edge_count, projection_count;
	uint8_t memory_resource, resource_alias;
	ipm_edge_types_t endpoints[IpmProjection - IpmEdge];
	uint32_t relations, strong, dependency;
	uint32_t automatic, no_destroy;
} ipm_boot_types_t;

typedef struct ipm_instruction {
	uint8_t op, arg, source, extra;
	uint16_t target, arity;
	union {
		uint64_t value;
		ipm_edge_types_t endpoints;
		const struct ipm_instruction *callee;
	} operand;
} ipm_instruction_t;

typedef struct ipm_boot_code {
	ipm_instruction_t instructions[MaxBootCode];
	size_t count;
} ipm_boot_code_t;

/* 確認した命令と呼び出し先の寿命を、受信処理の終了まで揃える。 */
enum { MaxBootRules = 4096, MaxBootQueries = 64, InitialFuel = 1000000 };

enum { BootEdgeCount = 14, BootEdgeAt, BootLink = 23, BootUnlink, BootEdgeUpdate };

typedef struct ipm_edge_change {
	uint64_t id, state;
	uint8_t source, target, action, kind;
} ipm_edge_change_t;
enum { BootCreate = 20, BootUpdate, BootDestroy };
typedef struct ipm_boot_change {
	uint64_t allowed, available;
	uint64_t touched, created, removed;
	uint64_t state[LogicalLast - LogicalFirst + 1];
	uint8_t kind[LogicalLast - LogicalFirst + 1];
	uint8_t target[LogicalLast - LogicalFirst + 1];
	uint64_t issued;
	size_t edge_count;
	ipm_edge_change_t edges[IpmInvariantCapacity * 2];
} ipm_boot_change_t;

const ipm_fact_t *ipm_boot_source(const ipm_observation_t *view, uint64_t handle);
bool ipm_boot_edge(const ipm_instruction_t *ins, ipm_observation_t *view, uint64_t *stack, size_t *depth);
uint64_t ipm_boot_endpoint(ipm_observation_t *view, uint64_t handle);

static inline bool ipm_edge_kind(uint64_t kind) {
	return kind >= IpmEdge && kind < IpmProjection;
}

static inline bool ipm_projected_kind(uint64_t kind) {
	return kind >= IpmProjection && kind < IpmExternal;
}

static inline bool ipm_external_kind(uint64_t kind) {
	return kind >= IpmExternal && kind < IpmKindLimit;
}

static inline bool ipm_external_fact(const ipm_fact_t *fact) {
	if (fact->ref.id < LogicalFirst || fact->ref.id > LogicalLast || fact->ref.generation != 1 ||
	    fact->retiring || fact->exhausted) return false;
	for (size_t i = 0; i < 3; i++) {
		if (fact->links[i].id || fact->links[i].generation) return false;
	}
	return true;
}

static inline uint64_t logical_bit(uint64_t id) {
	if (id < LogicalFirst || id > LogicalLast) return 0;
	return UINT64_C(1) << (id - LogicalFirst);
}

enum { BootSelf = 1, BootDelegated = 2 };

typedef struct ipm_boot_query {
	ipm_cbor_span_t name;
	const ipm_instruction_t *authorize;
	const ipm_instruction_t *evaluate;
	uint16_t first_constraint, constraint_count;
	uint8_t request;
	uint8_t output;
	uint8_t modes;
	bool effect;
	uint32_t reads, writes;
	uint64_t deliveries;
	uint64_t bytes;
} ipm_boot_query_t;

typedef struct ipm_boot_rules {
	ipm_boot_code_t code;
	ipm_cbor_span_t external[IpmKindLimit - IpmExternal];
	size_t external_count;
	ipm_boot_query_t queries[MaxBootQueries];
	const ipm_instruction_t *constraints[MaxBootRules];
	ipm_boot_record_t records[MaxBootTypes];
	ipm_boot_enum_t enums[MaxBootTypes];
	size_t query_count, resource_count;
	/* 対象が 0 なら修復操作は未登録。位置は公開する操作表の中で保持する。 */
	size_t repair_index;
	uint64_t repair_targets;
	ipm_edge_types_t endpoints[IpmProjection - IpmEdge];
	uint32_t relations, strong, dependency;
	uint32_t automatic, no_destroy;
	const ipm_instruction_t *rules[MaxBootRules];
	/* 型0は未使用。宣言の個別検査後に実資源と別名の依存をこのビットへ集約する。 */
	uint32_t reads[MaxBootRules];
	bool ledger_required;
	size_t count;
	ipm_certificates_t initial;
} ipm_boot_rules_t;

bool ipm_retire_logical(const ipm_boot_rules_t *rules, const ipm_certificates_t *before,
			ipm_boot_change_t *change, const ipm_boot_query_t *operation, ipm_fact_t *facts, size_t *count);
uint64_t ipm_dependents(const ipm_fact_t *facts, size_t count, uint32_t dependency);
bool ipm_boot_graph(const ipm_certificates_t *candidate, const ipm_boot_rules_t *rules);

ipm_policy_result_t ipm_boot_check_request(const ipm_boot_rules_t *rules,
					   const ipm_certificates_t *before,
					   const ipm_certificates_t *candidate,
					   const ipm_observation_t *context);
ipm_policy_result_t ipm_boot_check_candidate(const ipm_boot_rules_t *rules,
					     const ipm_certificates_t *before,
					     const ipm_certificates_t *candidate);
ipm_policy_result_t ipm_boot_check_repair(const ipm_boot_rules_t *rules,
					  const ipm_certificates_t *before,
					  const ipm_certificates_t *candidate);
ipm_policy_result_t ipm_boot_rebuild_repaired(const ipm_boot_rules_t *rules,
					      const ipm_certificates_t *state, ipm_certificates_t *out);
ipm_policy_result_t ipm_boot_check_reissue(const ipm_boot_rules_t *rules,
					   const ipm_certificates_t *before,
					   const ipm_certificates_t *candidate,
					   const ipm_observation_t *context);
ipm_policy_result_t ipm_boot_check_resume(const ipm_boot_rules_t *rules,
					  const ipm_certificates_t *before,
					  const ipm_certificates_t *candidate);
ipm_policy_result_t ipm_boot_recheck(const ipm_boot_rules_t *rules,
				     const ipm_certificates_t *candidate);

/* 別名と台帳本体の読取り宣言は独立して検査する。 */
#define BootAliasRead (UINT64_C(1) << IpmKindLimit)
#define BootLedgerReads (BootAliasRead | 1u)
enum { BootLedgerDependency = 1 };

/* 署名確認済みの領域を検証完了まで参照する。呼び出し先は同一モジュール内に限る。 */
typedef struct ipm_boot_function {
	ipm_cbor_span_t name;
	/* 引数の直後から命令列の末尾まで。他の関数を含めない。 */
	size_t body_size;
	const uint8_t *params;
	ipm_instruction_t *entry;
	uint64_t reads;
	uint32_t writes;
	uint16_t arity, length;
	uint8_t result, height;
	bool visiting;
	bool uses_after;
	bool referenced;
	ipm_boot_order_t order;
} ipm_boot_function_t;

/* 検査済みの CBOR 型番号は 24 以上のときだけ追加の1バイトを持つ。 */
static inline uint8_t ipm_boot_param(const ipm_boot_function_t *function, const uint8_t **cursor) {
	const uint8_t first = *(*cursor)++;
	return ipm_boot_type(function->order, first == 0x18 ? *(*cursor)++ : first);
}

static inline uint8_t ipm_boot_first_param(const ipm_boot_function_t *function) {
	const uint8_t *params = function->params;
	return ipm_boot_param(function, &params);
}

typedef struct ipm_boot_value {
	uint64_t words[MaxBootFields];
	size_t count;
} ipm_boot_value_t;

ipm_policy_result_t ipm_boot_call(const ipm_instruction_t *entry, ipm_observation_t *view,
				  const ipm_boot_value_t *args, ipm_boot_value_t *value);
bool ipm_boot_read_scalar(ipm_cbor_reader_t *reader, uint8_t type, uint64_t *value);

ipm_boot_result_t ipm_boot_read_declaration(ipm_cbor_reader_t *reader, ipm_boot_function_t *function,
					    ipm_boot_order_t order);
ipm_boot_result_t ipm_boot_check_layout(const ipm_boot_types_t *types);

ipm_boot_result_t ipm_boot_check_functions(ipm_boot_function_t *functions, size_t count,
					   ipm_boot_code_t *code, const ipm_boot_types_t *types);

static inline bool ipm_boot_declare_in(ipm_cbor_reader_t *reader, ipm_boot_function_t *function,
				       ipm_boot_order_t order) {
	return ipm_boot_read_declaration(reader, function, order) == IpmBootOk;
}

static inline bool ipm_boot_declare(ipm_cbor_reader_t *reader, ipm_boot_function_t *function) {
	return ipm_boot_declare_in(reader, function, (ipm_boot_order_t){.count = MaxModuleTypes});
}

static inline bool ipm_boot_verify_typed(ipm_boot_function_t *functions, size_t count, ipm_boot_code_t *code,
					 const ipm_boot_types_t *types) {
	return ipm_boot_check_functions(functions, count, code, types) == IpmBootOk;
}

ipm_policy_result_t ipm_boot_evaluate(const ipm_instruction_t *code, uint32_t fuel,
				      const ipm_certificates_t *registry);
bool ipm_boot_verify_functions(ipm_boot_function_t *functions, size_t count, ipm_boot_code_t *code);
bool ipm_boot_is_invariant(const ipm_boot_function_t *function);

/* 単一の (View) 関数を検証する。拒否時は命令領域を消費しない。 */
const ipm_instruction_t *ipm_boot_verify(ipm_cbor_reader_t *reader, ipm_boot_code_t *code);
ipm_policy_result_t ipm_boot_execute(const ipm_instruction_t *code, uint32_t fuel);

#endif
