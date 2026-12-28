/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_link.h"
#include "boot_name.h"
#include "boot_policy.h"
#include "memory_claim.h"

#include <stdbool.h>
#include <string.h>

enum { Integer = 0, Boolean = 1, Enumeration = 2, Opaque = 10 };

static bool array(ipm_cbor_reader_t *reader, uint64_t expected) {
	uint64_t count;
	return ipm_cbor_read_array(reader, &count) == IpmCborOk && count == expected;
}

static bool number(ipm_cbor_reader_t *reader, uint64_t expected) {
	uint64_t value;
	return ipm_cbor_read_uint(reader, &value) == IpmCborOk && value == expected;
}

static bool text(ipm_cbor_reader_t *reader, const char *expected) {
	ipm_cbor_span_t value;
	size_t length = 0;
	while (expected[length] != '\0') length++;
	return ipm_cbor_read_text(reader, &value) == IpmCborOk && value.len == length &&
	       memcmp(value.data, expected, length) == 0;
}

static bool enumeration(ipm_cbor_reader_t *reader, const char *const *names, size_t count) {
	if (!array(reader, 2) || !number(reader, Enumeration) || !array(reader, count)) return false;
	for (size_t i = 0; i < count; i++) {
		if (!array(reader, 2) || !text(reader, names[i]) || !number(reader, i)) return false;
	}
	return true;
}

static bool integer_types(ipm_cbor_reader_t *reader, bool is_signed) {
	static const unsigned widths[] = {16, 32, 64, 8};
	static const char *const signed_names[] = {"::ea::I16", "::ea::I32", "::ea::I64", "::ea::I8"};
	static const char *const unsigned_names[] = {"::ea::U16", "::ea::U32", "::ea::U64", "::ea::U8"};
	const char *const *names = is_signed ? signed_names : unsigned_names;

	for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
		int sign;
		if (!array(reader, 2) || !text(reader, names[i]) || !array(reader, 3) ||
		    !number(reader, Integer) || !number(reader, widths[i]) ||
		    ipm_cbor_read_bool(reader, &sign) != IpmCborOk || sign != is_signed)
			return false;
	}
	return true;
}

static bool opaque(ipm_cbor_reader_t *reader, const char *name, unsigned kind) {
	return array(reader, 2) && text(reader, name) && array(reader, 3) &&
	       number(reader, Opaque) && number(reader, kind) &&
	       ipm_cbor_read_null(reader) == IpmCborOk;
}

/* Fixed Core declarations in canonical name order. No module-defined authority. */
static bool request_key_type(ipm_cbor_reader_t *reader) {
	return array(reader, 2) && text(reader, "::ea::RequestKey") &&
	       array(reader, 2) && number(reader, 3) && array(reader, 2) &&
	       array(reader, 2) && text(reader, "scope") && text(reader, "::ea::ObjectRef") &&
	       array(reader, 2) && text(reader, "serial") && text(reader, "::ea::U64");
}

static bool core_types(ipm_cbor_reader_t *reader, bool *extended) {
	static const char *const status[] = {
		"API_OK", "API_NOT_FOUND", "API_INVALID", "API_OUT_OF_RANGE",
		"API_ERROR", "API_LIMIT_EXCEEDED", "API_UNRESOLVED_RESOURCE"};
	static const char *const policy[] = {
		"POLICY_PASS", "POLICY_REJECT", "POLICY_ERROR", "POLICY_LIMIT_EXCEEDED"};
	static const char *const modes[] = {"SELF", "DELEGATED"};

	if (!array(reader, 2) || !text(reader, "::ea::ApiStatus") || !enumeration(reader, status, 7) ||
	    !array(reader, 2) || !text(reader, "::ea::Bool") || !array(reader, 1) || !number(reader, Boolean) ||
	    !opaque(reader, "::ea::Context", 0) || !integer_types(reader, true)) return false;

	ipm_cbor_reader_t probe = *reader;
	*extended = array(&probe, 2) && text(&probe, "::ea::ObjectRef");
	if (*extended) {
		*reader = probe;
		if (!array(reader, 1) || !number(reader, 11)) return false;
	}
	return array(reader, 2) && text(reader, "::ea::PolicyResult") && enumeration(reader, policy, 4) &&
	       (!*extended || request_key_type(reader)) &&
	       array(reader, 2) && text(reader, "::ea::RequestMode") && enumeration(reader, modes, 2) &&
	       (!*extended || (array(reader, 2) && text(reader, "::ea::ResourceRef") &&
	                       array(reader, 1) && number(reader, 12))) &&
	       opaque(reader, "::ea::Transition", 2) && integer_types(reader, false) &&
	       opaque(reader, "::ea::View", 1);
}

static bool owns_name(ipm_cbor_span_t module, ipm_cbor_span_t name) {
	return name.len > module.len && !memcmp(name.data, module.data, module.len) &&
		ipm_boot_qualified_suffix(name, module.len);
}

struct registry {
	const char *operation;
	bool registered;
	ipm_cbor_span_t declarations;
	ipm_boot_rules_t *program;
	ipm_cbor_span_t names[MaxBootRules];
	ipm_cbor_reader_t constraints;
	size_t rules, queries, resources;
};

static bool ordered(ipm_cbor_span_t previous, ipm_cbor_span_t name) {
	if (!name.len || name.len > 255) return false;
	if (previous.len == 0) return true;
	const size_t length = previous.len < name.len ? previous.len : name.len;
	const int order = memcmp(previous.data, name.data, length);
	return order < 0 || (order == 0 && previous.len < name.len);
}

/* 許可する公開情報は、起動時に登録した4種類の状態だけ。 */
static const struct {
	const char *object, *reference;
	uint8_t kind;
} exposed[] = {
	{"::ipm::AddressSpace", "::ipm::AddressSpaceRef", IpmAddressSpace},
	{"::ipm::Capability", "::ipm::CapabilityRef", IpmCapability},
	{"::ipm::MemoryRegion", "::ipm::MemoryRegionRef", IpmMemoryRegion},
	{"::ipm::Logical", "::ipm::LogicalRef", IpmLogical},
	{"::ipm::Principal", "::ipm::PrincipalRef", IpmPrincipal},
};

/* 寿命の宣言は終了の契機だけを決める。実資源の寿命は論理操作で変更しない。 */
static bool lifecycle(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, uint8_t kind) {
	enum { Automatic, Explicit, Hybrid, Persistent };
	uint64_t mode;
	if (ipm_cbor_read_uint(reader, &mode) != IpmCborOk || mode > Persistent) return false;
	if (kind != IpmLogical && !ipm_projected_kind(kind)) return mode == Explicit;

	if (mode == Automatic || mode == Hybrid) types->automatic |= 1u << kind;
	if (mode == Automatic || mode == Persistent) types->no_destroy |= 1u << kind;
	return true;
}

static bool object_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	const uint8_t kind = types->kind[index];
	uint64_t fields;
	if (!array(reader, 4) || !number(reader, 6) ||
	    ipm_cbor_read_array(reader, &fields) != IpmCborOk ||
	    !(fields == 1 || (fields == 2 && kind == IpmCapability))) return false;

	if (!array(reader, 2) || !text(reader, "state") || !text(reader, "::ea::U64")) return false;
	types->has_exhausted[index] = fields == 2;
	if (fields == 2 && (!array(reader, 2) || !text(reader, "exhausted") ||
			       !text(reader, "::ea::Bool"))) return false;
	return lifecycle(reader, types, kind) && array(reader, 0);
}

static bool named(ipm_cbor_span_t value, const char *expected) {
	size_t length = 0;
	while (expected[length]) length++;
	return value.len == length && !memcmp(value.data, expected, length);
}

/* 第26.2節。完全修飾名の :: を _ と照合し、起動時の文字列複製を避ける。 */
static bool bind_role(ipm_boot_function_t *function, ipm_cbor_span_t operation, const char *suffix) {
	const ipm_cbor_span_t name = function->name;
	if (name.len < 3 || memcmp(name.data, "ea_", 3)) return false;

	size_t position = 2;
	for (size_t i = 0; i < operation.len; i++) {
		uint8_t c = operation.data[i];
		if (c == ':') {
			if (++i == operation.len || operation.data[i] != ':') return false;
			c = '_';
		}
		if (position == name.len || name.data[position++] != c) return false;
	}
	if (!named((ipm_cbor_span_t){name.data + position, name.len - position}, suffix)) return false;

	/* 同じ生成名になる別の入口に再登録させない。関数間の呼び出しは維持する。 */
	function->name.len = 0;
	function->referenced = true;
	return true;
}

static uint8_t member_id(const ipm_boot_types_t *types, ipm_cbor_span_t name) {
	static const char *const scalars[CoreTypes] = {
		[Bool] = "::ea::Bool", [U8] = "::ea::U8", [U16] = "::ea::U16",
		[U32] = "::ea::U32", [U64] = "::ea::U64", [I8] = "::ea::I8",
		[I16] = "::ea::I16", [I32] = "::ea::I32", [I64] = "::ea::I64"};
	for (uint8_t i = 0; i < CoreTypes; i++) {
		if (scalars[i] && named(name, scalars[i])) return i;
	}
	for (uint8_t i = CoreTypes; i < MaxBootTypes; i++) {
		if (name.len && types->names[i].len == name.len &&
		    !memcmp(types->names[i].data, name.data, name.len)) return i;
	}
	return UINT8_MAX;
}

static bool unique_field(const ipm_cbor_span_t *names, size_t count, ipm_cbor_span_t field) {
	if (!ipm_boot_identifier(field)) return false;
	for (size_t i = 0; i < count; i++) {
		if (names[i].len == field.len && !memcmp(names[i].data, field.data, field.len))
			return false;
	}
	return true;
}

/* 名前の解決後、全型の展開時に循環と保護対象の混入も検査する。 */
static bool plain_type(ipm_cbor_reader_t *reader, ipm_boot_record_t *record,
		       const ipm_boot_types_t *types) {
	uint64_t count;
	if (!array(reader, 2) || !number(reader, 3) ||
	    ipm_cbor_read_array(reader, &count) != IpmCborOk || !count || count > MaxBootFields)
		return false;

	ipm_cbor_span_t names[MaxBootFields];
	record->count = (uint8_t)count;
	for (size_t i = 0; i < count; i++) {
		ipm_cbor_span_t type;
		if (!array(reader, 2) || ipm_cbor_read_text(reader, &names[i]) != IpmCborOk ||
		    !unique_field(names, i, names[i]) || ipm_cbor_read_text(reader, &type) != IpmCborOk)
			return false;
		if (!i && count == 2 && named(names[i], "policy") && named(type, "::ea::PolicyResult"))
			record->fields[i] = PolicyResult;
		else record->fields[i] = member_id(types, type);
		if (record->fields[i] == UINT8_MAX) return false;
		if (i && record->fields[0] == PolicyResult && !named(names[i], "value")) return false;
	}
	return true;
}

/* 固定配列も符号化順に展開する。構造体との区別は命令検査まで保持する。 */
static bool array_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	ipm_cbor_span_t name;
	uint64_t length;
	if (!number(reader, 4) || ipm_cbor_read_text(reader, &name) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &length) != IpmCborOk || !length || length > MaxBootFields)
		return false;

	const uint8_t element = member_id(types, name);
	if (element == UINT8_MAX) return false;
	ipm_boot_record_t *record = &types->records[index];
	record->count = (uint8_t)length;
	for (size_t i = 0; i < length; i++) record->fields[i] = element;
	types->is_array[index] = true;
	return true;
}

/* 宣言順に依存しないよう、端点は型表の読み込み後に検査する。 */
static bool edge_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	ipm_cbor_span_t source, target;
	uint64_t retention;
	int dependency;
	if (!array(reader, 6) || !number(reader, 7) || !array(reader, 1) || !array(reader, 2) ||
	    !text(reader, "state") || !text(reader, "::ea::U64") ||
	    ipm_cbor_read_text(reader, &source) != IpmCborOk ||
	    ipm_cbor_read_text(reader, &target) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &retention) != IpmCborOk || retention > 1 ||
	    ipm_cbor_read_bool(reader, &dependency) != IpmCborOk) return false;
	if (types->edge_count >= IpmProjection - IpmEdge) return false;
	types->endpoints[types->edge_count] = (ipm_edge_types_t){
		member_id(types, source), member_id(types, target)};
	const uint8_t kind = (uint8_t)(IpmEdge + types->edge_count++);
	const uint32_t mask = 1u << kind;
	types->kind[index] = kind;
	types->relations |= mask;
	if (retention) types->strong |= mask;
	if (dependency) types->dependency |= mask;
	return true;
}

static bool reference_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index,
			   const uint8_t *owners) {
	ipm_cbor_span_t target;
	if (!array(reader, 3) || !number(reader, 5) ||
	    ipm_cbor_read_text(reader, &target) != IpmCborOk) return false;

	const uint8_t object = member_id(types, target);
	if (object < CoreTypes || object >= MaxBootTypes || types->reference[object]) return false;

	const uint8_t kind = types->kind[object];
	if (owners) {
		/* 外部参照は同じ提供元の保護対象だけを指せる。 */
		if (!ipm_external_kind(kind) || owners[index] != owners[object]) return false;
	} else {
		const ipm_cbor_span_t name = types->names[index];
		if (object >= index || (!kind && object != types->memory_resource && object != types->resource_alias) ||
		    name.len != target.len + 3 || memcmp(name.data, target.data, target.len) ||
		    memcmp(name.data + target.len, "Ref", 3)) return false;
	}

	const bool edge = object == types->resource_alias || ipm_edge_kind(kind);
	if (!number(reader, object == types->memory_resource ? 1 : edge ? 2 : 0)) return false;
	types->reference[object] = (uint8_t)index;
	types->is_reference[index] = true;
	if (kind == IpmLogical) types->logical_ref = (uint8_t)index;
	return true;
}

/* 権限を派生しない関連だけを受理する。所有者の失効契約は別の検査を要する。 */
static bool projected_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	if (types->projection_count >= IpmExternal - IpmProjection) return false;
	const uint8_t kind = (uint8_t)(IpmProjection + types->projection_count);
	ipm_cbor_span_t field;
	uint64_t retention;
	int dependency;
	if (!array(reader, 4) || !number(reader, 6) || !array(reader, 2) ||
	    !array(reader, 2) || !text(reader, "state") || !text(reader, "::ea::U64") ||
	    !array(reader, 2) || ipm_cbor_read_text(reader, &field) != IpmCborOk ||
	    !ipm_boot_identifier(field) || named(field, "state") || !text(reader, "::ipm::LogicalRef") ||
	    !lifecycle(reader, types, kind) || !array(reader, 1) || !array(reader, 6) ||
	    !number(reader, 1) || !number(reader, 0) ||
	    ipm_cbor_read_uint(reader, &retention) != IpmCborOk || retention > 1 ||
	    ipm_cbor_read_bool(reader, &dependency) != IpmCborOk ||
	    !number(reader, 0) || !number(reader, 0)) return false;

	/* 属性名から決まる関係を通常の関係型として再宣言できない。 */
	const ipm_cbor_span_t owner = types->names[index];
	if (owner.len + 2 + field.len > 255) return false;
	for (size_t i = index + 1; i < MaxBootTypes; i++) {
		const ipm_cbor_span_t name = types->names[i];
		if (name.len == owner.len + 2 + field.len && !memcmp(name.data, owner.data, owner.len) &&
		    !memcmp(name.data + owner.len, "::", 2) &&
		    !memcmp(name.data + owner.len + 2, field.data, field.len)) return false;
	}

	types->projection_count++;
	const uint32_t mask = 1u << kind;
	types->kind[index] = kind;
	types->relations |= mask;
	if (retention) types->strong |= mask;
	if (dependency) types->dependency |= mask;
	return true;
}

/* 署名された宣言順を保ったまま、照合用の値だけを昇順に並べる。 */
static bool insert_variant(ipm_boot_enum_t *variants, uint32_t value) {
	size_t slot = variants->count;
	while (slot && variants->values[slot - 1] > value) {
		variants->values[slot] = variants->values[slot - 1];
		slot--;
	}
	if (slot && variants->values[slot - 1] == value) return false;
	variants->values[slot] = value;
	variants->count++;
	return true;
}

static bool enum_type(ipm_cbor_reader_t *reader, ipm_boot_enum_t *variants) {
	uint64_t count;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk || !count || count > MaxBootVariants)
		return false;

	ipm_cbor_span_t names[MaxBootVariants];
	for (size_t i = 0; i < count; i++) {
		uint64_t value;
		if (!array(reader, 2) || ipm_cbor_read_text(reader, &names[i]) != IpmCborOk ||
		    !unique_field(names, i, names[i]) || ipm_cbor_read_uint(reader, &value) != IpmCborOk ||
		    value > UINT32_MAX || !insert_variant(variants, (uint32_t)value)) return false;
	}
	return true;
}

static bool ordinary_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	ipm_cbor_reader_t body = *reader;
	if (!array(&body, 2) || !number(&body, Enumeration))
		return plain_type(reader, &types->records[index], types);
	*reader = body;
	return enum_type(reader, &types->enums[index]);
}

/* 別名は同じ提供元の二つの登録を結ぶ。論理オブジェクトの辺とは区別する。 */
static bool alias_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	static const char *const fields[] = {"source_ref", "target_ref", "source_offset", "target_offset", "length"};
	if (!types->memory_resource || !types->reference[types->memory_resource] ||
	    !array(reader, 3) || !number(reader, 9) || !array(reader, 5)) return false;

	for (size_t i = 0; i < 5; i++) {
		const char *type = i < 2 ? "::ipm::MemoryResourceRef" : "::ea::U64";
		if (!array(reader, 2) || !text(reader, fields[i]) || !text(reader, type)) return false;
	}
	types->resource_alias = (uint8_t)index;
	types->endpoint_ref[types->reference[types->memory_resource]] = true;
	return text(reader, "::ipm::MemoryResource");
}

/* 外部の不変条件に渡せるのは、IPM が提供する読取り専用の台帳型だけ。 */
static bool ledger_type(ipm_cbor_span_t name) {
	return named(name, "::ipm::MemoryResource") || named(name, "::ipm::MemoryResourceRef") ||
	       named(name, "::ipm::ResourceAlias") || named(name, "::ipm::ResourceAliasRef");
}

/* 実資源の定義元が違う場合は、不変条件の評価失敗と区別する。 */
static bool resource_descriptor(ipm_cbor_reader_t body) {
	uint64_t tag;
	return array(&body, 3) && ipm_cbor_read_uint(&body, &tag) == IpmCborOk &&
	       (tag == 8 || tag == 9);
}

static bool module_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	const ipm_cbor_span_t name = types->names[index];
	/* 実資源の提供元は固定し、物理アドレスは公開しない。 */
	if (named(name, "::ipm::MemoryResource")) {
		types->memory_resource = (uint8_t)index;
		return array(reader, 3) && number(reader, 8) && array(reader, 1) &&
		       array(reader, 2) && text(reader, "extent") && text(reader, "::ea::U64") &&
		       number(reader, 0);
	}
	if (named(name, "::ipm::ResourceAlias")) return alias_type(reader, types, index);
	if (named(name, "::ipm::MemoryResourceRef") || named(name, "::ipm::ResourceAliasRef"))
		return reference_type(reader, types, index, NULL);

	for (size_t i = 0; i < sizeof(exposed) / sizeof(exposed[0]); i++) {
		if (named(name, exposed[i].object)) {
			types->kind[index] = exposed[i].kind;
			return object_type(reader, types, index);
		}
		if (named(name, exposed[i].reference))
			return reference_type(reader, types, index, NULL);
	}

	ipm_cbor_reader_t descriptor = *reader;
	if (array(&descriptor, 6)) return edge_type(reader, types, index);
	descriptor = *reader;
	if (array(&descriptor, 4)) return projected_type(reader, types, index);
	descriptor = *reader;
	if (array(&descriptor, 3)) {
		ipm_cbor_reader_t tag = descriptor;
		if (number(&tag, 5)) return reference_type(reader, types, index, NULL);
		*reader = descriptor;
		return array_type(reader, types, index);
	}
	return ordinary_type(reader, types, index);
}

/* 外部の定義から保護対象や参照の登録権限を取り込まない。 */
static bool value_type(ipm_cbor_reader_t *reader, ipm_boot_types_t *types, size_t index) {
	ipm_cbor_reader_t body = *reader;
	if (!array(&body, 3)) return ordinary_type(reader, types, index);
	*reader = body;
	return array_type(reader, types, index);
}

static bool valid_endpoint(const ipm_boot_types_t *types, uint8_t index) {
	if (index >= MaxBootTypes || !types->reference[index]) return false;
	return types->kind[index] == IpmLogical || ipm_projected_kind(types->kind[index]);
}

/* 直接依存と記述子の一致を確認した後、定義元で一度だけ種類を割り当てる。 */
static ipm_boot_result_t external_type(ipm_cbor_reader_t *body, ipm_boot_types_t *types, size_t index,
				       ipm_boot_rules_t *rules, bool owner) {
	ipm_cbor_reader_t probe = *body;
	if (!array(&probe, 4) || !number(&probe, 6))
		return value_type(body, types, index) ? IpmBootOk : IpmBootType;

	const ipm_cbor_span_t name = types->names[index];
	size_t slot = 0;
	for (; slot < rules->external_count; slot++) {
		const ipm_cbor_span_t other = rules->external[slot];
		if (name.len == other.len && !memcmp(name.data, other.data, name.len)) break;
	}
	if (owner != (slot == rules->external_count)) return IpmBootDependency;
	if (slot == IpmKindLimit - IpmExternal) return IpmBootLimit;

	types->kind[index] = (uint8_t)(IpmExternal + slot);
	if (!object_type(body, types, index)) return IpmBootType;
	if (owner) rules->external[rules->external_count++] = name;
	return IpmBootOk;
}

static ipm_boot_result_t boot_types(ipm_boot_module_t *module, ipm_boot_types_t *types,
				    const ipm_boot_set_t *set, bool selected, ipm_boot_rules_t *rules) {
	ipm_cbor_reader_t *reader = &module->definitions;
	uint64_t count;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk || count < CoreTypes) return IpmBootFormat;
	if (count > MaxBootTypes) return IpmBootLimit;
	const size_t start = reader->offset;
	ipm_cbor_span_t previous = {0};

	/* 名前順を検査しながら、連続した Core 型の位置を記録する。 */
	enum { ExternalOwner, ExternalImport, ExternalReference, SystemType, RestrictedType } access[MaxBootTypes];
	uint8_t owners[MaxBootTypes];
	ipm_cbor_reader_t bodies[MaxBootTypes];
	size_t next = CoreTypes;
	module->defines_value = false;
	for (size_t pos = 0; pos < count; pos++) {
		ipm_cbor_reader_t entry = *reader;
		ipm_cbor_span_t name;
		if (!array(&entry, 2) || ipm_cbor_read_text(&entry, &name) != IpmCborOk ||
		    !ordered(previous, name)) return IpmBootType;
		if (named(name, "::ea::ApiStatus")) {
			bool extended;
			if (types->order.count || !core_types(reader, &extended)) return IpmBootType;
			const size_t core_count = CoreTypes + (extended ? 3 : 0);
			if (count - pos < core_count) return IpmBootType;
			types->order = (ipm_boot_order_t){(uint8_t)pos, (uint8_t)count, extended};
			previous = (ipm_cbor_span_t){(const uint8_t *)"::ea::View", 10};
			pos += core_count - 1;
			continue;
		}

		if (next >= MaxModuleTypes || !ipm_boot_qualified_suffix(name, 0)) return IpmBootType;
		const size_t i = next++;
		previous = types->names[i] = name;
		*reader = entry;
		bodies[i] = *reader;
		if (ipm_cbor_skip_value(reader) != IpmCborOk) return IpmBootType;
		bodies[i].len = reader->offset;
		const ipm_cbor_span_t descriptor = {reader->buf + bodies[i].offset,
						   reader->offset - bodies[i].offset};
		const ipm_boot_module_t *owner = ipm_boot_type_owner(set, module, types->names[i], descriptor);
		if (!owner) return IpmBootDependency;
		/* 提供元・直接依存・記述子の一致を確認した型に限って解釈する。 */
		if (!named(owner->name, "::ipm")) {
			owners[i] = (uint8_t)(owner - set->modules);
			ipm_cbor_reader_t probe = bodies[i];
			access[i] = owner == module ? ExternalOwner : ExternalImport;
			if (array(&probe, 3) && number(&probe, 5)) access[i] = ExternalReference;
			if (owner == module) module->defines_value = true;
			continue;
		}
		access[i] = owner == module || selected || ledger_type(name) ? SystemType : RestrictedType;
	}

	if (!types->order.count || next + (types->order.extended ? 3 : 0) != count) return IpmBootType;
	for (size_t i = CoreTypes; i < next; i++) {
		if (access[i] != SystemType && resource_descriptor(bodies[i])) return IpmBootDependency;
		if (access[i] == ExternalReference) continue;
		if (access[i] == ExternalOwner || access[i] == ExternalImport) {
			const ipm_boot_result_t result = external_type(&bodies[i], types, i, rules, access[i] == ExternalOwner);
			if (result != IpmBootOk) return result;
			if (ipm_cbor_finish(&bodies[i]) != IpmCborOk) return IpmBootType;
			continue;
		}
		const bool valid = access[i] == SystemType
			? module_type(&bodies[i], types, i)
			: value_type(&bodies[i], types, i);
		/* 提供元で検査済みの型でも、選択されていない利用側は値型に限る。 */
		if (!valid || ipm_cbor_finish(&bodies[i]) != IpmCborOk)
			return access[i] == RestrictedType ? IpmBootAccess : IpmBootType;
	}
	for (size_t i = CoreTypes; i < next; i++) {
		/* 名前順で参照が先に現れる場合も、全対象を登録してから解決する。 */
		if (access[i] == ExternalReference &&
		    (!reference_type(&bodies[i], types, i, owners) || ipm_cbor_finish(&bodies[i]) != IpmCborOk))
			return IpmBootType;
		if (types->kind[i] >= IpmEdge && types->kind[i] < IpmExternal &&
		    (!types->logical_ref || !types->reference[i])) return IpmBootType;
	}
	if (types->logical_ref) types->endpoint_ref[types->logical_ref] = true;
	for (size_t i = 0; i < types->edge_count; i++) {
		const ipm_edge_types_t pair = types->endpoints[i];
		if (!valid_endpoint(types, pair.source) || !valid_endpoint(types, pair.target))
			return IpmBootType;
		types->endpoint_ref[types->reference[pair.source]] = true;
		types->endpoint_ref[types->reference[pair.target]] = true;
	}
	module->declarations = (ipm_cbor_span_t){reader->buf + start, reader->offset - start};
	return IpmBootOk;
}

static bool read_type_index(ipm_cbor_reader_t *reader, const ipm_boot_types_t *types, uint64_t *type) {
	uint64_t index;
	if (ipm_cbor_read_uint(reader, &index) != IpmCborOk) return false;
	*type = ipm_boot_type(types->order, index);
	return *type < MaxBootTypes;
}

static bool declared_reads(ipm_cbor_reader_t *reader, const ipm_boot_types_t *types,
			   uint64_t required, uint64_t *declared) {
	uint64_t count, previous = 0;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk || count >= IpmKindLimit) return false;

	for (size_t i = 0; i < count; i++) {
		uint64_t type;
		if (!read_type_index(reader, types, &type) || type <= previous ||
		    (!types->kind[type] && type != types->memory_resource && type != types->resource_alias)) return false;

		const uint64_t bit = type == types->resource_alias ? BootAliasRead : UINT64_C(1) << types->kind[type];
		if (declared) *declared |= bit;
		required &= ~bit;
		previous = type;
	}
	return !required;
}

static bool query_signature(const ipm_boot_function_t *function, uint64_t request) {
	const uint8_t *params = function->params;
	return function->arity == 2 && ipm_boot_param(function, &params) == Context &&
	       ipm_boot_param(function, &params) == request;
}

static bool query_result(const ipm_boot_types_t *types, uint8_t type,
			 ipm_cbor_span_t operation, uint64_t output) {
	if (type < CoreTypes || type >= MaxBootTypes) return false;
	const ipm_boot_record_t *result = &types->records[type];
	const ipm_cbor_span_t name = types->names[type];
	return result->count == 2 && result->fields[0] == PolicyResult && result->fields[1] == output &&
	       name.len == operation.len + 8 && !memcmp(name.data, operation.data, operation.len) &&
	       !memcmp(name.data + operation.len, "::Result", 8);
}

/* 書込みを宣言できるのは論理状態だけ。機器とメモリの射影は変更できない。 */
static ipm_boot_result_t effect_contract(ipm_cbor_reader_t *reader, const ipm_boot_types_t *types,
			    const ipm_boot_function_t *action, uint8_t request, uint32_t *writes) {
	uint64_t type;
	const uint8_t *params = action->params;
	if (action->arity != 3 || ipm_boot_param(action, &params) != Context || ipm_boot_param(action, &params) != request ||
	    ipm_boot_param(action, &params) != Transition || action->result != PolicyResult || !action->writes)
		return IpmBootRole;
	uint64_t count, previous = 0;
	uint32_t required = action->writes;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk || count > 1u + types->edge_count + types->projection_count) return IpmBootAccess;
	for (size_t i = 0; i < count; i++) {
		if (!read_type_index(reader, types, &type) || type <= previous ||
		    types->kind[type] < IpmLogical || ipm_external_kind(types->kind[type]))
			return IpmBootAccess;
		previous = type;
		*writes |= 1u << types->kind[type];
		required &= ~(1u << types->kind[type]);
	}
	if (required) return IpmBootAccess;
	if (ipm_cbor_read_null(reader) != IpmCborOk || !array(reader, 2) ||
	    !number(reader, 0) || !number(reader, 0)) return IpmBootFormat;
	return IpmBootOk;
}

static ipm_boot_result_t query_entry(ipm_cbor_reader_t *reader, const ipm_boot_types_t *types,
			ipm_boot_function_t *functions, size_t count, ipm_boot_query_t *entry) {
	uint64_t request, output = 0, auth, action, kind;
	uint64_t version;
	if (ipm_cbor_read_uint(reader, &version) != IpmCborOk) return IpmBootFormat;
	if (version != 1) return IpmBootVersion;
	if (ipm_cbor_read_uint(reader, &kind) != IpmCborOk || kind > 1) return IpmBootRole;
	if (!read_type_index(reader, types, &request) ||
	    !types->records[request].count || types->records[request].fields[0] == PolicyResult ||
	    types->is_array[request]) return IpmBootType;
	if (!kind && ipm_cbor_read_null(reader) != IpmCborOk) return IpmBootType;
	if (kind && !read_type_index(reader, types, &output)) return IpmBootType;

	uint64_t modes;
	if (ipm_cbor_read_uint(reader, &modes) != IpmCborOk || !modes || modes > (BootSelf | BootDelegated) ||
	    ipm_cbor_read_uint(reader, &auth) != IpmCborOk || auth >= count ||
	    ipm_cbor_read_uint(reader, &action) != IpmCborOk || action >= count) return IpmBootRole;

	const ipm_boot_function_t *check = &functions[auth], *read = &functions[action];
	/* 認可と遷移本体は候補の完成前に実行し、照会は候補を作らない。 */
	if (check->uses_after || read->uses_after) return IpmBootRole;
	uint64_t declared = 0;
	if (!query_signature(check, request) || check->result != PolicyResult || check->writes)
		return IpmBootRole;
	if (!declared_reads(reader, types, check->reads | read->reads, &declared)) return IpmBootAccess;

	/* 台帳本体と別名は個別に宣言させ、本人用の照会だけで参照する。 */
	entry->reads = (uint32_t)declared;
	if (declared & BootLedgerReads) {
		if (!kind || modes != BootSelf) return IpmBootAccess;
		entry->reads |= BootLedgerDependency;
	}
	entry->writes = 0;
	entry->modes = (uint8_t)modes;
	entry->effect = kind == 0;
	if (entry->effect) {
		const ipm_boot_result_t result = effect_contract(reader, types, read, (uint8_t)request, &entry->writes);
		if (result != IpmBootOk) return result;
		entry->deliveries = entry->bytes = 0;
	} else {
		if (read->writes || !query_signature(read, request)) return IpmBootRole;
		if (!query_result(types, read->result, entry->name, output)) return IpmBootType;
		if (!array(reader, 0)) return IpmBootAccess;
		if (ipm_cbor_read_null(reader) != IpmCborOk || !array(reader, 2) ||
		    ipm_cbor_read_uint(reader, &entry->deliveries) != IpmCborOk ||
		    ipm_cbor_read_uint(reader, &entry->bytes) != IpmCborOk) return IpmBootFormat;
		if (!entry->deliveries || !entry->bytes) return IpmBootLimit;
	}

	entry->constraint_count = 0;
	entry->first_constraint = 0;
	if (!bind_role(&functions[auth], entry->name, "_authorize") ||
	    !bind_role(&functions[action], entry->name, entry->effect ? "_transition" : "_query"))
		return IpmBootRole;
	entry->authorize = check->entry;
	entry->evaluate = read->entry;
	entry->request = (uint8_t)request;
	entry->output = (uint8_t)output;
	return IpmBootOk;
}

static ipm_boot_result_t query_table(ipm_boot_module_t *module, struct registry *registry,
			const ipm_boot_types_t *types, ipm_boot_function_t *functions, size_t count) {
	ipm_cbor_reader_t *reader = &module->definitions;
	uint64_t total;
	if (ipm_cbor_read_array(reader, &total) != IpmCborOk) return IpmBootFormat;
	if (total > MaxBootQueries - registry->queries) return IpmBootLimit;

	ipm_cbor_span_t previous = {0};
	const bool imported = !named(module->name, "::ipm");
	if (imported && total) {
		/* 型番号を共有するため、依存先の宣言表全体と順序まで一致させる。 */
		if (!registry->operation || registry->registered || total != 1 || !registry->queries || !types->logical_ref ||
		    module->declarations.len != registry->declarations.len ||
		    memcmp(module->declarations.data, registry->declarations.data, module->declarations.len))
			return IpmBootAccess;
	} else if (total || types->relations || types->automatic || types->no_destroy) {
		if (registry->queries || imported) return IpmBootAccess;
		registry->declarations = module->declarations;
		for (size_t i = 0; i < types->edge_count; i++) {
			const ipm_edge_types_t pair = types->endpoints[i];
			registry->program->endpoints[i] = (ipm_edge_types_t){
				types->kind[pair.source], types->kind[pair.target]};
		}
		registry->program->automatic = types->automatic;
		registry->program->no_destroy = types->no_destroy;
		registry->program->relations = types->relations;
		registry->program->strong = types->strong;
		registry->program->dependency = types->dependency;
		memcpy(registry->program->records, types->records, sizeof(types->records));
		memcpy(registry->program->enums, types->enums, sizeof(types->enums));
	}
	for (size_t i = 0; i < total; i++) {
		ipm_boot_query_t *entry = &registry->program->queries[registry->queries];
		if (!array(reader, 12) || ipm_cbor_read_text(reader, &entry->name) != IpmCborOk ||
		    !ordered(previous, entry->name) || !owns_name(module->name, entry->name)) return IpmBootFormat;
		const ipm_boot_result_t result = query_entry(reader, types, functions, count, entry);
		if (result != IpmBootOk) return result;
		if (imported) {
			const ipm_boot_query_t *last = &registry->program->queries[registry->queries - 1];
			if (!named(entry->name, registry->operation) || !entry->effect ||
			    entry->writes != (1u << IpmLogical) || !ordered(last->name, entry->name))
				return IpmBootAccess;
			registry->registered = true;
		}
		previous = entry->name;
		registry->queries++;
	}
	return IpmBootOk;
}

static size_t find_query(const struct registry *registry, ipm_cbor_span_t name) {
	for (size_t i = 0; i < registry->queries; i++) {
		const ipm_cbor_span_t operation = registry->program->queries[i].name;
		if (name.len == operation.len && !memcmp(name.data, operation.data, name.len)) return i;
	}
	return registry->queries;
}

/* 検証済みの表を一方向に走査し、制約名を起動スタックに複製しない。 */
static bool distinct_constraint(ipm_cbor_reader_t *reader, ipm_cbor_span_t name) {
	while (reader->offset < reader->len) {
		ipm_cbor_reader_t entry = *reader;
		ipm_cbor_span_t constraint;
		if (!array(&entry, 5) || ipm_cbor_read_text(&entry, &constraint) != IpmCborOk)
			return false;
		if (!ordered(constraint, name)) return ordered(name, constraint);
		if (ipm_cbor_skip_value(reader) != IpmCborOk) return false;
	}
	return true;
}

/* 資源制約は所有する保護型だけを対象とし、対象の変更有無によらず全件評価する。 */
static bool bind_constraint(struct registry *registry, const ipm_boot_types_t *types,
			    const ipm_boot_function_t *function, uint64_t kind,
			    ipm_cbor_span_t target, uint8_t *slot) {
	if (function->writes || function->result != PolicyResult) return false;
	if (kind == 0) {
		const uint8_t type = member_id(types, target);
		if (type >= MaxBootTypes || !types->kind[type] || ipm_external_kind(types->kind[type]) ||
		    function->arity != 1 || ipm_boot_first_param(function) != Context) return false;
		*slot = MaxBootQueries;
		registry->resources++;
		return true;
	}

	const size_t query = find_query(registry, target);
	if (kind != 1 || query == registry->queries) return false;
	ipm_boot_query_t *entry = &registry->program->queries[query];
	if (!query_signature(function, entry->request) || (!entry->effect && function->uses_after)) return false;
	if (function->reads & BootLedgerReads) {
		if (entry->effect || entry->modes != BootSelf) return false;
		entry->reads |= BootLedgerDependency;
	}
	*slot = (uint8_t)query;
	entry->constraint_count++;
	return true;
}

/* 資源制約を先頭に置き、その後に操作別の制約を宣言順に並べる。 */
static ipm_boot_result_t constraint_table(ipm_boot_module_t *module, struct registry *registry,
			     const ipm_boot_types_t *types, ipm_boot_function_t *functions,
			     size_t count) {
	ipm_cbor_reader_t *reader = &module->definitions;
	uint64_t total;
	if (ipm_cbor_read_array(reader, &total) != IpmCborOk) return IpmBootFormat;
	if (total > MaxBootRules) return IpmBootLimit;
	if (!total) return IpmBootOk;
	if (!named(module->name, "::ipm") || registry->constraints.len) return IpmBootRole;
	registry->constraints = *reader;

	ipm_boot_query_t *queries = registry->program->queries;
	uint8_t targets[MaxBootRules];
	uint16_t indices[MaxBootRules];
	ipm_cbor_span_t previous = {0};
	for (size_t i = 0; i < total; i++) {
		ipm_cbor_span_t name, target;
		uint64_t index, kind;
		if (!array(reader, 5) || ipm_cbor_read_text(reader, &name) != IpmCborOk ||
		    !ordered(previous, name) || !owns_name(module->name, name) ||
		    find_query(registry, name) != registry->queries ||
		    ipm_cbor_read_uint(reader, &kind) != IpmCborOk ||
		    ipm_cbor_read_text(reader, &target) != IpmCborOk ||
		    ipm_cbor_read_uint(reader, &index) != IpmCborOk || index >= count) return IpmBootRole;

		if (!bind_constraint(registry, types, &functions[index], kind, target, &targets[i])) return IpmBootRole;
		if (!declared_reads(reader, types, functions[index].reads, NULL)) return IpmBootAccess;

		if (!bind_role(&functions[index], name, "_constraint")) return IpmBootRole;
		previous = name;
		indices[i] = (uint16_t)index;
	}

	uint16_t next[MaxBootQueries + 1] = {0};
	uint16_t offset = (uint16_t)registry->resources;
	for (size_t i = 0; i < registry->queries; i++) {
		next[i] = queries[i].first_constraint = offset;
		offset += queries[i].constraint_count;
	}
	for (size_t i = 0; i < total; i++)
		registry->program->constraints[next[targets[i]]++] = functions[indices[i]].entry;
	registry->constraints.len = reader->offset;
	return IpmBootOk;
}

/* 第34.9節の共有値型は直接の依存先に限り、実行項目を一つも登録しない。 */
static ipm_boot_result_t shared_values(ipm_boot_module_t *module, const ipm_boot_types_t *types) {
	if (!module->imported || !module->defines_value) return IpmBootDependency;
	for (size_t i = CoreTypes; i < MaxModuleTypes && types->names[i].len; i++) {
		if (!types->records[i].count && !types->enums[i].count) return IpmBootType;
	}

	ipm_cbor_reader_t *reader = &module->definitions;
	if (!array(reader, 0) || !array(reader, 0) || !array(reader, 0) || !array(reader, 0) ||
	    ipm_cbor_finish(reader) != IpmCborOk) return IpmBootFormat;
	return ipm_boot_check_layout(types);
}

/* 先に宣言を集め、前方参照を含む全関数を検証してから規則を登録する。 */
static ipm_boot_result_t stage_module(ipm_boot_module_t *module, struct registry *registry,
			 const ipm_boot_types_t *types) {
	ipm_cbor_reader_t *reader = &module->definitions;
	uint64_t count;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk) return IpmBootFormat;
	if (!count) return shared_values(module, types);
	if (count > MaxBootFunctions) return IpmBootLimit;

	ipm_boot_function_t functions[MaxBootFunctions];
	ipm_cbor_span_t previous = {0};
	for (size_t i = 0; i < count; i++) {
		ipm_cbor_span_t name;
		if (!array(reader, 5) || ipm_cbor_read_text(reader, &name) != IpmCborOk ||
		    !ordered(previous, name) || !ipm_boot_identifier(name)) return IpmBootFormat;
		const ipm_boot_result_t status = ipm_boot_read_declaration(reader, &functions[i], types->order);
		if (status != IpmBootOk) return status;
		functions[i].name = name;
		previous = name;
	}
	ipm_boot_result_t result = ipm_boot_check_functions(functions, (size_t)count, &registry->program->code, types);
	if (result != IpmBootOk) return result;

	result = query_table(module, registry, types, functions, (size_t)count);
	if (result != IpmBootOk) return result;
	result = constraint_table(module, registry, types, functions, (size_t)count);
	if (result != IpmBootOk) return result;

	uint64_t rules;
	if (ipm_cbor_read_array(reader, &rules) != IpmCborOk || !rules) return IpmBootFormat;
	if (rules > MaxBootRules - registry->rules) return IpmBootLimit;

	previous.len = 0;
	for (size_t i = 0; i < rules; i++) {
		ipm_cbor_span_t name;
		uint64_t index;
		if (!array(reader, 3) || ipm_cbor_read_text(reader, &name) != IpmCborOk ||
		    !ordered(previous, name) || !owns_name(module->name, name) ||
		    ipm_cbor_read_uint(reader, &index) != IpmCborOk || index >= count ||
		    functions[index].writes || !ipm_boot_is_invariant(&functions[index])) return IpmBootRole;
		if (!declared_reads(reader, types, functions[index].reads, NULL)) return IpmBootAccess;
		if (!bind_role(&functions[index], name, "_invariant")) return IpmBootRole;
		previous = name;
		registry->names[registry->rules] = name;
		const uint64_t reads = functions[index].reads;
		uint32_t dependencies = (uint32_t)reads;
		if (reads & BootLedgerReads) {
			registry->program->ledger_required = true;
			dependencies |= BootLedgerDependency;
		}
		registry->program->reads[registry->rules] = dependencies;
		registry->program->rules[registry->rules++] = functions[index].entry;
	}

	/* 循環は検査済みで、呼び出し元には下位のアクセスも集約されている。
	 * 入口にも呼び出し先にもならない関数には、アクセスを許す宣言がない。 */
	for (size_t i = 0; i < count; i++) {
		const ipm_boot_function_t *function = &functions[i];
		if (!function->referenced && (function->reads || function->writes || function->uses_after))
			return IpmBootAccess;
	}

	if (!array(reader, 0) || ipm_cbor_finish(reader) != IpmCborOk) return IpmBootFormat;
	return IpmBootOk;
}

/* 依存順を変えずに、モジュール別の不変条件と照会の名前を昇順に照合する。 */
static bool unique_operations(const struct registry *registry, size_t *next,
			 const size_t *end, size_t count) {
	ipm_cbor_span_t previous = {0};
	size_t query = 0;
	ipm_cbor_reader_t constraints = registry->constraints;
	for (size_t rule = 0; rule < registry->rules; rule++) {
		size_t first = count;
		for (size_t i = 0; i < count; i++) {
			if (next[i] == end[i]) continue;
			if (first == count || ordered(registry->names[next[i]], registry->names[next[first]]))
				first = i;
		}
		if (first == count) return false;
		ipm_cbor_span_t name = registry->names[next[first]++];
		if (!ordered(previous, name) || !distinct_constraint(&constraints, name)) return false;
		while (query < registry->queries && ordered(registry->program->queries[query].name, name))
			query++;
		if (query < registry->queries && !ordered(name, registry->program->queries[query].name))
			return false;
		previous = name;
	}
	return true;
}

/* 不変条件には状態と読取専用の台帳だけを渡す。要求や操作権限を引き継がない。 */
static ipm_policy_result_t evaluate_rule(const ipm_boot_rules_t *rules, size_t index,
					 const ipm_certificates_t *state, const ipm_memory_policy_t *resources) {
	if (!rules->rules[index]) return IpmPolicyInvalid;
	ipm_observation_t view = {.candidate = state, .remaining = InitialFuel};
	if (rules->reads[index] & BootLedgerDependency) {
		if (!ipm_registered_backings(resources)) return IpmPolicyInvalid;
		view.resources = resources;
	}
	return ipm_boot_call(rules->rules[index], &view, NULL, NULL);
}

/* 型番号はモジュールの検証後に解決し、前回起動の番号を引き継がない。 */
static uint8_t external_kind(const ipm_boot_rules_t *rules, ipm_cbor_span_t name) {
	if (!name.data || !name.len || name.len > 255) return 0;
	for (size_t i = 0; i < rules->external_count; i++) {
		const ipm_cbor_span_t type = rules->external[i];
		if (name.len == type.len && !memcmp(name.data, type.data, name.len))
			return (uint8_t)(IpmExternal + i);
	}
	return 0;
}

static ipm_boot_result_t seed_external(ipm_boot_rules_t *rules, const ipm_boot_profile_t *profile) {
	ipm_certificates_t *initial = &rules->initial;
	if (!profile->objects || initial->count > IpmInvariantCapacity ||
	    profile->count > IpmInvariantCapacity - initial->count) return IpmBootLimit;

	ipm_fact_t facts[IpmInvariantCapacity];
	for (size_t i = 0; i < initial->count; i++) facts[i] = initial->facts[i];
	uint64_t previous = LogicalFirst - 1;
	for (size_t i = 0; i < profile->count; i++) {
		const ipm_boot_object_t *entry = &profile->objects[i];
		const uint8_t kind = external_kind(rules, entry->type);
		if (!kind) return IpmBootType;
		if (entry->id <= previous || entry->id > LogicalLast) return IpmBootInitialState;
		facts[initial->count + i] = (ipm_fact_t){
			.ref = {entry->id, 1}, .kind = kind, .state = entry->state};
		previous = entry->id;
	}
	return ipm_certify(initial, facts, initial->count + profile->count, initial->rule)
		? IpmBootOk : IpmBootInitialState;
}

static ipm_boot_result_t stage_boot_modules(const uint8_t *image, size_t size,
					    const ipm_certificates_t *initial, ipm_boot_rules_t *rules,
					    const ipm_boot_profile_t *profile, const ipm_memory_policy_t *resources) {
	const char *operation = profile->operation;
	rules->external_count = 0;
	rules->ledger_required = false;
	rules->relations = rules->strong = rules->dependency = 0;
	rules->automatic = rules->no_destroy = 0;
	rules->query_count = 0;
	rules->repair_index = 0;
	rules->repair_targets = 0;
	rules->resource_count = 0;
	rules->count = 0;
	rules->code.count = 0;
	if (!ipm_projection_ordered(initial)) return IpmBootInitialState;

	ipm_boot_set_t set;
	const ipm_boot_result_t result = ipm_link_boot_modules(image, size, &set);
	if (result != IpmBootOk) return result;

	struct registry registry = {.program = rules, .operation = operation};
	size_t length = 0;
	while (operation && operation[length]) length++;
	const ipm_cbor_span_t requested = {(const uint8_t *)operation, length};
	size_t next[MaxBootModules], end[MaxBootModules];
	for (size_t i = 0; i < set.count; i++) {
		next[i] = registry.rules;
		ipm_boot_module_t *module = &set.modules[set.order[i]];
		ipm_boot_types_t types = {0};
		const bool selected = operation && !registry.registered && owns_name(module->name, requested);
		ipm_boot_result_t status = boot_types(module, &types, &set, selected, rules);
		if (status != IpmBootOk) return status;
		status = stage_module(module, &registry, &types);
		if (status != IpmBootOk) return status;
		end[i] = registry.rules;
	}
	if (operation && !registry.registered) return IpmBootAccess;
	if ((set.count > 1 || registry.queries || registry.resources) && !unique_operations(&registry, next, end, set.count))
		return IpmBootRole;

	/* 外部型の読取り専用原本も検査完了までは非公開。失敗時は登録表ごと破棄する。 */
	rules->initial = *initial;
	if (profile->count) {
		const ipm_boot_result_t status = seed_external(rules, profile);
		if (status != IpmBootOk) return status;
		initial = &rules->initial;
	}
	if (!ipm_boot_graph(initial, rules)) return IpmBootInitialState;
	for (size_t i = 0; i < registry.rules; i++) {
		const ipm_policy_result_t verdict = evaluate_rule(rules, i, initial, resources);
		if (verdict == IpmPolicyLimit) return IpmBootLimit;
		if (verdict != IpmPolicyPass) return IpmBootInitialState;
	}
	/* 全モジュールの検査と初期状態の評価が成功した後でのみ、不変条件と照会を公開する。 */
	rules->count = registry.rules;
	rules->query_count = registry.queries;
	rules->resource_count = registry.resources;
	return IpmBootOk;
}

ipm_boot_result_t ipm_check_boot_modules(const uint8_t *image, size_t size,
					 const ipm_certificates_t *initial, ipm_boot_rules_t *rules) {
	return ipm_check_boot_operation(image, size, initial, rules, NULL);
}

static ipm_boot_result_t check_modules(const uint8_t *image, size_t size,
				       const ipm_certificates_t *initial, ipm_boot_rules_t *rules,
				       const ipm_boot_profile_t *profile, const ipm_memory_policy_t *resources) {
	if (!rules) return IpmBootPolicy;

	/* 成功時は登録表を複製しない。失敗時は借用中の宣言と検査途中の命令も破棄する。 */
	const ipm_boot_result_t result = stage_boot_modules(image, size, initial, rules, profile, resources);
	if (result != IpmBootOk) memset(rules, 0, sizeof(*rules));
	return result;
}

ipm_boot_result_t ipm_check_boot_operation(const uint8_t *image, size_t size,
					   const ipm_certificates_t *initial,
					   ipm_boot_rules_t *rules, const char *operation) {
	const ipm_boot_profile_t profile = {.operation = operation};
	return check_modules(image, size, initial, rules, &profile, NULL);
}

ipm_boot_result_t ipm_bind_memory_modules(const uint8_t *image, size_t size,
					  ipm_memory_policy_t *policy, ipm_boot_rules_t *rules,
					  ipm_boot_profile_t profile) {
	if (!policy || policy->rules) return IpmBootPolicy;
	const ipm_boot_result_t status = check_modules(image, size, &policy->registry, rules, &profile, policy);
	if (status != IpmBootOk) return status;

	/* 通信開始前に全検査が通った初期値と規則を同時に確定する。 */
	if (profile.count) policy->registry = rules->initial;
	policy->rules = rules;
	return IpmBootOk;
}

/* 起動時の証明を再利用できるのは、規則から見える集合と値が一致する場合だけ。 */
static uint32_t changed_types(const ipm_certificates_t *initial, const ipm_certificates_t *candidate) {
	if (initial->count != candidate->count) return UINT32_MAX;

	uint32_t changed = 0;
	for (size_t i = 0; i < initial->count; i++) {
		const ipm_fact_t *a = &initial->facts[i];
		const ipm_fact_t *b = &candidate->facts[i];
		if (a->ref.id != b->ref.id || a->ref.generation != b->ref.generation ||
		    a->kind != b->kind || b->kind >= IpmKindLimit) return UINT32_MAX;
		if (a->state != b->state || a->exhausted != b->exhausted || a->retiring != b->retiring ||
		    memcmp(a->links, b->links, sizeof(a->links)))
			changed |= 1u << b->kind;
	}
	return changed;
}

/* 遷移検査で順序を確認済みの候補は、依存する型の照合に直接進める。 */
static ipm_policy_result_t recheck_ordered(const ipm_boot_rules_t *rules, const ipm_certificates_t *candidate,
					   const ipm_memory_policy_t *resources) {
	if (!rules || !rules->count || rules->count > MaxBootRules) return IpmPolicyInvalid;

	/* 実資源の位置は論理状態に含まれないため、対応する規則は必ず再評価する。 */
	uint32_t changed = changed_types(&rules->initial, candidate);
	if (rules->ledger_required) changed |= BootLedgerDependency;
	if (!changed) return IpmPolicyPass;
	for (size_t i = 0; i < rules->count; i++) {
		if (!(rules->reads[i] & changed)) continue;
		const ipm_policy_result_t result = evaluate_rule(rules, i, candidate, resources);
		if (result != IpmPolicyPass) return result;
	}
	return IpmPolicyPass;
}

/* 証明済みの識別子順で照合する。追加と削除で位置が変わっても同じ世代の型は固定する。 */
static bool compatible_instances(const ipm_certificates_t *before, const ipm_certificates_t *candidate) {
	size_t old = 0;
	for (size_t i = 0; i < candidate->count; i++) {
		const ipm_fact_t *next = &candidate->facts[i];
		if (!next->ref.id || !next->ref.generation || !next->kind ||
		    (i && candidate->facts[i - 1].ref.id >= next->ref.id)) return false;

		while (old < before->count && before->facts[old].ref.id < next->ref.id) old++;
		if (old == before->count || before->facts[old].ref.id != next->ref.id) continue;

		const ipm_fact_t *prior = &before->facts[old];
		if (prior->retiring && (!next->retiring || next->ref.generation != prior->ref.generation ||
		    next->state != prior->state || memcmp(next->links, prior->links, sizeof(next->links)))) return false;
		if (ipm_edge_kind(prior->kind) && next->ref.generation == prior->ref.generation &&
		    memcmp(next->links, prior->links, sizeof(next->links))) return false;
		if (next->ref.generation < prior->ref.generation ||
		    (next->ref.generation == prior->ref.generation && next->kind != prior->kind)) return false;
	}
	return true;
}

static ipm_policy_result_t check_constraints(const ipm_boot_rules_t *rules,
					    const ipm_certificates_t *before,
					    const ipm_certificates_t *candidate,
					    const ipm_observation_t *context) {
	if (rules->resource_count > MaxBootRules) return IpmPolicyInvalid;
	ipm_observation_t view = {
		.before = before, .candidate = candidate, .remaining = InitialFuel,
		.request = context ? context->request : NULL,
		.mapping = context ? context->mapping : NULL,
		.memory_rights = context ? context->memory_rights : 0,
		.resources = context ? context->resources : NULL,
		.logical_writes = context ? context->logical_writes : 0};
	for (size_t i = 0; i < rules->resource_count; i++) {
		if (!rules->constraints[i]) return IpmPolicyInvalid;
		const ipm_policy_result_t result = ipm_boot_call(rules->constraints[i], &view, NULL, NULL);
		if (result != IpmPolicyPass) return result;
	}
	return IpmPolicyPass;
}

static ipm_policy_result_t check_transition(const ipm_boot_rules_t *rules,
					    const ipm_certificates_t *before,
					    const ipm_certificates_t *candidate,
					    const ipm_observation_t *context) {
	if (!rules || !ipm_projection_ordered(before) || !candidate || !candidate->rule ||
	    candidate->count > IpmInvariantCapacity ||
	    rules->resource_count > MaxBootRules) return IpmPolicyInvalid;
	if (before != candidate && !compatible_instances(before, candidate))
		return IpmPolicyInvalid;

	if (!ipm_boot_graph(candidate, rules)) return IpmPolicyReject;
	return check_constraints(rules, before, candidate, context);
}

ipm_policy_result_t ipm_boot_check_candidate(const ipm_boot_rules_t *rules,
					     const ipm_certificates_t *before,
					     const ipm_certificates_t *candidate) {
	return ipm_boot_check_request(rules, before, candidate, NULL);
}

ipm_policy_result_t ipm_boot_check_request(const ipm_boot_rules_t *rules,
					   const ipm_certificates_t *before,
					   const ipm_certificates_t *candidate,
					   const ipm_observation_t *context) {
	const ipm_policy_result_t result = check_transition(rules, before, candidate, context);
	return result == IpmPolicyPass ? recheck_ordered(rules, candidate, context ? context->resources : NULL) : result;
}

/* 全利用範囲が停止済みの修復専用。偽の規則も証票化せず、後続の評価障害を見落とさない。 */
ipm_policy_result_t ipm_boot_check_repair(const ipm_boot_rules_t *rules,
					  const ipm_certificates_t *before,
					  const ipm_certificates_t *candidate) {
	if (!rules || !rules->count || rules->count > MaxBootRules) return IpmPolicyInvalid;
	const ipm_policy_result_t base = check_transition(rules, before, candidate, NULL);
	if (base != IpmPolicyPass) return base;

	for (size_t i = 0; i < rules->count; i++) {
		const ipm_policy_result_t result = evaluate_rule(rules, i, candidate, NULL);
		if (result != IpmPolicyPass && result != IpmPolicyReject) return result;
	}
	return IpmPolicyPass;
}

/* 再開では起動時の証票も依存索引も使わず、停止中の状態と次の候補を全件検査する。 */
static ipm_policy_result_t evaluate_all(const ipm_boot_rules_t *rules, const ipm_certificates_t *state,
					 const ipm_memory_policy_t *resources) {
	for (size_t i = 0; i < rules->count; i++) {
		const ipm_policy_result_t result = evaluate_rule(rules, i, state, resources);
		if (result != IpmPolicyPass) return result;
	}
	return IpmPolicyPass;
}

/* 論理修復後は同じ状態を新しい証票で固定する。全条件の合格前に候補を渡さない。 */
ipm_policy_result_t ipm_boot_rebuild_repaired(const ipm_boot_rules_t *rules,
					      const ipm_certificates_t *state, ipm_certificates_t *out) {
	if (!out || state == out) return IpmPolicyInvalid;
	if (!rules || !rules->count || rules->count > MaxBootRules || !state) {
		ipm_invalidate(out);
		return IpmPolicyInvalid;
	}

	if (!ipm_rebuild_certificates(state, rules->initial.rule, out)) return IpmPolicyReject;

	ipm_policy_result_t result = IpmPolicyReject;
	if (ipm_boot_graph(out, rules)) result = evaluate_all(rules, out, NULL);
	/* 再構築で順序を検査済み。同じ状態のため世代と端点の再照合は不要。 */
	if (result == IpmPolicyPass) result = check_constraints(rules, out, out, NULL);
	if (result != IpmPolicyPass) ipm_invalidate(out);
	return result;
}

ipm_policy_result_t ipm_boot_check_resume(const ipm_boot_rules_t *rules,
					  const ipm_certificates_t *before,
					  const ipm_certificates_t *candidate) {
	return ipm_boot_check_reissue(rules, before, candidate, NULL);
}

ipm_policy_result_t ipm_boot_check_reissue(const ipm_boot_rules_t *rules,
					   const ipm_certificates_t *before,
					   const ipm_certificates_t *candidate,
					   const ipm_observation_t *context) {
	if (!rules || !rules->count || rules->count > MaxBootRules ||
	    !rules->initial.rule || !before || !candidate ||
	    before->count > IpmInvariantCapacity || candidate->count > IpmInvariantCapacity)
		return IpmPolicyInvalid;

	/* 消費後の候補には、消費前の証票が残る。両方とも起動時の Core 規則で検査する。 */
	if (!ipm_revalidate(before, rules->initial.rule) || !ipm_boot_graph(before, rules))
		return IpmPolicyReject;
	if (before != candidate && (!ipm_revalidate(candidate, rules->initial.rule) ||
				    !ipm_boot_graph(candidate, rules)))
		return IpmPolicyReject;

	const ipm_memory_policy_t *resources = context ? context->resources : NULL;
	ipm_policy_result_t result = evaluate_all(rules, before, resources);
	if (result != IpmPolicyPass) return result;

	/* 両状態の順序とグラフは全件検査済み。世代と端点の継続性は両者を比較する。 */
	if (before != candidate && !compatible_instances(before, candidate)) return IpmPolicyInvalid;
	result = check_constraints(rules, before, candidate, context);
	if (result != IpmPolicyPass || before == candidate) return result;
	return evaluate_all(rules, candidate, resources);
}

ipm_policy_result_t ipm_boot_recheck(const ipm_boot_rules_t *rules,
				     const ipm_certificates_t *candidate) {
	if (!ipm_projection_ordered(candidate)) return IpmPolicyInvalid;

	return recheck_ordered(rules, candidate, NULL);
}
