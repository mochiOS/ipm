/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_link.h"
#include "boot_policy.h"

#include <stdbool.h>
#include <string.h>

enum { Integer = 0, Boolean = 1, Enumeration = 2, Opaque = 10 };
enum { View = 14, InitialFuel = 1000000 };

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
static bool core_types(ipm_cbor_reader_t *reader) {
	static const char *const status[] = {
		"API_OK", "API_NOT_FOUND", "API_INVALID", "API_OUT_OF_RANGE",
		"API_ERROR", "API_LIMIT_EXCEEDED", "API_UNRESOLVED_RESOURCE"};
	static const char *const policy[] = {
		"POLICY_PASS", "POLICY_REJECT", "POLICY_ERROR", "POLICY_LIMIT_EXCEEDED"};
	static const char *const modes[] = {"SELF", "DELEGATED"};

	return array(reader, 15) &&
	       array(reader, 2) && text(reader, "::ea::ApiStatus") && enumeration(reader, status, 7) &&
	       array(reader, 2) && text(reader, "::ea::Bool") && array(reader, 1) && number(reader, Boolean) &&
	       opaque(reader, "::ea::Context", 0) && integer_types(reader, true) &&
	       array(reader, 2) && text(reader, "::ea::PolicyResult") && enumeration(reader, policy, 4) &&
	       array(reader, 2) && text(reader, "::ea::RequestMode") && enumeration(reader, modes, 2) &&
	       opaque(reader, "::ea::Transition", 2) && integer_types(reader, false) &&
	       opaque(reader, "::ea::View", 1);
}

static bool identifier(ipm_cbor_span_t name) {
	if (name.len == 0) return false;
	for (size_t i = 0; i < name.len; i++) {
		const uint8_t c = name.data[i];
		if (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) continue;
		if (i == 0 || c < '0' || c > '9') return false;
	}
	return true;
}

static bool owns_invariant(ipm_cbor_span_t module, ipm_cbor_span_t name) {
	if (name.len <= module.len || memcmp(name.data, module.data, module.len) != 0) return false;
	size_t offset = module.len;
	while (offset < name.len) {
		if (name.len - offset < 3 || memcmp(name.data + offset, "::", 2) != 0) return false;
		offset += 2;
		const size_t start = offset;
		while (offset < name.len && name.data[offset] != ':') offset++;
		if (!identifier((ipm_cbor_span_t){name.data + start, offset - start})) return false;
	}
	return true;
}

enum { MaxBootRules = 4096 };

struct registry {
	ipm_boot_code_t code;
	const ipm_instruction_t *rules[MaxBootRules];
	ipm_cbor_span_t names[MaxBootRules];
	size_t count;
};

static bool ordered(ipm_cbor_span_t previous, ipm_cbor_span_t name) {
	if (!name.len || name.len > 255) return false;
	if (previous.len == 0) return true;
	const size_t length = previous.len < name.len ? previous.len : name.len;
	const int order = memcmp(previous.data, name.data, length);
	return order < 0 || (order == 0 && previous.len < name.len);
}

/* Only (View) -> PolicyResult functions without state reads or grants. */
static bool stage_module(ipm_boot_module_t *module, struct registry *registry) {
	ipm_cbor_reader_t *reader = &module->definitions;
	uint64_t count;
	if (!core_types(reader) || ipm_cbor_read_array(reader, &count) != IpmCborOk ||
	    count == 0 || count > MaxBootRules)
		return false;

	const ipm_instruction_t *functions[MaxBootRules];
	ipm_cbor_span_t previous = {0};
	for (size_t i = 0; i < count; i++) {
		ipm_cbor_span_t name;
		if (!array(reader, 5) || ipm_cbor_read_text(reader, &name) != IpmCborOk ||
		    !ordered(previous, name) || !identifier(name) ||
		    !array(reader, 1) || !number(reader, View))
			return false;
		previous = name;
		functions[i] = ipm_boot_verify(reader, &registry->code);
		if (!functions[i]) return false;
	}

	uint64_t rules;
	if (!array(reader, 0) || !array(reader, 0) ||
	    ipm_cbor_read_array(reader, &rules) != IpmCborOk ||
	    rules == 0 || rules > MaxBootRules - registry->count)
		return false;

	previous.len = 0;
	for (size_t i = 0; i < rules; i++) {
		ipm_cbor_span_t name;
		uint64_t index;
		if (!array(reader, 3) || ipm_cbor_read_text(reader, &name) != IpmCborOk ||
		    !ordered(previous, name) || !owns_invariant(module->name, name) ||
		    ipm_cbor_read_uint(reader, &index) != IpmCborOk || index >= count ||
		    !array(reader, 0))
			return false;
		previous = name;
		registry->names[registry->count] = name;
		registry->rules[registry->count++] = functions[index];
	}

	return array(reader, 0) && ipm_cbor_finish(reader) == IpmCborOk;
}

/* Nested module names can overlap. Merge the sorted name ranges without
 * changing dependency order or copying any identifier bytes. */
static bool unique_rules(const struct registry *registry, size_t *next,
			 const size_t *end, size_t count) {
	ipm_cbor_span_t previous = {0};
	for (size_t rule = 0; rule < registry->count; rule++) {
		size_t first = count;
		for (size_t i = 0; i < count; i++) {
			if (next[i] == end[i]) continue;
			if (first == count || ordered(registry->names[next[i]], registry->names[next[first]]))
				first = i;
		}
		if (first == count) return false;
		ipm_cbor_span_t name = registry->names[next[first]++];
		if (!ordered(previous, name)) return false;
		previous = name;
	}
	return true;
}

ipm_boot_result_t ipm_check_boot_modules(const uint8_t *image, size_t size) {
	ipm_boot_set_t set;
	const ipm_boot_result_t result = ipm_link_boot_modules(image, size, &set);
	if (result != IpmBootOk) return result;

	struct registry registry;
	registry.code.count = 0;
	registry.count = 0;
	size_t next[MaxBootModules], end[MaxBootModules];
	for (size_t i = 0; i < set.count; i++) {
		next[i] = registry.count;
		if (!stage_module(&set.modules[set.order[i]], &registry)) return IpmBootPolicy;
		end[i] = registry.count;
	}
	if (set.count > 1 && !unique_rules(&registry, next, end, set.count)) return IpmBootPolicy;

	for (size_t i = 0; i < registry.count; i++) {
		if (ipm_boot_execute(registry.rules[i], InitialFuel) != IpmPolicyPass)
			return IpmBootPolicy;
	}
	return IpmBootOk;
}
