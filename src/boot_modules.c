/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_modules.h"
#include "cbor.h"
#include "ipm_endian.h"

#include <string.h>

enum { HeaderSize = 128, SignatureSize = 64, MaxModules = 64 };
enum { Integer = 0, Boolean = 1, Enumeration = 2, Opaque = 10 };
enum { PolicyResult = 7, View = 14, Constant = 1, Return = 51 };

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

/* The initial profile grants no operations, imports, resources or state reads.
 * Accept only a total, constant PolicyResult invariant over the initial view. */
static bool initial_invariant(ipm_cbor_reader_t *reader) {
	ipm_cbor_span_t module, function, invariant;
	if (!array(reader, 9) || ipm_cbor_read_text(reader, &module) != IpmCborOk ||
	    ipm_cbor_skip_value(reader) != IpmCborOk || !array(reader, 0) || !core_types(reader))
		return false;

	if (!array(reader, 1) || !array(reader, 5) ||
	    ipm_cbor_read_text(reader, &function) != IpmCborOk || !identifier(function) ||
	    !array(reader, 1) || !number(reader, View) || !array(reader, 0) || !number(reader, PolicyResult))
		return false;

	uint64_t result;
	if (!array(reader, 2) || !array(reader, 3) || !number(reader, Constant) ||
	    !number(reader, PolicyResult) || ipm_cbor_read_uint(reader, &result) != IpmCborOk ||
	    !array(reader, 1) || !number(reader, Return))
		return false;

	if (!array(reader, 0) || !array(reader, 0) || !array(reader, 1) || !array(reader, 3) ||
	    ipm_cbor_read_text(reader, &invariant) != IpmCborOk || !owns_invariant(module, invariant) ||
	    !number(reader, 0) || !array(reader, 0) || !array(reader, 0))
		return false;

	return ipm_cbor_finish(reader) == IpmCborOk && result == 0;
}

bool ipm_check_boot_modules(const uint8_t *image, size_t size) {
	ipm_cbor_reader_t catalog = {.buf = image, .len = size};
	uint64_t count;
	if (image == NULL || ipm_cbor_read_array(&catalog, &count) != IpmCborOk ||
	    count == 0 || count > MaxModules)
		return false;
	for (uint64_t i = 0; i < count; i++) {
		if (ipm_cbor_skip_value(&catalog) != IpmCborOk) return false;
	}

	size_t offset = catalog.offset;
	for (uint64_t i = 0; i < count; i++) {
		if (size - offset < HeaderSize + SignatureSize) return false;
		const uint64_t length = ipm_read_le64(image + offset + 16);
		if (length > size - offset - HeaderSize - SignatureSize) return false;
		ipm_cbor_reader_t payload = {.buf = image + offset + HeaderSize, .len = length};
		if (!initial_invariant(&payload)) return false;
		offset += HeaderSize + length + SignatureSize;
	}
	return offset == size;
}
