/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_link.h"
#include "ipm_endian.h"

#include <stdbool.h>
#include <string.h>

enum { HeaderSize = 128, SignatureSize = 64, DigestSize = 32 };

static bool array(ipm_cbor_reader_t *reader, uint64_t expected) {
	uint64_t count;
	return ipm_cbor_read_array(reader, &count) == IpmCborOk && count == expected;
}

static int compare(ipm_cbor_span_t left, ipm_cbor_span_t right) {
	const size_t size = left.len < right.len ? left.len : right.len;
	const int order = memcmp(left.data, right.data, size);
	return order != 0 ? order : (left.len > right.len) - (left.len < right.len);
}

static bool identity(ipm_cbor_reader_t *reader, ipm_boot_module_t *module) {
	if (ipm_cbor_read_text(reader, &module->name) != IpmCborOk ||
	    module->name.len == 0 || module->name.len > 255 || !array(reader, 3))
		return false;

	for (unsigned i = 0; i < 3; i++) {
		uint64_t part;
		if (ipm_cbor_read_uint(reader, &part) != IpmCborOk || part > UINT16_MAX) return false;
		module->version[i] = (uint16_t)part;
	}
	return true;
}

static bool pin(ipm_cbor_reader_t *reader, ipm_boot_module_t *module) {
	ipm_cbor_span_t digest;
	if (!identity(reader, module) || ipm_cbor_read_bytes(reader, &digest) != IpmCborOk ||
	    digest.len != DigestSize)
		return false;
	module->digest = digest.data;
	return true;
}

static bool matches(const ipm_boot_module_t *expected, const ipm_boot_module_t *actual) {
	return memcmp(expected->version, actual->version, sizeof(expected->version)) == 0 &&
	       memcmp(expected->digest, actual->digest, DigestSize) == 0;
}

/* Catalog and imports are strictly sorted. Each provider is visited at most
 * once per importing module, even when all 64 modules are referenced. */
static bool dependencies(ipm_cbor_reader_t *reader, const ipm_boot_module_t *modules,
			 size_t count, uint64_t *edges) {
	uint64_t imports;
	if (ipm_cbor_read_array(reader, &imports) != IpmCborOk || imports >= count) return false;

	size_t index = 0;
	*edges = 0;
	for (uint64_t i = 0; i < imports; i++) {
		ipm_boot_module_t required;
		if (!array(reader, 3) || !pin(reader, &required)) return false;
		while (index < count && compare(modules[index].name, required.name) < 0) index++;
		if (index == count || compare(modules[index].name, required.name) != 0 ||
		    !matches(&modules[index], &required))
			return false;
		*edges |= UINT64_C(1) << index;
		index++;
	}
	return true;
}

ipm_boot_result_t ipm_link_boot_modules(const uint8_t *image, size_t size, ipm_boot_set_t *set) {
	if (set == NULL) return IpmBootFormat;
	set->count = 0;
	ipm_cbor_reader_t catalog = {.buf = image, .len = size};
	uint64_t count;
	if (image == NULL || ipm_cbor_read_array(&catalog, &count) != IpmCborOk ||
	    count == 0 || count > MaxBootModules)
		return IpmBootFormat;

	for (size_t i = 0; i < count; i++) {
		ipm_boot_module_t *module = &set->modules[i];
		ipm_cbor_span_t key;
		if (!array(&catalog, 4) || !pin(&catalog, module) ||
		    ipm_cbor_read_bytes(&catalog, &key) != IpmCborOk || key.len != 32)
			return IpmBootFormat;
		if (i != 0 && compare(set->modules[i - 1].name, module->name) >= 0)
			return IpmBootDependency;
	}

	uint64_t edges[MaxBootModules];
	size_t offset = catalog.offset;
	for (size_t i = 0; i < count; i++) {
		if (size - offset < HeaderSize + SignatureSize) return IpmBootFormat;
		const uint8_t *header = image + offset;
		const uint64_t length = ipm_read_le64(header + 16);
		if (length > size - offset - HeaderSize - SignatureSize) return IpmBootFormat;

		ipm_cbor_reader_t reader = {.buf = header + HeaderSize, .len = length};
		ipm_boot_module_t actual = {.digest = header + 24};
		if (!array(&reader, 9) || !identity(&reader, &actual)) return IpmBootFormat;
		if (compare(set->modules[i].name, actual.name) != 0 ||
		    !matches(&set->modules[i], &actual) ||
		    !dependencies(&reader, set->modules, count, &edges[i]))
			return IpmBootDependency;

		set->modules[i].definitions = reader;
		offset += HeaderSize + length + SignatureSize;
	}
	if (offset != size) return IpmBootFormat;

	uint64_t linked = 0;
	size_t end = 0;
	while (end < count) {
		const size_t before = end;
		for (size_t i = 0; i < count; i++) {
			const uint64_t bit = UINT64_C(1) << i;
			if ((linked & bit) || (edges[i] & ~linked)) continue;
			set->order[end++] = (uint8_t)i;
			linked |= bit;
		}
		if (end == before) return IpmBootDependency;
	}

	set->count = end;
	return IpmBootOk;
}
