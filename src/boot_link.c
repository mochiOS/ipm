/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_link.h"
#include "boot_name.h"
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

/* Core の名前空間は組み込み型専用。::east など別の名前は制限しない。 */
static bool module_name(ipm_cbor_span_t name) {
	if (!ipm_boot_qualified_suffix(name, 0)) return false;
	if (name.len < 4 || memcmp(name.data, "::ea", 4)) return true;
	return name.len > 4 && name.data[4] != ':';
}

static bool identity(ipm_cbor_reader_t *reader, ipm_boot_module_t *module) {
	if (ipm_cbor_read_text(reader, &module->name) != IpmCborOk ||
	    !module_name(module->name) || !array(reader, 3))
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

/* 名前順の照合と同時に、依存先から利用側を引けるようにする。 */
static ipm_boot_result_t dependencies(ipm_cbor_reader_t *reader, ipm_boot_module_t *modules,
				      size_t count, size_t consumer, uint64_t *users) {
	uint64_t imports;
	if (ipm_cbor_read_array(reader, &imports) != IpmCborOk) return IpmBootFormat;
	if (imports >= count) return IpmBootDependency;

	size_t index = 0;
	modules[consumer].imports = 0;
	for (uint64_t i = 0; i < imports; i++) {
		ipm_boot_module_t required;
		if (!array(reader, 3) || !pin(reader, &required)) return IpmBootFormat;

		while (index < count && compare(modules[index].name, required.name) < 0) index++;
		if (index == count || compare(modules[index].name, required.name) != 0 ||
		    !matches(&modules[index], &required))
			return IpmBootDependency;
		if (index == consumer) return IpmBootDependency;
		modules[consumer].imports |= UINT64_C(1) << index;
		users[index] |= UINT64_C(1) << consumer;
		index++;
	}
	return IpmBootOk;
}

/* 依存順に検査済みの型表だけを参照する。添字は各モジュール内でのみ有効。 */
static bool same_declaration(ipm_cbor_span_t table, ipm_cbor_span_t name, ipm_cbor_span_t descriptor) {
	ipm_cbor_reader_t reader = {.buf = table.data, .len = table.len};
	while (reader.offset < reader.len) {
		ipm_cbor_span_t entry;
		if (!array(&reader, 2) || ipm_cbor_read_text(&reader, &entry) != IpmCborOk) return false;
		const size_t start = reader.offset;
		if (ipm_cbor_skip_value(&reader) != IpmCborOk) return false;
		const int order = compare(entry, name);
		if (order > 0) return false;
		if (!order) return reader.offset - start == descriptor.len &&
			!memcmp(reader.buf + start, descriptor.data, descriptor.len);
	}
	return false;
}

const ipm_boot_module_t *ipm_boot_type_owner(const ipm_boot_set_t *set,
					     const ipm_boot_module_t *subject,
					     ipm_cbor_span_t name, ipm_cbor_span_t descriptor) {
	/* eac と同じく、最長の名前空間を持つモジュールが定義元。 */
	size_t owner = set->count, length = 0;
	for (size_t i = 0; i < set->count; i++) {
		const ipm_cbor_span_t prefix = set->modules[i].name;
		if (prefix.len <= length || name.len <= prefix.len + 2 ||
		    memcmp(name.data, prefix.data, prefix.len) ||
		    memcmp(name.data + prefix.len, "::", 2)) continue;
		owner = i;
		length = prefix.len;
	}
	if (owner == set->count) return NULL;
	const ipm_boot_module_t *provider = &set->modules[owner];
	if (provider == subject) return subject;
	if (!(subject->imports & (UINT64_C(1) << owner))) return NULL;
	return same_declaration(provider->declarations, name, descriptor) ? provider : NULL;
}

ipm_boot_result_t ipm_link_boot_modules(const uint8_t *image, size_t size, ipm_boot_set_t *set) {
	if (set == NULL) return IpmBootFormat;
	set->count = 0;
	ipm_cbor_reader_t catalog = {.buf = image, .len = size};
	uint64_t count;
	if (image == NULL || ipm_cbor_read_array(&catalog, &count) != IpmCborOk ||
	    count == 0)
		return IpmBootFormat;
	if (count > MaxBootModules) return IpmBootLimit;

	for (size_t i = 0; i < count; i++) {
		ipm_boot_module_t *module = &set->modules[i];
		ipm_cbor_span_t key;
		if (!array(&catalog, 4) || !pin(&catalog, module) ||
		    ipm_cbor_read_bytes(&catalog, &key) != IpmCborOk || key.len != 32)
			return IpmBootFormat;
		if (i != 0 && compare(set->modules[i - 1].name, module->name) >= 0)
			return IpmBootDependency;
	}

	uint64_t users[MaxBootModules] = {0};
	uint64_t ready = 0;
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
		    !matches(&set->modules[i], &actual))
			return IpmBootDependency;

		const ipm_boot_result_t result = dependencies(&reader, set->modules, count, i, users);
		if (result != IpmBootOk) return result;

		if (!set->modules[i].imports) ready |= UINT64_C(1) << i;
		set->modules[i].definitions = reader;
		set->modules[i].declarations = (ipm_cbor_span_t){0};
		offset += HeaderSize + length + SignatureSize;
	}
	if (offset != size) return IpmBootFormat;

	uint64_t linked = 0, deferred = 0;
	size_t end = 0;
	while (ready) {
		const unsigned i = (unsigned)__builtin_ctzll(ready);
		ready &= ready - 1;
		set->modules[i].imported = users[i] != 0;
		set->order[end++] = (uint8_t)i;
		linked |= UINT64_C(1) << i;

		/* 従来の名前順を保ち、走査済みの位置で解決したものは次の周に回す。 */
		for (uint64_t mask = users[i]; mask; mask &= mask - 1) {
			const unsigned next = (unsigned)__builtin_ctzll(mask);
			if (set->modules[next].imports & ~linked) continue;
			if (next < i) deferred |= UINT64_C(1) << next;
			else ready |= UINT64_C(1) << next;
		}
		if (!ready) {
			ready = deferred;
			deferred = 0;
		}
	}

	if (end != count) return IpmBootDependency;
	set->count = end;
	return IpmBootOk;
}
