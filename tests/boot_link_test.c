/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/boot_link.h"
#include "framework/test.h"

#include <string.h>

/* These are linker inputs after authentication, not signed boot images. */
struct image {
	uint8_t bytes[2048];
	size_t size;
	size_t import_version;
	size_t import_hash;
};

static void append(struct image *image, const void *data, size_t size) {
	Assert(size <= sizeof(image->bytes) - image->size);
	memcpy(image->bytes + image->size, data, size);
	image->size += size;
}

static void identity(struct image *image, unsigned id) {
	const uint8_t fields[] = {0x63, ':', ':', (uint8_t)('a' + id), 0x83, 1, 0, 0};
	append(image, fields, sizeof(fields));
}

static void pin(struct image *image, unsigned id) {
	const uint8_t hash[34] = {0x58, 32, (uint8_t)(1 + id)};
	identity(image, id);
	append(image, hash, sizeof(hash));
}

static void prepare(struct image *image, const unsigned imports[3]) {
	image->size = 0;
	append(image, "\x83", 1);
	for (unsigned i = 0; i < 3; i++) {
		append(image, "\x84", 1);
		pin(image, i);
		append(image, "\x58\x20", 2);
		append(image, (const uint8_t[32]){0}, 32);
	}

	for (unsigned i = 0; i < 3; i++) {
		const size_t start = image->size;
		append(image, (const uint8_t[128]){0}, 128);
		image->bytes[start + 24] = (uint8_t)(1 + i);
		append(image, "\x89", 1);
		identity(image, i);
		const size_t array = image->size;
		append(image, "\x80", 1);
		for (unsigned j = 0; j < 4; j++) {
			if (!(imports[i] & (1u << j))) continue;
			image->bytes[array]++;
			append(image, "\x83", 1);
			image->import_version = image->size + 5;
			image->import_hash = image->size + 10;
			pin(image, j);
		}
		append(image, "\x80\x80\x80\x80\x80\x80", 6);
		image->bytes[start + 16] = (uint8_t)(image->size - start - 128);
		append(image, (const uint8_t[64]){0}, 64);
	}
}

static void test_dependency_order(void) {
	struct image image;
	ipm_boot_set_t set;
	prepare(&image, (const unsigned[]){6, 4, 0});
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
	Assert(set.count == 3 && set.order[0] == 2 && set.order[1] == 1 && set.order[2] == 0);

	image.bytes[image.import_hash] ^= 1;
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
	Assert(set.count == 0);
	image.bytes[image.import_hash] ^= 1;
	image.bytes[image.import_version]++;
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
	Assert(set.count == 0);
}

static void test_no_partial_link(void) {
	const unsigned invalid[][3] = {
		{1, 0, 0}, /* self */
		{2, 1, 0}, /* cycle with an independent module */
		{2, 4, 1}, /* transitive cycle */
		{0, 0, 8}, /* missing provider */
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		struct image image;
		ipm_boot_set_t set;
		prepare(&image, invalid[i]);
		Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
		Assert(set.count == 0);
	}
}

static void test_type_owner(void) {
	struct image image;
	ipm_boot_set_t set;
	prepare(&image, (const unsigned[]){2, 4, 0});
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);

	/* ::a → ::b → ::c。::c の定義は ::a から直接参照できない。 */
	static const uint8_t table[] = "\x82\x66::c::T\x83\x04\x68::ea::U8\x02";
	const ipm_cbor_span_t name = {table + 2, 6};
	const ipm_cbor_span_t descriptor = {table + 8, sizeof(table) - 9};
	ipm_boot_module_t *provider = &set.modules[2];
	Assert(!ipm_boot_type_owner(&set, &set.modules[1], name, descriptor));
	provider->declarations = (ipm_cbor_span_t){table, sizeof(table) - 1};
	Assert(ipm_boot_type_owner(&set, &set.modules[1], name, descriptor) == provider);
	Assert(!ipm_boot_type_owner(&set, &set.modules[0], name, descriptor));

	uint8_t changed[sizeof(table) - 9];
	memcpy(changed, descriptor.data, sizeof(changed));
	changed[sizeof(changed) - 1] = 3;
	const ipm_cbor_span_t altered = {changed, sizeof(changed)};
	Assert(!ipm_boot_type_owner(&set, &set.modules[1], name, altered));
}

int main(void) {
	RunTest(test_dependency_order);
	RunTest(test_no_partial_link);
	RunTest(test_type_owner);
	return ipm_test_end();
}
