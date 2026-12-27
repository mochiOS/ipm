/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/boot_link.h"
#include "framework/test.h"

#include <string.h>

/* 認証後のリンク処理だけを試す入力。署名付きの起動イメージは VM 試験で扱う。 */
struct image {
	uint8_t bytes[128 * 1024];
	size_t size;
	size_t import_list;
	size_t import_entry;
	size_t import_version;
	size_t import_hash;
};

static void append(struct image *image, const void *data, size_t size) {
	Assert(size <= sizeof(image->bytes) - image->size);
	if (size > sizeof(image->bytes) - image->size) return;
	memcpy(image->bytes + image->size, data, size);
	image->size += size;
}

static void identity(struct image *image, unsigned id) {
	if (id >= 3) {
		const uint8_t suffix[] = {
			0x65, ':', ':', 'm', (uint8_t)('0' + id / 10), (uint8_t)('0' + id % 10), 0x83, 1, 0, 0};
		append(image, suffix, sizeof(suffix));
		return;
	}
	const uint8_t fields[] = {0x63, ':', ':', (uint8_t)('a' + id), 0x83, 1, 0, 0};
	append(image, fields, sizeof(fields));
}

static void pin(struct image *image, unsigned id) {
	const uint8_t hash[34] = {0x58, 32, (uint8_t)(1 + id)};
	identity(image, id);
	append(image, hash, sizeof(hash));
}

static void array_header(struct image *image, unsigned count) {
	const uint8_t header[] = {(uint8_t)(count < 24 ? 0x80 + count : 0x98), (uint8_t)count};
	append(image, header, count < 24 ? 1 : 2);
}

static void build(struct image *image, const uint64_t *imports, unsigned count) {
	image->size = 0;
	array_header(image, count);
	for (unsigned i = 0; i < count; i++) {
		append(image, "\x84", 1);
		pin(image, i);
		append(image, "\x58\x20", 2);
		append(image, (const uint8_t[32]){0}, 32);
	}

	for (unsigned i = 0; i < count; i++) {
		const size_t start = image->size;
		append(image, (const uint8_t[128]){0}, 128);
		image->bytes[start + 24] = (uint8_t)(1 + i);
		append(image, "\x89", 1);
		identity(image, i);
		if (imports[i]) image->import_list = image->size;
		array_header(image, (unsigned)__builtin_popcountll(imports[i]));
		for (unsigned j = 0; j < MaxBootModules; j++) {
			if (!(imports[i] & (UINT64_C(1) << j))) continue;
			image->import_entry = image->size;
			append(image, "\x83", 1);
			pin(image, j);
			image->import_hash = image->size - 32;
			image->import_version = image->import_hash - 2 - 3;
		}
		append(image, "\x80\x80\x80\x80\x80\x80", 6);
		const uint64_t length = image->size - start - 128;
		for (unsigned j = 0; j < 8; j++)
			image->bytes[start + 16 + j] = (uint8_t)(length >> (8 * j));
		append(image, (const uint8_t[64]){0}, 64);
	}
}

static void prepare(struct image *image, const unsigned imports[3]) {
	build(image, (const uint64_t[]){imports[0], imports[1], imports[2]}, 3);
}

/* 依存先を特定できない形式エラーと、正しく書かれた依存先の不一致を区別する。 */
static void test_import_format(void) {
	struct image image;
	ipm_boot_set_t set;
	prepare(&image, (const unsigned[]){2, 4, 0});
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);

	const size_t fields[] = {image.import_list, image.import_entry, image.import_version,
				 image.import_hash - 1};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		uint8_t *field = &image.bytes[fields[i]];
		const uint8_t original = *field;
		*field = 0xff;
		Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootFormat);
		Assert(set.count == 0);
		*field = original;
	}
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
}

static void test_dependency_order(void) {
	struct image image;
	ipm_boot_set_t set;
	prepare(&image, (const unsigned[]){6, 4, 0});
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
	Assert(set.count == 3 && set.order[0] == 2 && set.order[1] == 1 && set.order[2] == 0);

	for (size_t i = 0; i < 32; i++) {
		image.bytes[image.import_hash + i] ^= 1;
		Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
		Assert(set.count == 0);
		image.bytes[image.import_hash + i] ^= 1;
	}
	image.bytes[image.import_version]++;
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
	Assert(set.count == 0);
}

/* 実装の探索順に依存せず、3件の並べ方を全通り調べる。 */
static bool valid_order(const unsigned imports[3], const uint8_t order[3]) {
	unsigned ready = 0;
	for (size_t i = 0; i < 3; i++) {
		const unsigned id = order[i];
		if (id >= 3 || (ready & (1u << id)) || (imports[id] & ~ready)) return false;
		ready |= 1u << id;
	}
	return true;
}

/* 依存先の登録を待つ従来の走査順とも比較する。循環のない場合だけ呼び出す。 */
static bool same_order(const unsigned imports[3], const uint8_t order[3]) {
	unsigned linked = 0, end = 0;
	for (unsigned pass = 0; pass < 3; pass++) {
		for (unsigned i = 0; i < 3; i++) {
			if ((linked & (1u << i)) || (imports[i] & ~linked)) continue;
			if (order[end++] != i) return false;
			linked |= 1u << i;
		}
	}
	return end == 3;
}

static void test_all_dependency_graphs(void) {
	static const uint8_t orders[][3] = {
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}
	};
	struct image image;
	ipm_boot_set_t set;
	unsigned accepted = 0;
	for (unsigned graph = 0; graph < 512; graph++) {
		const unsigned imports[] = {graph & 7, (graph >> 3) & 7, graph >> 6};
		bool possible = false;
		for (size_t i = 0; i < sizeof(orders) / sizeof(orders[0]); i++)
			possible |= valid_order(imports, orders[i]);

		prepare(&image, imports);
		const ipm_boot_result_t result = ipm_link_boot_modules(image.bytes, image.size, &set);
		if (!possible) {
			Assert(result == IpmBootDependency && !set.count);
			continue;
		}
		Assert(result == IpmBootOk && set.count == 3 && valid_order(imports, set.order));
		for (size_t i = 0; i < 3; i++) Assert(set.modules[i].imports == imports[i]);
		Assert(same_order(imports, set.order));
		accepted++;
	}
	Assert(accepted == 25);
}

/* 最大件数の逆順の鎖と、末尾が先頭に戻る循環を同じ領域で検査する。 */
static void test_full_chain(void) {
	struct image image;
	ipm_boot_set_t set;
	uint64_t imports[MaxBootModules] = {0};
	for (size_t i = 1; i < MaxBootModules; i++) imports[i - 1] = UINT64_C(1) << i;

	build(&image, imports, MaxBootModules);
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
	Assert(set.count == MaxBootModules);
	for (size_t i = 0; i < set.count; i++)
		Assert(set.order[i] == MaxBootModules - i - 1);

	imports[MaxBootModules - 1] = 1;
	build(&image, imports, MaxBootModules);
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
	Assert(!set.count);
}

/* 各モジュールが後続のすべてに依存する場合、全2016辺を一度ずつ解決する。 */
static void test_dense_dependencies(void) {
	struct image image;
	ipm_boot_set_t set;
	uint64_t imports[MaxBootModules] = {0};
	for (size_t i = 1; i < MaxBootModules; i++) imports[i - 1] = UINT64_MAX << i;

	build(&image, imports, MaxBootModules);
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
	Assert(set.count == MaxBootModules);
	for (size_t i = 0; i < set.count; i++) {
		Assert(set.order[i] == MaxBootModules - i - 1);
		Assert(set.modules[i].imports == imports[i]);
	}

	/* 後半が解決しても、先頭の2件が循環すれば登録しない。 */
	imports[1] |= 1;
	build(&image, imports, MaxBootModules);
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootDependency);
	Assert(!set.count);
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

/* 一覧と本体に同じ名前を記録し、名前自体の妥当性を調べる。 */
static void single_module(struct image *image, const char *name) {
	const size_t len = strlen(name);
	const uint8_t text[] = {(uint8_t)(len < 24 ? 0x60 + len : 0x78), (uint8_t)len};
	const uint8_t hash[34] = {0x58, 32, 1};

	image->size = 0;
	append(image, "\x81\x84", 2);
	append(image, text, len < 24 ? 1 : 2);
	append(image, name, len);
	append(image, "\x83\x01\x00\x00", 4);
	const size_t identity_size = image->size - 2;
	append(image, hash, sizeof(hash));
	append(image, hash, sizeof(hash));

	const size_t start = image->size;
	append(image, (const uint8_t[128]){0}, 128);
	image->bytes[start + 24] = 1;
	append(image, "\x89", 1);
	append(image, image->bytes + 2, identity_size);
	append(image, "\x80\x80\x80\x80\x80\x80\x80", 7);
	const size_t length = image->size - start - 128;
	image->bytes[start + 16] = (uint8_t)length;
	image->bytes[start + 17] = (uint8_t)(length >> 8);
	append(image, (const uint8_t[64]){0}, 64);
}

static void test_module_names(void) {
	struct image image;
	ipm_boot_set_t set;
	const char *invalid[] = {"abc", "::0", "::a::", "::a:b", "::a::::b", "::a::0b",
				 "::a-b", "::ea", "::ea::core", "::é"};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		single_module(&image, invalid[i]);
		Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootFormat);
		Assert(set.count == 0);
	}

	single_module(&image, "::east::_M2");
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
	char longest[256] = "::";
	memset(longest + 2, 'a', 253);
	single_module(&image, longest);
	Assert(ipm_link_boot_modules(image.bytes, image.size, &set) == IpmBootOk);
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

/* 一覧の長さだけで判定できる上限超過と、項目が欠けた入力を区別する。 */
static void test_catalog_limit(void) {
	ipm_boot_set_t set = {.count = 1};
	const uint8_t excess[] = {0x98, MaxBootModules + 1};
	const uint8_t truncated[] = {0x98, MaxBootModules};

	Assert(ipm_link_boot_modules(excess, sizeof(excess), &set) == IpmBootLimit);
	Assert(!set.count);
	Assert(ipm_link_boot_modules(truncated, sizeof(truncated), &set) == IpmBootFormat);
	Assert(!set.count);
}

int main(void) {
	RunTest(test_catalog_limit);
	RunTest(test_module_names);
	RunTest(test_import_format);
	RunTest(test_dependency_order);
	RunTest(test_all_dependency_graphs);
	RunTest(test_full_chain);
	RunTest(test_dense_dependencies);
	RunTest(test_no_partial_link);
	RunTest(test_type_owner);
	return ipm_test_end();
}
