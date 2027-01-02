/* SPDX-License-Identifier: GPL-3.0-only */
#include "../src/linux_module.h"
#include "framework/test.h"

#include <stdio.h>
#include <string.h>

static const uint8_t kernel[32] = {8};
static const uint8_t list[56 + 2 * 72] = {
	'm','B','o','o','t','-','L','i','n','u','x','M','o','d','-','1',
	[16] = 5, [20] = 2, [24] = 8,
	[56] = 1, [88] = 2, [120] = 7,
	[128] = 3, [160] = 4, [192] = 9, [196] = 1,
};
static const ipm_linux_ticket_t base = {42, 1, 5, 0}, child = {42, 1, 5, 1};

static void reject_invalid_lists(void) {
	ipm_linux_modules_t table = {0};
	uint8_t data[sizeof(list)];
	Assert(!ipm_linux_bind(&table, 42, 6, kernel, list, sizeof(list)));
	Assert(!ipm_linux_bind(&table, 42, 5, kernel, list, sizeof(list) - 1));
	const size_t positions[] = {0, 20, 24, 120, 124, 128, 196};
	for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
		memcpy(data, list, sizeof(data));
		data[positions[i]] = positions[i] == 128 ? 1 : 255;
		if (positions[i] == 120) data[120] = 0;
		Assert(!ipm_linux_bind(&table, 42, 5, kernel, data, sizeof(data)));
		Assert(!table.epoch && !table.count);
	}
	Assert(ipm_linux_bind(&table, 42, 5, kernel, list, sizeof(list)));
	Assert(!ipm_linux_bind(&table, 43, 5, kernel, list, sizeof(list)));
}

static void check_signed_region(void) {
	uint8_t data[sizeof(list) + 8] = {0};
	memcpy(data, list, 56);
	data[15] = '2';
	memcpy(data + 64, list + 56, sizeof(list) - 56);

	ipm_linux_modules_t table = {0};
	Assert(!ipm_linux_bind(&table, 42, 5, kernel, data, 56));
	Assert(!ipm_linux_bind(&table, 42, 5, kernel, data, sizeof(data)));
	data[56] = 1;
	Assert(!ipm_linux_bind(&table, 42, 5, kernel, data, sizeof(data)));

	/* 末尾 16 ページだけが収まる。1 ページ分の超過も許可しない。 */
	memset(data + 56, 0xff, 8);
	data[56] = 0;
	data[57] = 0x10;
	data[62] = 0x0f;
	data[63] = 0;
	Assert(!ipm_linux_bind(&table, 42, 5, kernel, data, sizeof(data)));
	Assert(!table.epoch && !table.count);
	data[57] = 0;
	Assert(ipm_linux_bind(&table, 42, 5, kernel, data, sizeof(data)));
	Assert(table.images[0].guest_start == (UINT64_C(1) << 52) - 16 * 4096);
	Assert(table.images[1].guest_start == (UINT64_C(1) << 52) - 9 * 4096);

	ipm_linux_image_t image = table.images[0];
	image.guest_start = 0;
	Assert(!ipm_linux_prepare(&table, base, &image));
	Assert(ipm_linux_prepare(&table, base, &table.images[0]));
}

static void bind_boot_inventory(void) {
	uint8_t inventory[64 + 8 + sizeof(list)] = {
		[0] = 5, [8] = 1, [16] = 8, [49] = 0x10, [57] = 0x10, [58] = 1,
	};
	uint8_t *body = inventory + 64;
	memcpy(body, list, 56);
	body[15] = '2';
	body[57] = 0x10;
	memcpy(body + 64, list + 56, sizeof(list) - 56);

	ipm_linux_modules_t table = {0};
	const size_t positions[] = {0, 4, 16, 47, 49, 57, 64 + 15, 64 + 57, 64 + 64 + 64};
	for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
		inventory[positions[i]] ^= 1;
		Assert(!ipm_linux_bind_boot(&table, 42, inventory, sizeof(inventory)));
		Assert(!table.epoch && !table.count);
		inventory[positions[i]] ^= 1;
	}
	Assert(!ipm_linux_bind_boot(&table, 42, inventory, sizeof(inventory) - 1));
	Assert(!ipm_linux_bind_boot(&table, 42, inventory, 4097));
	Assert(ipm_linux_bind_boot(&table, 42, inventory, sizeof(inventory)));
	Assert(table.images[0].guest_start == 0x1000 && table.images[1].guest_start == 0x8000);
	Assert(!ipm_linux_bind_boot(&table, 43, inventory, sizeof(inventory)));
}

static void check_measurements(void) {
	ipm_linux_modules_t table = {0};
	Assert(ipm_linux_bind(&table, 42, 5, kernel, list, sizeof(list)));
	ipm_linux_image_t image = table.images[0];
	image.relocated[31] ^= 1;
	Assert(!ipm_linux_prepare(&table, base, &image));
	image = table.images[0];
	image.file[0] ^= 1;
	Assert(!ipm_linux_prepare(&table, base, &image));
	image = table.images[0];
	image.pages++;
	Assert(!ipm_linux_prepare(&table, base, &image));
	image = table.images[1];
	image.dependencies = 0;
	Assert(!ipm_linux_prepare(&table, child, &image));
	Assert(!ipm_linux_publish(&table, base));
	Assert(!table.active && !table.pending);
}

static void hold_dependencies_until_retirement(void) {
	ipm_linux_modules_t table = {0};
	Assert(ipm_linux_bind(&table, 42, 5, kernel, list, sizeof(list)));
	Assert(!ipm_linux_prepare(&table, child, &table.images[1]));
	Assert(ipm_linux_prepare(&table, base, &table.images[0]));
	Assert(!ipm_linux_prepare(&table, child, &table.images[1]));
	Assert(ipm_linux_publish(&table, base));
	Assert(ipm_linux_prepare(&table, child, &table.images[1]));
	Assert(!ipm_linux_stop(&table, base));
	Assert(ipm_linux_publish(&table, child));
	Assert(!ipm_linux_stop(&table, base));
	Assert(ipm_linux_stop(&table, child));
	for (unsigned mask = 0; mask < 7; ++mask) {
		Assert(!ipm_linux_retire(&table, child, mask & 1, mask & 2, mask & 4));
		Assert(!ipm_linux_stop(&table, base));
	}
	Assert(ipm_linux_retire(&table, child, true, true, true));
	Assert(!ipm_linux_prepare(&table, child, &table.images[1]));

	ipm_linux_ticket_t next = child;
	next.generation++;
	Assert(ipm_linux_prepare(&table, next, &table.images[1]));
	Assert(!ipm_linux_publish(&table, child));
	Assert(ipm_linux_publish(&table, next));
	Assert(!ipm_linux_stop(&table, child));
	Assert(ipm_linux_stop(&table, next));
	Assert(!ipm_linux_retire(&table, child, true, true, true));
	Assert(ipm_linux_retire(&table, next, true, true, true));
	Assert(ipm_linux_stop(&table, base));
	Assert(ipm_linux_retire(&table, base, true, true, true));
	Assert(!table.active && !table.pending && !table.stopping);
}

static void cancel_pending_load(void) {
	ipm_linux_modules_t table = {0};
	Assert(ipm_linux_bind(&table, 42, 5, kernel, list, sizeof(list)));
	Assert(ipm_linux_prepare(&table, base, &table.images[0]));
	ipm_linux_ticket_t wrong = base;
	wrong.owner++;
	Assert(!ipm_linux_publish(&table, wrong));
	wrong = base;
	wrong.epoch++;
	Assert(!ipm_linux_publish(&table, wrong));
	Assert(ipm_linux_stop(&table, base));
	Assert(!ipm_linux_publish(&table, base));
	Assert(ipm_linux_retire(&table, base, true, true, true));
	Assert(!ipm_linux_prepare(&table, base, &table.images[0]));
}

/* ホスト試験専用。署名検証後の本体と、凍結した候補の測定値を別々に受け取る。 */
static void verified_catalog(void) {
	uint8_t cycle[sizeof(list) + 8], body[sizeof(list) + 8];
	uint8_t digests[2][64];
	if (fread(cycle, 1, 16, stdin) != 16) {
		Assert(false);
		return;
	}
	const bool placed = !memcmp(cycle, "mBoot-LinuxMod-2", 16);
	const size_t length = placed ? sizeof(body) : sizeof(list);
	if (fread(cycle + 16, 1, length - 16, stdin) != length - 16 ||
	    fread(body, 1, length, stdin) != length || memcmp(cycle, body, 16) ||
	    fread(digests, 1, sizeof(digests), stdin) != sizeof(digests) ||
	    fgetc(stdin) != EOF || ferror(stdin)) {
		Assert(false);
		return;
	}

	ipm_linux_modules_t table = {0};
	Assert(!ipm_linux_bind(&table, base.epoch, base.owner, kernel, cycle, length));
	Assert(!table.epoch && !table.count);
	Assert(ipm_linux_bind(&table, base.epoch, base.owner, kernel, body, length));
	if (table.count != 2) return;

	ipm_linux_image_t images[2] = {
		{.pages = 1, .guest_start = placed ? 0x1000 : 0},
		{.pages = 2, .dependencies = 1, .guest_start = placed ? 0x2000 : 0},
	};
	for (size_t i = 0; i < 2; ++i) {
		memcpy(images[i].file, digests[i], 32);
		memcpy(images[i].relocated, digests[i] + 32, 32);
	}

	Assert(!ipm_linux_prepare(&table, child, &images[1]));
	Assert(ipm_linux_prepare(&table, base, &images[0]));
	Assert(ipm_linux_publish(&table, base));
	images[1].guest_start += 4096;
	Assert(!ipm_linux_prepare(&table, child, &images[1]));
	images[1].guest_start -= 4096;
	images[1].relocated[31] ^= 1;
	Assert(!ipm_linux_prepare(&table, child, &images[1]));
	images[1].relocated[31] ^= 1;
	Assert(ipm_linux_prepare(&table, child, &images[1]));
	Assert(ipm_linux_publish(&table, child));
	Assert(!ipm_linux_stop(&table, base));
	Assert(ipm_linux_stop(&table, child));
	Assert(ipm_linux_retire(&table, child, true, true, true));

	ipm_linux_ticket_t next = child;
	next.generation++;
	Assert(!ipm_linux_prepare(&table, child, &images[1]));
	Assert(ipm_linux_prepare(&table, next, &images[1]));
	Assert(!ipm_linux_publish(&table, child));
	Assert(ipm_linux_publish(&table, next));
	Assert(ipm_linux_stop(&table, next));
	Assert(ipm_linux_retire(&table, next, true, true, true));
	Assert(ipm_linux_stop(&table, base));
	Assert(ipm_linux_retire(&table, base, true, true, true));
	Assert(!table.active && !table.pending && !table.stopping);
}

int main(int argc, char **argv) {
	if (argc == 2 && !strcmp(argv[1], "--verified-catalog")) {
		RunTest(verified_catalog);
		return ipm_test_end();
	}
	if (argc != 1) return 2;

	RunTest(reject_invalid_lists);
	RunTest(check_signed_region);
	RunTest(bind_boot_inventory);
	RunTest(check_measurements);
	RunTest(hold_dependencies_until_retirement);
	RunTest(cancel_pending_load);
	return ipm_test_end();
}
