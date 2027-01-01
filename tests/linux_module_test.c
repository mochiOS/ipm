/* SPDX-License-Identifier: GPL-3.0-only */
#include "../src/linux_module.h"
#include "framework/test.h"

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

int main(void) {
	RunTest(reject_invalid_lists);
	RunTest(check_measurements);
	RunTest(hold_dependencies_until_retirement);
	RunTest(cancel_pending_load);
	return ipm_test_end();
}
