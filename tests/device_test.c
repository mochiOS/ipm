/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device.h"
#include "framework/test.h"
#include <string.h>

static const ipm_device_contract_t disk = {
	.group = {1, 1},
	.driver = {5, 1},
	.profile = {9, 1},
	.members = {{3, 0, 0, UINT64_C(1) << 63}},
	.expires = 100,
};

static void test_exact_contract(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t observed = disk;
	observed.members.words[3] = 0;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	observed = disk;
	observed.members.words[0] |= 4;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	observed = disk;
	observed.driver.generation++;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	observed = disk;
	observed.profile.id++;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	Assert(!ipm_device_issue(&table, &disk, &disk, 100));
	observed = disk;
	observed.members = (ipm_device_set_t){0};
	Assert(!ipm_device_issue(&table, &observed, &observed, 1));
	Assert(ipm_device_issue(&table, &disk, &disk, 99));
}

static void test_exclusive_owner(void) {
	ipm_device_table_t table = {0};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(!ipm_device_issue(&table, &disk, &disk, 1));

	ipm_device_contract_t next = disk;
	next.group.id++;
	next.driver.id++;
	next.members.words[0] = 4;
	Assert(!ipm_device_issue(&table, &next, &next, 1));
	next.members.words[3] = 0;
	next.driver.id = disk.driver.id;
	Assert(!ipm_device_issue(&table, &next, &next, 1));
	next.driver.id++;
	Assert(ipm_device_issue(&table, &next, &next, 1));
}

static void test_retirement(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	next.group.generation++;
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(!ipm_device_stop(&table, next.group, 1));
	Assert(!ipm_device_retire(&table, disk.group, 1, true, true, true));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(!ipm_device_retire(&table, disk.group, 2, true, true, true));
	Assert(ipm_device_retire(&table, disk.group, 1, true, true, true));
	Assert(!ipm_device_issue(&table, &disk, &disk, 2));
	Assert(ipm_device_issue(&table, &next, &next, 2));
	Assert(!ipm_device_stop(&table, next.group, 1));
	Assert(ipm_device_stop(&table, next.group, 2));
}

static void reject_old_control(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence) {
	Assert(!ipm_device_stop(table, group, sequence));
	Assert(!ipm_device_retire(table, group, sequence, true, true, true));
	Assert(!ipm_device_retire(table, group, sequence, true, false, false));
	Assert(!ipm_device_quarantine(table, group, sequence));
}

static void check_reissued_device(ipm_device_table_t *table) {
	const ipm_device_lease_t current = table->leases[0];
	ipm_device_table_t before;
	memcpy(&before, table, sizeof(before));

	/* 旧通知の片方だけを新しい値にしても、占有・消去・隔離記録を変更できない。 */
	reject_old_control(table, disk.group, 1);
	reject_old_control(table, current.contract.group, 1);
	reject_old_control(table, disk.group, current.sequence);
	Assert(!memcmp(&before, table, sizeof(before)));
}

static void test_reissued_device(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	next.group.generation += 3;
	next.driver.generation++;

	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, true, true, true));
	Assert(ipm_device_issue(&table, &next, &next, 2));
	Assert(table.leases[0].sequence == 2);
	check_reissued_device(&table);

	Assert(ipm_device_stop(&table, next.group, 2));
	check_reissued_device(&table);
	Assert(ipm_device_quarantine(&table, next.group, 2));
	check_reissued_device(&table);
	Assert(!ipm_device_retire(&table, next.group, 2, true, true, true));
	next.group.generation++;
	Assert(!ipm_device_issue(&table, &next, &next, 3));
}

static void test_quarantine(void) {
	for (unsigned missing = 0; missing < 3; ++missing) {
		ipm_device_table_t table = {0};
		Assert(ipm_device_issue(&table, &disk, &disk, 1));
		Assert(ipm_device_stop(&table, disk.group, 1));
		Assert(!ipm_device_retire(&table, disk.group, 1,
					  missing != 0, missing != 1, missing != 2));
		Assert(!ipm_device_retire(&table, disk.group, 1, true, true, true));
		Assert(table.leases[0].phase == IpmDeviceQuarantined);
		ipm_device_contract_t next = disk;
		next.group.id++;
		next.driver.id++;
		Assert(!ipm_device_issue(&table, &next, &next, 2));
	}
}

static void test_mediated_inventory(void) {
	ipm_device_table_t table = {0};
	uint8_t frame[24] = {1, 1, 255, 1, 24, 0, 0xf4, 0x1a, 0x42, 0x10, 0, 0,
			     2, 0, 0, 0, 1};
	Assert(!ipm_device_bind_block(&table, frame, sizeof(frame) - 1));
	for (size_t i = 0; i < sizeof(frame); ++i) {
		if (i == 2) continue;
		frame[i] ^= 1;
		Assert(!ipm_device_bind_block(&table, frame, sizeof(frame)));
		frame[i] ^= 1;
	}

	const ipm_device_lease_t *lease = ipm_device_bind_block(&table, frame, sizeof(frame));
	Assert(lease && lease->contract.members.words[3] == (UINT64_C(1) << 63));
	Assert(!ipm_device_bind_block(&table, frame, sizeof(frame)));
	Assert(!ipm_device_quarantine(&table, lease->contract.group, lease->sequence));
	Assert(ipm_device_stop(&table, lease->contract.group, lease->sequence));
	Assert(ipm_device_quarantine(&table, lease->contract.group, lease->sequence));
	Assert(lease->phase == IpmDeviceQuarantined);
	Assert(!ipm_device_retire(&table, lease->contract.group, lease->sequence, true, true, true));
}

static void test_isolated_inventory(void) {
	ipm_device_table_t table = {0};
	uint8_t frame[48] = {
		3, 2, 64, 1, 24, 0, 0x36, 0x1b, 16, 0, 0x10, 0x27,
		[12] = 5, [16] = 1, [27] = 0x20, [33] = 0x20,
		[41] = 2, [42] = 3, [43] = 1,
	};
	Assert(!ipm_device_bind_nvme(&table, frame, 24));
	Assert(!ipm_device_bind_nvme(&table, frame, sizeof(frame) - 1));
	Assert(!ipm_device_bind_block(&table, frame, sizeof(frame)));
	for (size_t i = 0; i < sizeof(frame); ++i) {
		if (i == 2) continue;
		frame[i] ^= 1;
		Assert(!ipm_device_bind_nvme(&table, frame, sizeof(frame)));
		frame[i] ^= 1;
	}

	frame[4] = 0x10;
	Assert(!ipm_device_bind_nvme(&table, frame, sizeof(frame)));
	frame[4] = 0xf8;
	Assert(!ipm_device_bind_nvme(&table, frame, sizeof(frame)));
	frame[4] = 0x28;
	const ipm_device_lease_t *moved = ipm_device_bind_nvme(&table, frame, sizeof(frame));
	Assert(moved && moved->contract.group.id == 3);
	frame[4] = 0x18;
	Assert(!ipm_device_bind_nvme(&table, frame, sizeof(frame)));
	Assert(!ipm_device_stop(&table, (ipm_resource_ref_t){1, 1}, moved->sequence));

	table = (ipm_device_table_t){0};
	const ipm_device_lease_t *lease = ipm_device_bind_nvme(&table, frame, sizeof(frame));
	Assert(lease && lease->contract.members.words[1] == 1);
	Assert(lease->contract.expires == 10000);
	Assert(lease->contract.access.dma_bytes == 512 * 1024 * 1024);
	Assert(lease->contract.access.mmio_bytes == 8192);
	Assert(lease->contract.access.interrupts == 2);
	Assert(lease->contract.driver.id == 5 && lease->contract.profile.id == 2);
	Assert(!ipm_device_stop(&table, lease->contract.group, lease->sequence + 1));
	Assert(ipm_device_stop(&table, lease->contract.group, lease->sequence));
	Assert(ipm_device_quarantine(&table, lease->contract.group, lease->sequence));
	Assert(lease->phase == IpmDeviceQuarantined);
	Assert(!ipm_device_quarantine(&table, lease->contract.group, lease->sequence));
	Assert(!ipm_device_bind_nvme(&table, frame, sizeof(frame)));
}

static void test_isolated_pair(void) {
	ipm_device_table_t table = {0};
	ipm_nvme_batch_t batch = {0};
	uint8_t frames[2][IpmNvmeFrame] = {
		{3, 2, 2, 1, 24, 0, 0x36, 0x1b, 16, 0, 0x10, 0x27,
		 [12] = 5, [16] = 1, [27] = 0x20, [33] = 0x20, [41] = 2, [42] = 3, [43] = 1},
		{3, 2, 3, 1, 40, 0, 0x36, 0x1b, 16, 0, 0x10, 0x27,
		 [12] = 6, [16] = 1, [27] = 0x20, [33] = 0x20, [41] = 2, [42] = 3, [43] = 1},
	};
	const uint8_t *data = (const uint8_t *)frames;
	Assert(!ipm_device_bind_inventory(&table, &batch, data, sizeof(frames) - 1));
	for (size_t i = 0; i < IpmNvmeFrame; ++i) {
		if (frames[0][i] == frames[1][i]) continue;
		uint8_t saved = frames[1][i];
		frames[1][i] = frames[0][i];
		Assert(!ipm_device_bind_inventory(&table, &batch, data, sizeof(frames)));
		Assert(!batch.count && !table.high_water && !table.occupied.words[0]);
		frames[1][i] = saved;
	}

	Assert(ipm_device_bind_inventory(&table, &batch, data, sizeof(frames)));
	Assert(batch.count == 2 && batch.leases[1]->contract.driver.id == 6);
	Assert(!ipm_device_bind_inventory(&table, &batch, data, sizeof(frames)));
	Assert(ipm_device_stop(&table, batch.leases[1]->contract.group, 1));
	Assert(batch.leases[0]->phase == IpmDeviceIssued);
}

static void test_late_write_after_clear(void) {
	ipm_device_table_t table = {0};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, true, true, true));

	const ipm_device_set_t alias = {{0, 0, 0, UINT64_C(1) << 63}};
	ipm_device_invalidate(&table, &alias);
	ipm_device_contract_t next = disk;
	next.group.generation++;
	next.driver.id++;
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	next.group.id++;
	next.members = alias;
	Assert(!ipm_device_issue(&table, &next, &next, 2));
}

static void test_regrouped_clearance(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, true, true, true));

	next.group.generation++;
	next.members = (ipm_device_set_t){{6}};
	Assert(ipm_device_issue(&table, &next, &next, 2));
	Assert(ipm_device_stop(&table, next.group, 2));
	Assert(ipm_device_retire(&table, next.group, 2, true, true, true));

	next.group.generation++;
	next.members.words[0] = 4;
	Assert(ipm_device_issue(&table, &next, &next, 3));
	const ipm_device_set_t alias = {{0, 0, 0, UINT64_C(1) << 63}};
	ipm_device_invalidate(&table, &alias);
	Assert(table.invalidated.words[0] == 7);
	Assert(table.leases[0].phase == IpmDeviceStopping);
	Assert(!ipm_device_stop(&table, next.group, 2));
	Assert(ipm_device_stop(&table, next.group, 3));
	Assert(ipm_device_quarantine(&table, next.group, 3));
	Assert(!ipm_device_stop(&table, next.group, 3));

	next.driver.id++;
	next.group.id++;
	next.members.words[0] = 1;
	Assert(!ipm_device_issue(&table, &next, &next, 4));
	next.members.words[0] = 8;
	Assert(ipm_device_issue(&table, &next, &next, 4));
}

static void test_late_write_during_use(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t other = disk;
	other.driver.id++;
	other.group.id++;
	other.members = (ipm_device_set_t){{4}};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_issue(&table, &other, &other, 1));

	const ipm_device_set_t affected = {{1}};
	ipm_device_invalidate(&table, &affected);
	ipm_device_invalidate(&table, &affected);
	Assert(table.leases[0].phase == IpmDeviceStopping);
	Assert(table.leases[1].phase == IpmDeviceIssued);
	Assert(!ipm_device_retire(&table, disk.group, 1, true, true, true));
	Assert(table.leases[0].phase == IpmDeviceQuarantined);
	Assert(table.occupied.words[0] == 7);

	ipm_device_invalidate(&table, NULL);
	Assert(table.leases[1].phase == IpmDeviceStopping);
	Assert(!ipm_device_retire(&table, other.group, 1, true, true, true));
	Assert(table.leases[1].phase == IpmDeviceQuarantined);
}

static void test_failed_inventory_preserves_invalidation(void) {
	ipm_device_table_t table = {0};
	ipm_nvme_batch_t batch = {0};
	const ipm_device_set_t unknown = {0};
	const uint8_t invalid[IpmNvmeFrame] = {0};

	ipm_device_invalidate(&table, &unknown);
	Assert(!ipm_device_bind_inventory(&table, &batch, invalid, sizeof(invalid)));
	Assert(!ipm_device_issue(&table, &disk, &disk, 1));
}

int main(void) {
	RunTest(test_late_write_after_clear);
	RunTest(test_regrouped_clearance);
	RunTest(test_late_write_during_use);
	RunTest(test_failed_inventory_preserves_invalidation);
	RunTest(test_isolated_pair);
	RunTest(test_isolated_inventory);
	RunTest(test_mediated_inventory);
	RunTest(test_exact_contract);
	RunTest(test_exclusive_owner);
	RunTest(test_retirement);
	RunTest(test_reissued_device);
	RunTest(test_quarantine);
	return ipm_test_end();
}
