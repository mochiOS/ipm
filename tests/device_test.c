/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device.h"
#include "../src/pci_group.h"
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

static const ipm_device_lease_t *reissue(ipm_device_table_t *table, const ipm_device_contract_t *next,
					uint64_t after, uint64_t now) {
	const ipm_device_clearance_t proof = {
		.destination = *next, .after_retirement = after, .complete = true};
	return ipm_device_reissue(table, next, next, &proof, now);
}

static void test_retirement(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	next.group.generation++;
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(!ipm_device_stop(&table, next.group, 1));
	Assert(!ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(!ipm_device_retire(&table, disk.group, 2, IpmDeviceRetirementComplete));
	Assert(ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
	Assert(!ipm_device_issue(&table, &disk, &disk, 2));
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(reissue(&table, &next, 1, 2));
	Assert(!ipm_device_stop(&table, next.group, 1));
	Assert(ipm_device_stop(&table, next.group, 2));
}

static void reject_old_control(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence) {
	Assert(!ipm_device_stop(table, group, sequence));
	Assert(!ipm_device_retire(table, group, sequence, IpmDeviceRetirementComplete));
	Assert(!ipm_device_retire(table, group, sequence, IpmDmaStopped));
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
	Assert(ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(reissue(&table, &next, 1, 2));
	Assert(table.leases[0].sequence == 2);
	check_reissued_device(&table);

	Assert(ipm_device_stop(&table, next.group, 2));
	check_reissued_device(&table);
	Assert(ipm_device_quarantine(&table, next.group, 2));
	check_reissued_device(&table);
	Assert(!ipm_device_retire(&table, next.group, 2, IpmDeviceRetirementComplete));
	next.group.generation++;
	Assert(!ipm_device_issue(&table, &next, &next, 3));
}

static void test_repeated_retirement(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t active = disk;
	ipm_device_contract_t peer = disk;
	peer.group.id++;
	peer.driver.id++;
	peer.members = (ipm_device_set_t){{4}};

	Assert(ipm_device_issue(&table, &active, &active, 1));
	const ipm_device_lease_t *other = ipm_device_issue(&table, &peer, &peer, 1);
	Assert(other);
	const ipm_device_lease_t original = *other;

	for (uint64_t sequence = 1; sequence <= 32; ++sequence) {
		const ipm_resource_ref_t previous = active.group;
		Assert(ipm_device_stop(&table, previous, sequence));
		Assert(ipm_device_retire(&table, previous, sequence, IpmDeviceRetirementComplete));
		Assert(!reissue(&table, &active, sequence, 2));

		active.group.generation++;
		active.driver.generation++;
		Assert(!reissue(&table, &active, sequence - 1, 2));
		Assert(reissue(&table, &active, sequence, 2));
		reject_old_control(&table, previous, sequence);
		Assert(ipm_device_unchanged(&original, other));
	}
}

static void test_quarantine(void) {
	for (uint32_t confirmed = 0; confirmed <= IpmDeviceRetirementComplete + 1; ++confirmed) {
		if (confirmed == IpmDeviceRetirementComplete) continue;
		ipm_device_table_t table = {0};
		Assert(ipm_device_issue(&table, &disk, &disk, 1));
		Assert(ipm_device_stop(&table, disk.group, 1));
		Assert(!ipm_device_retire(&table, disk.group, 1, confirmed));
		Assert(!ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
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
	Assert(!ipm_device_retire(&table, lease->contract.group, lease->sequence, IpmDeviceRetirementComplete));
}

/* 全 16 ビットの識別番号から、機能 0 の 28 台だけが異なる停止単位を得る。 */
static void test_q35_groups(void) {
	unsigned accepted = 0;
	for (uint32_t id = 0; id <= UINT16_MAX; ++id) {
		const uint16_t group = ipm_q35_group((uint16_t)id);
		if (!group) continue;

		Assert(id == 0x18 + 8 * accepted);
		Assert(group == accepted + 1);
		accepted++;
	}
	Assert(accepted == 28);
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
	Assert(!ipm_device_retire(&table, batch.leases[1]->contract.group, 1, IpmDeviceRetirementComplete));
	Assert(batch.leases[1]->phase == IpmDeviceQuarantined && !table.retirement);
	Assert(batch.leases[0]->phase == IpmDeviceIssued);
}

static void test_clearance_binding(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	next.group.id++;
	next.driver.id++;
	next.access.dma_bytes = 4096;
	next.access.mmio_bytes = 8192;
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(!ipm_device_reissue(&table, &next, &next, NULL, 2));

	for (unsigned change = 0; change < 13; change++) {
		ipm_device_clearance_t proof = {.destination = next, .after_retirement = 1, .complete = true};
		switch (change) {
		case 0: proof.after_retirement--; break;
		case 1: proof.after_retirement++; break;
		case 2: proof.destination.driver.id++; break;
		case 3: proof.destination.driver.generation++; break;
		case 4: proof.destination.group.id++; break;
		case 5: proof.destination.group.generation++; break;
		case 6: proof.destination.profile.generation++; break;
		case 7: proof.destination.access.dma_bytes--; break;
		case 8: proof.destination.access.mmio_offset++; break;
		case 9: proof.destination.access.mmio_bytes--; break;
		case 10: proof.destination.members.words[3] = 0; break;
		case 11: proof.destination.members.words[0] |= 4; break;
		case 12: proof.destination.expires++; break;
		}
		Assert(!ipm_device_reissue(&table, &next, &next, &proof, 2));
		Assert(!table.occupied.words[0] && table.high_water == 1 && table.retirement == 1);
	}

	const ipm_device_lease_t *lease = reissue(&table, &next, 1, 2);
	Assert(lease && lease->cleared_after == 1);
	Assert(ipm_device_stop(&table, next.group, 1));
	Assert(ipm_device_retire(&table, next.group, 1, IpmDeviceRetirementComplete));
	next.group.generation++;
	Assert(!reissue(&table, &next, 1, 3));
	Assert(reissue(&table, &next, 2, 3));
}

static void test_incomplete_clearance(void) {
	ipm_device_table_t table = {0};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));

	ipm_device_contract_t next = disk;
	next.group.generation++;
	next.members = (ipm_device_set_t){{1}};
	ipm_device_clearance_t proof = {.destination = next, .after_retirement = 1};
	Assert(!ipm_device_reissue(&table, &next, &next, &proof, 2));
	Assert(table.invalidated.words[0] == 3 && table.invalidated.words[3] == disk.members.words[3]);
	Assert(!reissue(&table, &next, 1, 3));
}

static void test_retirement_exhaustion(void) {
	ipm_device_table_t table = {.retirement = UINT64_MAX};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(!ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
	Assert(table.retirement == UINT64_MAX && table.leases[0].phase == IpmDeviceQuarantined);
}

static void test_late_write_after_clear(void) {
	ipm_device_table_t table = {0};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));

	const ipm_device_set_t alias = {{0, 0, 0, UINT64_C(1) << 63}};
	ipm_device_invalidate(&table, &alias);
	ipm_device_contract_t next = disk;
	next.group.generation++;
	next.driver.id++;
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	next.group.id++;
	Assert(!reissue(&table, &next, 1, 2));
	next.members = alias;
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(!reissue(&table, &next, 1, 2));
}

static void test_regrouped_clearance(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));

	next.group.generation++;
	next.members = (ipm_device_set_t){{6}};
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(reissue(&table, &next, 1, 2));
	Assert(ipm_device_stop(&table, next.group, 2));
	Assert(ipm_device_retire(&table, next.group, 2, IpmDeviceRetirementComplete));

	next.group.generation++;
	next.members.words[0] = 4;
	Assert(reissue(&table, &next, 2, 3));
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
	Assert(!ipm_device_retire(&table, disk.group, 1, IpmDeviceRetirementComplete));
	Assert(table.leases[0].phase == IpmDeviceQuarantined);
	Assert(table.occupied.words[0] == 7);

	ipm_device_invalidate(&table, NULL);
	Assert(table.leases[1].phase == IpmDeviceStopping);
	Assert(!ipm_device_retire(&table, other.group, 1, IpmDeviceRetirementComplete));
	Assert(table.leases[1].phase == IpmDeviceQuarantined);
}

static void clear_pair(ipm_device_table_t *table, uint64_t id, uint64_t members) {
	ipm_device_contract_t pair = disk;
	pair.group.id = id;
	pair.members = (ipm_device_set_t){{members}};
	Assert(ipm_device_issue(table, &pair, &pair, 1));
	Assert(ipm_device_stop(table, pair.group, 1));
	Assert(ipm_device_retire(table, pair.group, 1, IpmDeviceRetirementComplete));
}

static void test_clearance_follows_members(void) {
	ipm_device_table_t table = {0};
	enum { A = 1, B = 2, C = 4, D = 8 };
	clear_pair(&table, 1, A | B);
	clear_pair(&table, 2, C | D);

	/* 別の範囲の返却では古くならない。結合した範囲では一番新しい返却を要求する。 */
	ipm_device_contract_t next = disk;
	next.group.id = 3;
	next.members = (ipm_device_set_t){{A | C}};
	Assert(!reissue(&table, &next, 1, 2));
	Assert(reissue(&table, &next, 2, 2));
	Assert(ipm_device_stop(&table, next.group, 1));
	Assert(ipm_device_retire(&table, next.group, 1, IpmDeviceRetirementComplete));

	next.group.generation++;
	next.members.words[0] = A | B;
	Assert(!reissue(&table, &next, 1, 3));
	next.members.words[0] = B;
	Assert(reissue(&table, &next, 1, 3));
}

static void test_invalidation_crosses_current_and_retired_groups(void) {
	/* 消去済みの B-C、D-E を稼働中の A-B、C-D がつなぐ。F は独立。 */
	enum { A = 1, B = 2, C = 4, D = 8, E = 16, F = 32 };
	const uint64_t affected = A | B | C | D | E;
	for (unsigned order = 0; order < 2; order++) {
		ipm_device_table_t table = {0};
		clear_pair(&table, 1, B | C);
		clear_pair(&table, 2, D | E);

		ipm_device_contract_t first = disk, second = disk, separate = disk;
		first.group = (ipm_resource_ref_t){1 + order, 2};
		first.members = (ipm_device_set_t){{A | B}};
		second.group = (ipm_resource_ref_t){2 - order, 2};
		second.driver.id++;
		second.members = (ipm_device_set_t){{C | D}};
		separate.group.id = 3;
		separate.driver.id += 2;
		separate.members = (ipm_device_set_t){{F}};
		Assert(reissue(&table, &first, 1, 2));
		Assert(reissue(&table, &second, 2, 2));
		Assert(ipm_device_issue(&table, &separate, &separate, 2));
		if (order) Assert(ipm_device_stop(&table, first.group, 2));

		const ipm_device_set_t delayed = {{A}};
		ipm_device_invalidate(&table, &delayed);
		Assert(table.invalidated.words[0] == affected);
		Assert(table.leases[0].phase == IpmDeviceStopping);
		Assert(table.leases[1].phase == IpmDeviceStopping);
		Assert(table.leases[2].phase == IpmDeviceIssued);

		/* 停止完了前でも E は再割当不可。旧世代の完了は現世代を解放しない。 */
		ipm_device_contract_t next = disk;
		next.group.id = 4;
		next.driver.id += 3;
		next.members = (ipm_device_set_t){{E}};
		Assert(!ipm_device_issue(&table, &next, &next, 3));
		Assert(!reissue(&table, &next, 2, 3));
		reject_old_control(&table, disk.group, 1);
		Assert(!ipm_device_retire(&table, first.group, 2, IpmDeviceRetirementComplete));
		Assert(!ipm_device_retire(&table, second.group, 2, IpmDeviceRetirementComplete));
		Assert(table.occupied.words[0] == (A | B | C | D | F) && table.invalidated.words[0] == affected);
		Assert(table.leases[2].phase == IpmDeviceIssued);
	}
}

static void test_group_links_only_after_acceptance(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t first = disk, next = disk;
	first.members = (ipm_device_set_t){{1, 1}};
	Assert(ipm_device_issue(&table, &first, &first, 1));

	/* 同じ利用者への重複発行を拒否した場合、候補の機能同士を結び付けない。 */
	next.group.id = 2;
	next.members = (ipm_device_set_t){{0, 0, 1, 1}};
	Assert(!ipm_device_issue(&table, &next, &next, 1));
	const ipm_device_set_t affected = {{0, 1, 1, 0}};
	ipm_device_invalidate(&table, &affected);
	Assert(table.invalidated.words[0] == 1 && table.invalidated.words[1] == 1);
	Assert(table.invalidated.words[2] == 1 && !table.invalidated.words[3]);
	Assert(table.leases[0].phase == IpmDeviceStopping);
	next.driver.id++;
	next.members.words[2] = 0;
	Assert(ipm_device_issue(&table, &next, &next, 2));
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

static void test_pci_members(void) {
	const uint16_t expected[] = {0x28, 0x202, 0x208};
	ipm_pci_member_t observed[] = {{0x208, 7, 255, true}, {0x28, 7, 0, true}, {0x202, 7, 1, true}};
	ipm_device_set_t members = {0};
	Assert(ipm_pci_members(&members, 7, expected, 3, observed, 3));
	Assert(!memcmp(&members, &disk.members, sizeof(members)));
	const ipm_pci_member_t first = observed[0];
	observed[0] = observed[2];
	observed[2] = first;
	Assert(ipm_pci_members(&members, 7, expected, 3, observed, 3));
	Assert(!memcmp(&members, &disk.members, sizeof(members)));

	Assert(!ipm_pci_members(&members, 7, expected, 2, observed, 3));
	Assert(!ipm_pci_members(&members, 7, expected, 3, observed, 2));
	observed[2].aliases_resolved = false;
	Assert(!ipm_pci_members(&members, 7, expected, 3, observed, 3));
	observed[2] = first;
	observed[2].reset_group = 8;
	Assert(!ipm_pci_members(&members, 7, expected, 3, observed, 3));
	observed[2] = first;
	observed[2].index = observed[1].index;
	Assert(!ipm_pci_members(&members, 7, expected, 3, observed, 3));
	observed[2] = first;
	observed[2].requester = observed[0].requester;
	Assert(!ipm_pci_members(&members, 7, expected, 3, observed, 3));
	Assert(!memcmp(&members, &disk.members, sizeof(members)));
}

int main(void) {
	RunTest(test_pci_members);
	RunTest(test_clearance_binding);
	RunTest(test_incomplete_clearance);
	RunTest(test_retirement_exhaustion);
	RunTest(test_late_write_after_clear);
	RunTest(test_regrouped_clearance);
	RunTest(test_clearance_follows_members);
	RunTest(test_invalidation_crosses_current_and_retired_groups);
	RunTest(test_group_links_only_after_acceptance);
	RunTest(test_late_write_during_use);
	RunTest(test_failed_inventory_preserves_invalidation);
	RunTest(test_isolated_pair);
	RunTest(test_q35_groups);
	RunTest(test_isolated_inventory);
	RunTest(test_mediated_inventory);
	RunTest(test_exact_contract);
	RunTest(test_exclusive_owner);
	RunTest(test_retirement);
	RunTest(test_reissued_device);
	RunTest(test_repeated_retirement);
	RunTest(test_quarantine);
	return ipm_test_end();
}
