/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_DATA_RESERVATION_H
#define IPM_TEST_DATA_RESERVATION_H

#include "../src/data_volume.h"

static const ipm_device_contract_t data_contract = {
	.group = {1, 1}, .driver = {2, 1}, .profile = {IpmDataProfile, 1},
	.members = {{1}}, .expires = UINT64_MAX,
};

static ipm_data_policy_t raw_policy(ipm_storage_registry_t *files) {
	return (ipm_data_policy_t){
		.client = {1, 1}, .adapter = {2, 1}, .group = {1, 1}, .boot_epoch = 42,
		.sectors = IpmDataSectors, .rights = IpmDataRead | IpmDataWrite | IpmDataFlush,
		.space = {1, 1}, .files = files,
	};
}

static void reject_raw(ipm_data_volume_t *disk, uint64_t lba, uint32_t sectors) {
	const uint64_t serial = disk->issued + 1;
	ipm_data_request_t request = {serial, lba, sectors, IpmDataRead};
	Assert(!ipm_data_issue(disk, disk->policy.client, request, 0));
	request.operation = IpmDataWrite;
	Assert(!ipm_data_issue(disk, disk->policy.client, request, 0));
	Assert(disk->issued == serial - 1 && !disk->pending.serial && !disk->stopped);
}

/* Data の通信では拒否した要求の通信番号だけを消費し、媒体の発行番号は残す。 */
static void reserved_frames(void) {
	struct fixture file;
	prepare(&file, 11, 3);
	register_file(&file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	const ipm_data_policy_t policy = raw_policy(&file.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, lease, 0));

	uint8_t frame[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [16] = 1, [24] = 19, [32] = 2, [36] = 2, [40] = 42, [48] = 1,
	};
	Assert(!ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(disk.exchange == 1 && !disk.issued && !disk.unflushed.groups);
	frame[36] = IpmDataRead;
	frame[48] = 2;
	Assert(!ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(disk.exchange == 2 && !disk.issued && !disk.pending.serial);

	frame[24] = 18;
	frame[48] = 3;
	Assert(ipm_data_dispatch(&disk, frame, sizeof(frame)));
	frame[1] = frame[4] = 2;
	frame[2] = 1;
	frame[48] = 4;
	Assert(ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(!disk.pending.serial && disk.issued == 1 && disk.exchange == 4);
}

static void reserved_partition_aliases(void) {
	struct fixture first, last;
	prepare(&first, 11, 3);
	prepare(&last, 13, 5);
	first.storage.first_block = 64;
	first.storage.blocks = 64;
	partition(&last, IpmDataSectors - 128, 128);
	last.storage.first_block = 63;
	last.storage.blocks = 65;
	ipm_storage_extent_t entries[] = {{.storage = &first.storage}, {.storage = &last.storage}};
	Assert(ipm_storage_register(&first.registry, entries, 2));

	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	ipm_data_policy_t policy = raw_policy(&first.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, lease, 0));

	/* 64 セクター境界の反対側だけが予約済みでも、要求全体を拒否する。 */
	reject_raw(&disk, 57, 8);
	reject_raw(&disk, 127, 2);
	reject_raw(&disk, IpmDataSectors - 66, 2);
	reject_raw(&disk, IpmDataSectors - 1, 1);
	Assert(!disk.unflushed.groups);

	const ipm_data_request_t adjacent[] = {
		{1, 56, 8, IpmDataWrite}, {2, 128, 8, IpmDataRead},
		{3, IpmDataSectors - 73, 8, IpmDataWrite}, {4, 0, 0, IpmDataFlush},
	};
	for (size_t i = 0; i < sizeof(adjacent) / sizeof(adjacent[0]); ++i) {
		Assert(ipm_data_issue(&disk, policy.client, adjacent[i], 0));
		Assert(ipm_data_complete(&disk, policy.adapter, adjacent[i], true, 0));
	}
	Assert(!disk.unflushed.groups);
	reject_raw(&disk, 64, 8);
	reject_raw(&disk, IpmDataSectors - 65, 8);

	/* 同じ媒体上の別区画が移動したときは、発行済みの読み取りも開示しない。 */
	const ipm_data_request_t read = {5, 0, 1, IpmDataRead};
	Assert(ipm_data_issue(&disk, policy.client, read, 0));
	ipm_storage_backing_t moved = last.storage.backing;
	moved.base = 0;
	Assert(!ipm_storage_observe_backing(&first.registry, 1, &moved));
	Assert(!ipm_data_complete(&disk, policy.adapter, read, true, 0));
	Assert(disk.stopped && disk.pending.serial == 5 && first.storage.closed && last.storage.closed);
}

static void data_registration_and_stop(void) {
	struct fixture file;
	prepare(&file, 11, 3);
	register_file(&file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	ipm_data_policy_t policy = raw_policy(NULL);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(!ipm_data_open(&disk, &policy, lease, 0));
	policy.files = &file.registry;
	policy.space.generation++;
	Assert(!ipm_data_open(&disk, &policy, lease, 0));
	policy.space.generation--;
	file.storage.adapter.generation++;
	Assert(!ipm_data_open(&disk, &policy, lease, 0));
	file.storage.adapter.generation--;
	Assert(!disk.lease && !disk.stopped);
	Assert(ipm_data_open(&disk, &policy, lease, 0));

	Assert(submit(&file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	ipm_data_stop(&disk);
	Assert(file.registry.changed && file.storage.closed);
	Assert(!complete(&file, 512, true) && !ipm_storage_publish(&file.storage));
	Assert(file.storage.phase == IpmStorageQuarantined && file.storage.version == 1);

	struct fixture outside;
	prepare(&outside, 13, 5);
	partition(&outside, IpmDataSectors - 21, 128);
	register_file(&outside);
	ipm_data_volume_t other = {0};
	policy.files = &outside.registry;
	Assert(!ipm_data_open(&other, &policy, lease, 0));
}

#endif
