/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_DATA_RESERVATION_H
#define IPM_TEST_DATA_RESERVATION_H

#include "../src/data_volume.h"

#ifdef IPM_TEST_POSIX
#include <unistd.h>
#endif

static const ipm_device_contract_t data_contract = {
	.group = {1, 1}, .driver = {2, 1}, .profile = {IpmDataProfile, 1},
	.members = {{1}}, .expires = UINT64_MAX,
};

static ipm_data_policy_t raw_policy(ipm_storage_registry_t *files) {
	return (ipm_data_policy_t){
		.client = {1, 1}, .adapter = {2, 1}, .group = {1, 1}, .boot_epoch = StorageBootEpoch,
		.sectors = IpmDataSectors, .rights = IpmDataRead | IpmDataWrite | IpmDataFlush,
		.space = {1, 1}, .files = files,
	};
}

static void reject_raw(ipm_data_volume_t *disk, uint64_t lba, uint32_t sectors) {
	const ipm_data_request_t pending = disk->pending;
	const uint64_t serial = disk->issued + 1;
	ipm_data_request_t request = {serial, lba, sectors, IpmDataRead};
	Assert(!ipm_data_issue(disk, disk->policy.client, request, 0));
	request.operation = IpmDataWrite;
	Assert(!ipm_data_issue(disk, disk->policy.client, request, 0));
	Assert(disk->issued == serial - 1 && !disk->stopped);
	Assert(disk->pending.serial == pending.serial && disk->pending.operation == pending.operation &&
	       disk->pending.lba == pending.lba && disk->pending.sectors == pending.sectors);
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
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));

	uint8_t frame[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [16] = 1, [24] = 19, [32] = 2, [36] = 2, [40] = StorageBootEpoch, [48] = 1,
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

static struct {
	uint8_t page[4096];
	unsigned calls;
	bool mismatch, stale, interrupted, rejected, resumed;
} metadata;

static uint64_t measure_metadata(uint64_t number, uint64_t span, uint64_t epoch, uint64_t exchange) {
	if (number == DataDefer) {
		Assert(span == 3 && epoch == StorageBootEpoch && exchange == 1);
		return 0;
	}
	if (number == DataMetadataRead) {
		Assert(span == exchange && span >= 1 && span <= 3);
		const uint8_t lba = span == 1 ? 63 : span == 2 ? 64 : 80;
		const uint8_t sectors = span == 3 ? 8 : 1;
		Assert((epoch >> 32) == (span == 3 ? 4096 : 256));
		Assert((uint32_t)epoch == (uint32_t)lba * 512 + (span == 2 ? 256 : 0));
		const uint8_t report[IpmDataFrameSize] = {
			2, 2, 1, [4] = 2, [8] = 1, [16] = (uint8_t)span, [24] = lba, [32] = sectors,
			[36] = IpmDataRead, [40] = StorageBootEpoch, [48] = (uint8_t)(span + 1)};
		memcpy(metadata.page, report, sizeof(report));
		return DataSubmit;
	}
	Assert(epoch == StorageBootEpoch);
	if (number == DataDecide) {
		Assert(span == 1 && exchange >= 2 && exchange <= 4);
		if (exchange == 3 && metadata.interrupted) return UINT64_MAX;
		memset(metadata.page, 0, 32);
		metadata.page[0] = metadata.stale && exchange == 3 ? 8 : (uint8_t)(exchange - 1);
		return 0;
	}
	if (number == DataFileRejected) {
		Assert(span == 2 && exchange == 3);
		metadata.rejected = true;
		return 0;
	}
	if (number == DataResume) {
		Assert(span == 3 && exchange == 4);
		metadata.resumed = true;
		return DataSubmit;
	}
	Assert(number == DataMeasureWrite && (exchange == 6 || exchange == 7));
	const unsigned part = metadata.calls++ % 2;
	Assert((span >> 32) == 256 && (uint32_t)span == (part ? 768 : 0));
	memset(metadata.page, 0, 32);
	metadata.page[0] = part && metadata.mismatch ? 9 : (uint8_t)(part + 1);
	return 0;
}

static void startup_metadata(bool stale, bool interrupted, bool files) {
	memset(&metadata, 0, sizeof(metadata));
	metadata.stale = stale;
	metadata.interrupted = interrupted;
	struct fixture file;
	prepare(&file, 11, 3);
	register_file(&file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	ipm_data_policy_t policy = raw_policy(files ? &file.registry : NULL);
	if (!files) policy.space = (ipm_resource_ref_t){0};
	ipm_data_metadata_t ranges[] = {
		{63 * 512, 256, {1}}, {64 * 512 + 256, 256, {2}}, {80 * 512, 4096, {3}}};
	policy.metadata = ranges;
	policy.metadata_count = 3;
	policy.page = metadata.page;
	policy.call = measure_metadata;

	const uint32_t invalid[] = {0, 4097, UINT32_MAX, 0x81000000u, 0x81000002u};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
		ranges[2].size = invalid[i];
		Assert(!ipm_data_open(&disk, &policy, &table, lease, 0));
	}
	ranges[2].size = 4096;
	if (files) {
		ranges[0].offset = 20 * 512;
		Assert(!ipm_data_open(&disk, &policy, &table, lease, 0));
	}
	ranges[0].offset = 64 * 512 + 1;
	Assert(!ipm_data_open(&disk, &policy, &table, lease, 0));
	ranges[0].offset = 63 * 512;
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));

	if (files) Assert(!ipm_storage_visible(&file.storage, file.storage.file, 1));
	Assert(!ipm_data_issue(&disk, policy.client, (ipm_data_request_t){1, 65, 1, IpmDataRead}, 0));
	const uint8_t early[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [16] = 1, [24] = 65, [32] = 1, [36] = 1, [40] = StorageBootEpoch, [48] = 1};
	Assert(!ipm_data_dispatch(&disk, early, sizeof(early)) && !disk.exchange && !disk.issued);
	Assert(ipm_data_verify_metadata(&disk) == (!stale && !interrupted));
	Assert(!ipm_data_verify_metadata(&disk));
	if (stale || interrupted) {
		Assert(disk.stopped && disk.issued == 2 && !disk.pending.serial);
		Assert(metadata.rejected == stale && !metadata.resumed && file.registry.changed == files);
		if (files) Assert(!ipm_storage_visible(&file.storage, file.storage.file, 1));
		return;
	}
	Assert(metadata.resumed && !metadata.rejected && disk.issued == 3 && disk.exchange == 4);
	if (files) Assert(ipm_storage_visible(&file.storage, file.storage.file, 1));

	/* 末尾しか含まない場合は照合を要求しない。二つ目の不一致でも発行しない。 */
	uint8_t frame[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [16] = 4, [24] = 87, [32] = 2, [36] = 2, [40] = StorageBootEpoch, [48] = 5};
	metadata.calls = 0;
	Assert(!ipm_data_dispatch(&disk, frame, sizeof(frame)) && !metadata.calls);
	frame[24] = 63;
	frame[48] = 6;
	metadata.mismatch = true;
	Assert(!ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(metadata.calls == 2 && disk.issued == 3 && !disk.unflushed.groups && !disk.pending.serial);
	Assert(!ipm_data_issue(&disk, policy.client, (ipm_data_request_t){4, 63, 2, IpmDataWrite}, 0));

	frame[48] = 7;
	metadata.mismatch = false;
	Assert(ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(metadata.calls == 4 && disk.issued == 4 && disk.pending.serial == 4);
	Assert(ipm_data_unflushed_word(&disk, 0) == (UINT64_C(1) << 63));
	Assert(ipm_data_unflushed_word(&disk, 1) == 1);
	Assert(ipm_data_complete(&disk, policy.adapter, disk.pending, true, 0));

	const ipm_data_request_t adjacent = {5, 65, 1, IpmDataWrite};
	Assert(ipm_data_issue(&disk, policy.client, adjacent, 0));
	Assert(ipm_data_complete(&disk, policy.adapter, adjacent, true, 0));
	Assert(ipm_data_issue(&disk, policy.client, (ipm_data_request_t){6, 63, 2, IpmDataRead}, 0));
	Assert(metadata.calls == 4);
}

static void shared_metadata(void) {
	ipm_data_metadata_t ranges[2];
	uint8_t bytes[80] = {1, 2, [5] = 1, [8] = 2, [39] = 7, [42] = 3, [44] = 10, [79] = 11};
	Assert(!ipm_data_decode_metadata(ranges, 0, bytes, 0));
	Assert(!ipm_data_decode_metadata(ranges, 2, bytes, sizeof(bytes) - 1));
	Assert(!ipm_data_decode_metadata(ranges, 1, bytes, sizeof(bytes)));
	Assert(!ipm_data_decode_metadata(ranges, 96, bytes, 96 * IpmDataMetadataBytes));
	Assert(ipm_data_decode_metadata(ranges, 2, bytes, sizeof(bytes)));
	memset(bytes, 0, sizeof(bytes));
	Assert(ranges[0].offset == 513 && ranges[0].size == 256 && ranges[0].digest[0] == 2);
	Assert(ranges[0].digest[31] == 7 && ranges[1].offset == 196608);
	Assert(ranges[1].size == 10 && ranges[1].digest[31] == 11);

	for (unsigned files = 0; files < 2; ++files) {
		startup_metadata(true, false, files);
		startup_metadata(false, true, files);
		startup_metadata(false, false, files);
	}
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
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));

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

static void finish_data_write(ipm_data_volume_t *disk, struct fixture *file, int fd) {
	const ipm_data_request_t write = disk->pending;
	const size_t size = write.sectors * IpmStorageBlock;
	Assert(write.operation == IpmDataWrite && write.serial == file->storage.data_serial);
	Assert(write.lba == file->ticket.first_block && write.sectors == file->ticket.blocks);
	Assert(!complete(file, size, true));
	Assert(ipm_data_complete(disk, disk->policy.adapter, write, true, 0));
	Assert(!complete(file, size, true) && !ipm_storage_publish(&file->storage));

	const ipm_data_request_t flush = disk->pending;
	Assert(flush.operation == IpmDataFlush && flush.serial == write.serial + 1);
	Assert(!flush.sectors && !flush.lba && disk->unflushed.groups);
	reject_raw(disk, 0, 1);
#ifdef IPM_TEST_POSIX
	if (fd >= 0) Assert(fsync(fd) == 0);
#else
	(void)fd;
#endif
	Assert(ipm_data_complete(disk, disk->policy.adapter, flush, true, 0));
	Assert(!disk->writer && !disk->unflushed.groups && disk->flushed_write == write.serial);
}

static uint8_t control_page[4096];
static unsigned transfer_step, transfer_fault;

static uint64_t transfer_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c) {
	const unsigned step = transfer_step++;
	if (!step) {
		Assert(number == DataFileWrite && a == 1 && b == ((UINT64_C(1) << 32) | 21) && !c);
		Assert(control_page[0] == 7 && control_page[511] == 0);
		if (transfer_fault == 1) return 0;
	} else {
		Assert(number == DataDecide && b == StorageBootEpoch && step <= 2);
		if (step == 2) {
			Assert(a == (transfer_fault == 0) && c == (transfer_fault == 4 ? 1 : 2));
			return 0;
		}
		Assert(a == 1 && c == 1);
		if (transfer_fault == 2) return 0;
	}

	uint8_t frame[IpmDataFrameSize] = {
		2, 2, 1, [4] = 2, [8] = 1, [16] = 1, [24] = 21, [32] = 1, [36] = 2, [40] = StorageBootEpoch, [48] = 1,
	};
	if (step) {
		frame[16] = transfer_fault == 3 ? 1 : 2;
		frame[48] = transfer_fault == 4 ? 1 : 2;
		frame[24] = frame[32] = 0;
		frame[36] = IpmDataFlush;
		if (transfer_fault == 5) frame[2] = 0;
	}
	memcpy(control_page, frame, sizeof(frame));
	return DataSubmit;
}

static bool transfer_snapshot(void *context, const ipm_storage_ticket_t *ticket,
			      const uint8_t *bytes, size_t size) {
	struct fixture *file = context;
	Assert(handoff(context, ticket, bytes, size));
	file->input[0] = 9;
	if (transfer_fault == 6) Assert(!ipm_storage_observe_mapping(&file->registry, 0, NULL));
	return ipm_data_transfer_file(&file->storage);
}

/* 公開後に同期記録が欠けた場合も、版番号だけで封印してはならない。 */
static void check_seal_evidence(struct fixture *file, ipm_data_volume_t *disk) {
	ipm_storage_t *storage = &file->storage;
	const uint64_t serial = storage->synced_serial;
	Assert(serial && serial == storage->data_serial);
	storage->synced_serial = 0;
	Assert(submit(file, 2, 9, true, 0, 0).phase == IpmEa01NotIssued && !storage->sealed);
	storage->synced_serial = serial;

	/* 更新した第 21 セクターの隣も同じファイルに属する。第 19 セクターは範囲外。 */
	disk->unflushed.groups = 1;
	disk->unflushed.words[0] = 1;
	disk->unflushed.sectors[0] = UINT64_C(1) << 20;
	Assert(submit(file, 3, 9, true, 0, 0).phase == IpmEa01NotIssued && !storage->sealed);
	disk->unflushed.sectors[0] = UINT64_C(1) << 19;
	Assert(submit(file, 4, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess && storage->sealed);
}

static void paired_file_transfer(void) {
	for (transfer_fault = 0; transfer_fault < 7; ++transfer_fault) {
		struct fixture file;
		prepare(&file, 11, 3);
		file.storage.handoff = transfer_snapshot;
		register_file(&file);
		ipm_device_table_t table = {0};
		ipm_data_volume_t disk = {0};
		ipm_data_policy_t policy = raw_policy(&file.registry);
		policy.page = control_page;
		policy.call = transfer_call;
		const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
		Assert(ipm_data_open(&disk, &policy, &table, lease, 0));
		transfer_step = 0;
		const ipm_ea01_result_t result = submit(&file, 1, 8, false, 512, 512);
		const unsigned steps[] = {3, 1, 2, 3, 3, 3, 0};
		Assert(transfer_step == steps[transfer_fault]);
		Assert(!memcmp(control_page, (uint8_t[4096]){0}, sizeof(control_page)));
		if (!transfer_fault) {
			Assert(result.phase == IpmEa01InProgress && !disk.stopped);
			Assert(complete(&file, 512, true) && ipm_storage_publish(&file.storage));
			check_seal_evidence(&file, &disk);
			continue;
		}
		Assert(result.phase == IpmEa01IssuedUnknown && disk.stopped && disk.pending.serial);
		Assert(!complete(&file, 512, true) && !ipm_storage_publish(&file.storage));
		Assert(file.storage.version == 1 && file.calls == 1);
	}
}

static void exclusive_data_owner(void) {
	struct fixture first, second;
	prepare(&first, 11, 3);
	prepare(&second, 13, 5);
	register_file(&first);
	register_file(&second);

	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0}, other = {0};
	ipm_data_policy_t policy = raw_policy(&first.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(lease);
	const ipm_device_lease_t copy = *lease;
	Assert(!ipm_data_open(&disk, &policy, &table, &copy, 0));
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));

	/* 登録表を替えたり省略したりしても、同じ媒体の受付を増やさない。 */
	policy.files = &second.registry;
	Assert(!ipm_data_open(&other, &policy, &table, lease, 0));
	Assert(!second.registry.volume);
	policy.files = NULL;
	policy.space = (ipm_resource_ref_t){0};
	Assert(!ipm_data_open(&other, &policy, &table, lease, 0));

	other = disk;
	const ipm_data_request_t read = {1, 0, 1, IpmDataRead};
	Assert(!ipm_data_issue(&other, policy.client, read, 0));
	ipm_data_stop(&other);
	Assert(!first.registry.changed && ipm_data_issue(&disk, policy.client, read, 0));
	Assert(ipm_data_complete(&disk, policy.adapter, read, true, 0));
	ipm_data_stop(&disk);
	other = (ipm_data_volume_t){0};
	++policy.boot_epoch;
	Assert(!ipm_data_open(&other, &policy, &table, lease, 0));
}

static void final_file_reports(void) {
	struct fixture file;
	prepare(&file, 11, 3);
	register_file(&file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	const ipm_data_policy_t policy = raw_policy(&file.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));
	ipm_data_volume_t duplicate = {0};
	Assert(!ipm_data_open(&duplicate, &policy, &table, lease, 0));

	disk.exchange = UINT64_MAX - 2;
	disk.issued = UINT64_MAX - 2;
	Assert(submit(&file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	uint8_t frame[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [24] = 21, [32] = 1, [36] = 2, [40] = StorageBootEpoch,
	};
	memset(frame + 16, 0xff, 8);
	memset(frame + 48, 0xff, 8);
	frame[16] = frame[48] = 0xfe;
	Assert(!ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(disk.exchange == UINT64_MAX - 2 && disk.pending.operation == IpmDataWrite);

	frame[1] = frame[4] = 2;
	frame[2] = 1;
	Assert(ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(disk.pending.serial == UINT64_MAX && disk.pending.operation == IpmDataFlush);
	Assert(!complete(&file, 512, true));
	frame[16] = frame[48] = 0xff;
	frame[24] = frame[32] = 0;
	frame[36] = 4;
	Assert(ipm_data_dispatch(&disk, frame, sizeof(frame)));
	Assert(complete(&file, 512, true) && ipm_storage_publish(&file.storage));
	Assert(submit(&file, 2, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(file.calls == 1 && disk.exchange == UINT64_MAX && disk.issued == UINT64_MAX);
}

#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>

struct file_sender {
	struct fixture *file;
	pthread_barrier_t *start;
	ipm_ea01_result_t result;
};

static void *send_file_write(void *context) {
	struct file_sender *sender = context;
	pthread_barrier_wait(sender->start);
	sender->result = submit(sender->file, 1, 8, false, 512, 512);
	return NULL;
}

static void competing_file_writes(void) {
	struct fixture a, b;
	prepare(&a, 11, 3);
	prepare(&b, 13, 5);
	partition(&b, 128, 128);
	ipm_storage_extent_t entries[] = {{.storage = &a.storage}, {.storage = &b.storage}};
	Assert(ipm_storage_register(&a.registry, entries, 2));

	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	const ipm_data_policy_t policy = raw_policy(&a.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));
	pthread_barrier_t start;
	pthread_t thread;
	Assert(!pthread_barrier_init(&start, NULL, 2));
	struct file_sender left = {&a, &start, {0}}, right = {&b, &start, {0}};
	Assert(!pthread_create(&thread, NULL, send_file_write, &left));
	send_file_write(&right);
	Assert(!pthread_join(thread, NULL));
	Assert(!pthread_barrier_destroy(&start));

	struct file_sender *first = a.calls ? &left : &right;
	struct file_sender *second = a.calls ? &right : &left;
	Assert(a.calls + b.calls == 1 && first->result.phase == IpmEa01InProgress);
	Assert(second->result.phase == IpmEa01NotIssued && disk.writer == &first->file->storage);
	finish_data_write(&disk, first->file, -1);
	Assert(submit(second->file, 2, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(!complete(second->file, 512, true));
	Assert(complete(first->file, 512, true) && ipm_storage_publish(&first->file->storage));
	finish_data_write(&disk, second->file, -1);
	Assert(complete(second->file, 512, true) && ipm_storage_publish(&second->file->storage));
	Assert(a.calls == 1 && b.calls == 1 && disk.flushed_write == 3);
}
#endif

/* 旧位置への発行後は、移動先だけでなく未同期の旧位置も記録に残す。 */
static void moved_file_during_transfer(void) {
	for (unsigned stage = 0; stage < 2; ++stage) {
		struct fixture file;
		prepare(&file, 11, 3);
		register_file(&file);
		ipm_device_table_t table = {0};
		ipm_data_volume_t disk = {0};
		const ipm_data_policy_t policy = raw_policy(&file.registry);
		const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
		Assert(ipm_data_open(&disk, &policy, &table, lease, 0));
		Assert(submit(&file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
		if (stage) Assert(ipm_data_complete(&disk, policy.adapter, disk.pending, true, 0));

		const ipm_storage_mapping_t moved = {
			.backing = file.storage.backing, .file = file.storage.file, .medium = file.storage.medium,
			.first_block = 24, .blocks = file.storage.blocks,
		};
		Assert(!ipm_storage_observe_mapping(&file.registry, 0, &moved));
		Assert(!ipm_data_complete(&disk, policy.adapter, disk.pending, true, 0));
		Assert(disk.stopped && disk.pending.operation == (stage ? IpmDataFlush : IpmDataWrite));
		Assert(!disk.flushed_write && ipm_data_unflushed_word(&disk, 0) == (UINT64_C(1) << 21));
		Assert(file.registry.conflict.first_block == 24 && file.extent.first_block == 20);
		Assert(!complete(&file, 512, true) && !ipm_storage_publish(&file.storage));
		Assert(file.storage.version == 1 && file.storage.phase == IpmStorageQuarantined);
	}
}

static void failed_file_sync(void) {
	struct fixture file;
	prepare(&file, 11, 3);
	register_file(&file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	const ipm_data_policy_t policy = raw_policy(&file.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));
	Assert(submit(&file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(ipm_data_complete(&disk, policy.adapter, disk.pending, true, 0));
	Assert(!complete(&file, 512, true) && disk.pending.operation == IpmDataFlush);
	Assert(!ipm_data_complete(&disk, policy.adapter, disk.pending, false, 0));
	Assert(!ipm_data_complete(&disk, policy.adapter, disk.pending, true, 0));
	Assert(disk.stopped && disk.reported_failure && !disk.flushed_write);
	Assert(ipm_data_unflushed_word(&disk, 0) == (UINT64_C(1) << 21));
	Assert(!complete(&file, 512, true) && !ipm_storage_publish(&file.storage));
	Assert(file.storage.phase == IpmStorageQuarantined && file.storage.version == 1);
	Assert(submit(&file, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!file.storage.sealed && file.calls == 1);
}

static void data_registration_and_stop(void) {
	struct fixture file;
	prepare(&file, 11, 3);
	register_file(&file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	ipm_data_policy_t policy = raw_policy(NULL);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(!ipm_data_open(&disk, &policy, &table, lease, 0));
	policy.files = &file.registry;
	policy.space.generation++;
	Assert(!ipm_data_open(&disk, &policy, &table, lease, 0));
	policy.space.generation--;
	file.storage.adapter.generation++;
	Assert(!ipm_data_open(&disk, &policy, &table, lease, 0));
	file.storage.adapter.generation--;
	Assert(!disk.lease && !disk.stopped);
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));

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
	table = (ipm_device_table_t){0};
	lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	policy.files = &outside.registry;
	Assert(!ipm_data_open(&other, &policy, &table, lease, 0));
}

#endif
