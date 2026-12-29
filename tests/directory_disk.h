/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_DIRECTORY_DISK_H
#define IPM_TEST_DIRECTORY_DISK_H

#include "../src/directory_media.h"
#include "../src/directory_layout.h"
#include "../src/wire_write.h"
#include "ea01.h"

static ipm_device_table_t directory_devices;
static ipm_data_volume_t disk;

enum directory_fault {
	NoFault, WrongBase, MissingFlush, WrongReadback, WrongExtent,
	LostWriteReport, FailedWrite, FailedFlush, TornWrite, StopOnExtentRead,
};
static enum directory_fault fault;
static unsigned rejections;
static uint8_t page[4096], media[4096], candidate[4096];
static const uint8_t empty[4096];

static uint64_t report_directory(void) {
	const ipm_data_request_t request = disk.pending;
	memset(page, 0, sizeof(page));
	page[0] = 2;
	page[1] = 2;
	page[2] = !((fault == FailedWrite && request.operation == IpmDataWrite) ||
		    (fault == FailedFlush && request.operation == IpmDataFlush));
	page[4] = 2;
	page[8] = 1;
	for (unsigned i = 0; i < 8; i++) {
		page[16 + i] = (uint8_t)(request.serial >> (8 * i));
		page[24 + i] = (uint8_t)(request.lba >> (8 * i));
		page[40 + i] = (uint8_t)(disk.policy.boot_epoch >> (8 * i));
		page[48 + i] = (uint8_t)((disk.exchange + 1) >> (8 * i));
	}
	for (unsigned i = 0; i < 4; i++) {
		page[32 + i] = (uint8_t)(request.sectors >> (8 * i));
		page[36 + i] = (uint8_t)(request.operation >> (8 * i));
	}
	if (fault == WrongExtent && request.operation == IpmDataWrite) page[24] ^= 1;
	return DataSubmit;
}

/* 本体の読み戻しが完了する直前に、同じファイルの停止要求を受け取る。 */
static void stop_during_readback(void) {
	ipm_storage_t *file = disk.policy.files->entries->storage;
	Assert(file->phase == IpmStorageRecorded && !file->version);
	Assert(!ipm_storage_publish(file));

	const uint8_t stop[] = {0x81, 0x82, 20, 1};
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	uint8_t frame[IpmFrameHeaderSize + sizeof(stop)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(stop), 19);
	memcpy(frame + IpmFrameHeaderSize, stop, sizeof(stop));
	const size_t size = ipm_ea01_receive(file->scope, source, frame, sizeof(frame), reply, sizeof(reply));
	Assert(size == IpmFrameHeaderSize + 4 && reply[IpmFrameHeaderSize + 1] == 1);
	Assert(!file->closed && !file->version);
}

static uint64_t directory_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c) {
	Assert(c == disk.exchange);
	if (number == DataFileRejected) {
		Assert(disk.stopped && a == disk.issued && b == disk.policy.boot_epoch);
		rejections++;
		return 0;
	}
	if (number == DataDefer) return 0;
	if (number == DataResume) return DataSubmit;
	if (number == DataMetadataRead) return report_directory();

	if (number == DataDecide) {
		Assert(b == disk.policy.boot_epoch);
		if (!a) return 1;
		if (disk.metadata_pending) {
			Assert(disk.issued && disk.issued <= DirectoryFields);
			const ipm_data_metadata_t *field = &directory_layout[disk.issued - 1];
			if (fault == StopOnExtentRead && disk.issued == 1) field = &extent_blocks;
			memcpy(page, field->digest, 32);
			return 0;
		}

		const size_t step = disk.issued - DirectoryFields;
		if (fault == StopOnExtentRead && step == 7) memcpy(page, empty, sizeof(page));
		if (step == 1 || step == 4 || step == 5 || step == 8) memcpy(page, media, sizeof(page));
		if ((step == 4 || step == 8) && fault == WrongReadback) page[4095] ^= 1;
		if (disk.pending.operation != IpmDataFlush) return 0;
		return fault == MissingFlush ? 1 : report_directory();
	}

	Assert(a == disk.pending.serial && a == disk.issued);
	if (fault == StopOnExtentRead && a > DirectoryFields + 4) {
		Assert(b == ((UINT64_C(8) << 32) | (IpmDataSectors - 16)));
		if (number == DataFileWrite) {
			Assert(a == DirectoryFields + 5 && !memcmp(page, empty, sizeof(page)));
		} else {
			Assert(number == DataFileRead && a == DirectoryFields + 7);
			stop_during_readback();
		}
		return report_directory();
	}
	Assert(b == ((UINT64_C(8) << 32) | (IpmDataSectors - 8)));
	Assert(!ipm_data_replace_directory(&disk, empty, candidate));
	const uint64_t step = a - DirectoryFields;
	if (number == DataFileWrite) {
		Assert(step == 2 || step == 6);
		/* 完了報告がなくても媒体には反映され得る。部分書き込みでは旧版の版番号だけを残す。 */
		const uint8_t version = media[2];
		memcpy(media, page, sizeof(page));
		if (fault == TornWrite) media[2] = version;
		if (fault == LostWriteReport) return 0;
	} else {
		Assert(number == DataFileRead && (step == 1 || step == 4 || step == 5 || step == 8));
	}
	return report_directory();
}

static bool open_with_layout(uint64_t epoch, const ipm_data_metadata_t *ranges, size_t count) {
	const uint8_t inventory[48] = {
		4, 3, 7, 1, 24, 0, 0xf4, 0x1a, 0x42, 0x10,
		[12] = 2, [16] = 1, [34] = 4, [40] = 1, [44] = 1,
	};
	uint8_t bytes[] = {1,0,0,0, 3,0,0,0, 20,0,0,0, 0x83, 'a'};
	if (fault == StopOnExtentRead) bytes[12] = 0xc1;
	static ipm_directory_rule_t rule;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	ipm_data_policy_t fixed = {
		.client = {1, 1}, .adapter = {2, 1}, .group = {1, 1}, .boot_epoch = epoch,
		.rights = IpmDataRead | IpmDataWrite | IpmDataFlush,
	};
	fixed.first = 0;
	fixed.sectors = IpmDataSectors - IpmDirectorySectors;
	if (rule.bind.id) fixed.sectors -= IpmDirectorySectors;
	fixed.directory_rule = &rule;
	fixed.metadata = ranges;
	fixed.metadata_count = count;
	fixed.call = directory_call;
	fixed.page = page;
	directory_devices = (ipm_device_table_t){0};
	disk = (ipm_data_volume_t){0};
	rejections = 0;
	memset(media, 0, sizeof(media));
	if (fault == WrongBase) media[0] = 1;

	const ipm_device_lease_t *lease = ipm_device_bind_data(&directory_devices, inventory, sizeof(inventory));
	return ipm_data_open(&disk, &fixed, &directory_devices, lease, 0);
}

static void open_directory_disk_for_epoch(uint64_t epoch) {
	Assert(open_with_layout(epoch, directory_layout, DirectoryFields));
}

static void open_directory_disk(void) {
	open_directory_disk_for_epoch(7);
}

#endif
