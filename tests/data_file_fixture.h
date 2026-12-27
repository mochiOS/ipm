/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_DATA_FILE_FIXTURE_H
#define IPM_TEST_DATA_FILE_FIXTURE_H

#include "../src/storage.h"
#include "../src/wire_write.h"
#include "ea01.h"

enum { DataTestFile = 0x45410136 };

/* コピー上の試験ファイルだけを登録する。セクターはイメージ作成時に固定する。 */
static struct {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t record;
	ipm_ea01_control_record_t control;
	uint8_t envelope[96], input[IpmStorageBlock];
	ipm_storage_t file;
	ipm_storage_extent_t extent;
	ipm_storage_registry_t registry;
} sample __attribute__((section(".ipm_devices")));

static bool permit_sample(void *context, ipm_storage_boundary_t boundary,
			  const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	return context == &sample.file && (boundary == IpmStorageWrite || boundary == IpmStoragePublish) &&
	       submit->authority.id == 8 && submit->authority.generation == 1 &&
	       ticket && ticket->first_block == IPM_TEST_FILE_SECTOR && ticket->blocks == 1;
}

static bool transfer_sample(void *context, const ipm_storage_ticket_t *ticket,
			    const uint8_t *bytes, size_t size) {
	return context == &sample.file && ticket == &sample.file.ticket &&
	       bytes == sample.file.snapshot && size == IpmStorageBlock &&
	       transfer_data_file(&sample.file);
}

static bool register_data_file(ipm_data_policy_t *policy) {
	sample.control = (ipm_ea01_control_record_t){
		.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1},
	};
	sample.file = (ipm_storage_t){
		.backing = {.space = {1, 1}, .resource = {10, 2}, .blocks = IpmDataSectors},
		.scope = &sample.scope, .file = {3, 1}, .medium = {6, 2}, .adapter = {2, 1},
		.buffer = {4, 1}, .first_block = IPM_TEST_FILE_SECTOR, .blocks = 1,
		.version = 1, .input_version = 2, .input = {sample.input, sizeof(sample.input)},
		.authorize = permit_sample, .handoff = transfer_sample, .context = &sample.file,
	};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {17, 1},
		.records = &sample.record, .count = 1, .envelopes = sample.envelope,
		.envelope_capacity = sizeof(sample.envelope), .issue = ipm_storage_issue,
		.context = &sample.file,
		.controls = {&sample.control, 1, ipm_storage_close, ipm_storage_stop_status, &sample.file},
	};
	sample.extent.storage = &sample.file;
	policy->files = &sample.registry;
	policy->space = sample.file.backing.space;
	return ipm_ea01_bind(&sample.scope, &config) &&
	       ipm_storage_register(&sample.registry, &sample.extent, 1);
}

/* 試験用コピーで起動直前に観測した配置を、最初の読み取り完了時に通知する。 */
static void observe_data_file(void) {
#ifdef IPM_TEST_OBSERVED_SECTOR
	const ipm_storage_mapping_t observed = {
		.backing = sample.file.backing, .file = sample.file.file, .medium = sample.file.medium,
		.first_block = IPM_TEST_OBSERVED_SECTOR, .blocks = 1,
	};
	ipm_storage_observe_mapping(&sample.registry, 0, &observed);
#endif
}

static bool write_data_file(void) {
	/* file_write の通常の受付を通す。入力は一セクター、書き込み位置は先頭。 */
	const uint8_t payload[] = {
		0x8a, 0x82, 11, 1, 1, 0, 0x76,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':', 'f', 'i', 'l', 'e', '_', 'w', 'r', 'i', 't', 'e',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 17, 1, 0x84, 0x82, 3, 1, 0, 0x19, 2, 0, 0x82, 4, 1,
	};
	uint8_t frame[IpmFrameHeaderSize + sizeof(payload)], reply[IpmEa01ReplyCapacity];
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	memset(sample.input, 'B', sizeof(sample.input));
	ipm_write_frame_header(frame, '0', IpmEa01Submit, sizeof(payload), 1);
	memcpy(frame + IpmFrameHeaderSize, payload, sizeof(payload));

	ipm_storage_t *file = &sample.file;
	const size_t size = ipm_ea01_receive(&sample.scope, source, frame, sizeof(frame), reply, sizeof(reply));
	return size == IpmFrameHeaderSize + 12 && reply[IpmFrameHeaderSize + 8] == IpmEa01InProgress &&
	       ipm_storage_observe(file, file->adapter, &file->ticket, IpmStorageBlock, true) &&
	       ipm_storage_publish(file) && ipm_storage_visible(file, file->file, 2);
}

#endif
