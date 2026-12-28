/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_DATA_FILE_FIXTURE_H
#define IPM_TEST_DATA_FILE_FIXTURE_H

#include "../src/data_volume.h"
#include "../src/storage.h"
#include "../src/directory.h"
#include "../src/wire_write.h"
#include "ea01.h"

enum { DataTestFile = 0x45410136 };

/* コピー上の試験ファイルだけを登録する。セクターはイメージ作成時に固定する。 */
enum { FileRequests = 12, FileEnvelopeSize = 96 };

static struct {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t records[FileRequests];
	ipm_storage_digest_t digest;
	bool received;
	ipm_ea01_control_record_t control;
	uint8_t envelope[FileRequests * FileEnvelopeSize], input[IpmStorageBlock];
	ipm_storage_t file;
	ipm_storage_extent_t extent;
	ipm_storage_registry_t registry;
	ipm_directory_t parent;
	ipm_directory_entry_t entry;
	ipm_directory_slot_t slot;
	ipm_directory_catalog_t catalog;
	ipm_ea01_control_record_t parent_stop;
	ipm_ea01_record_t parent_record;
	uint8_t parent_envelope[96];
} sample __attribute__((section(".ipm_devices")));

static bool permit_sample(void *context, ipm_storage_boundary_t boundary,
			  const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	if (context != &sample.file || !ticket || submit->authority.generation != 1) return false;
	if (boundary == IpmStorageSeal)
		return submit->authority.id == 9 && ticket->version == 2 &&
		       ticket->file.id == 3 && ticket->file.generation == 1 &&
		       ticket->medium.id == 6 && ticket->medium.generation == 2 &&
		       ticket->backing.resource.id == 10 && ticket->backing.resource.generation == 2 &&
		       ticket->extent_start == IPM_TEST_FILE_SECTOR && ticket->extent_blocks == 1;

	if (ticket->first_block != IPM_TEST_FILE_SECTOR || ticket->blocks != 1) return false;
	if (boundary == IpmStorageWrite || boundary == IpmStoragePublish) return submit->authority.id == 8;
	return (boundary == IpmStorageRead || boundary == IpmStorageDisclose) &&
	       submit->authority.id == 7 && ticket->recipient.id == 17 && ticket->recipient.generation == 1;
}

static bool measure_sample(const uint8_t *bytes, size_t size, uint8_t *out) {
	if (size != IpmStorageBlock) return false;
	memcpy(page, bytes, size);
	const uint64_t result = call(Measure, size, 0);
	if (result == 32) memcpy(out, page, 32);
	memset(page, 0, size);
	return result == 32;
}

static ipm_storage_delivery_t receive_sample(void *context, const ipm_storage_ticket_t *ticket,
					     ipm_cbor_span_t bytes) {
	const char *expected = ticket->version == 1 ? "00000000000" : "BBBBBBBBBBB";
	if (context != &sample.file || ticket->version != sample.file.version || ticket->offset != 5 ||
	    bytes.len != 11 || memcmp(bytes.data, expected, 11)) return IpmStorageNotDelivered;
	sample.received = true;
	return IpmStorageDelivered;
}

static bool transfer_sample(void *context, const ipm_storage_ticket_t *ticket,
			    const uint8_t *bytes, size_t size) {
	return context == &sample.file && ticket == &sample.file.ticket &&
	       bytes == sample.file.snapshot && size == IpmStorageBlock &&
	       transfer_data_file(&sample.file);
}

/* 試験用の名前は固定し、作成・削除の権限を与えない。 */
static bool fixed_name(void *context, const ipm_ea01_submit_t *submit, ipm_directory_action_t action,
		       ipm_ea01_ref_t parent, const ipm_directory_entry_t *entry) {
	(void)context;
	(void)submit;
	(void)action;
	(void)parent;
	(void)entry;
	return false;
}

static bool keep_name(void *context, ipm_ea01_ref_t file) {
	(void)context;
	(void)file;
	return false;
}

static bool register_parent(uint64_t epoch) {
	sample.parent_stop = (ipm_ea01_control_record_t){
		.target = {5, 1}, .id = {14, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	const ipm_directory_policy_t policy = {
		.directory = {5, 1}, .first_file = 3, .authorize = fixed_name, .can_unlink = keep_name};
	const ipm_ea01_scope_config_t config = {
		.scope = {13, 1}, .reference_epoch = epoch, .owner = {1, 1}, .recipient = {17, 1},
		.records = &sample.parent_record, .count = 1, .envelopes = sample.parent_envelope,
		.envelope_capacity = sizeof(sample.parent_envelope),
		.controls = {.records = &sample.parent_stop, .count = 1}};
	sample.catalog = (ipm_directory_catalog_t){.slots = &sample.slot, .capacity = 1};
	sample.entry = (ipm_directory_entry_t){
		.file = {3, 1}, .owner = {1, 1}, .name = "ipm-write-test", .length = sizeof("ipm-write-test") - 1};
	return ipm_directory_bind(&sample.catalog, &sample.parent, &policy, &sample.entry, 1, &config);
}

static bool register_data_file(ipm_data_policy_t *policy) {
	sample.control = (ipm_ea01_control_record_t){
		.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1},
	};
	sample.file = (ipm_storage_t){
		.backing = {.space = {1, 1}, .resource = {10, 2}, .blocks = IpmDataSectors},
		.directory = &sample.parent, .scope = &sample.scope, .file = {3, 1}, .medium = {6, 2}, .adapter = {2, 1},
		.buffer = {4, 1}, .first_block = IPM_TEST_FILE_SECTOR, .blocks = 1,
		.version = 1, .input_version = 2, .input = {sample.input, sizeof(sample.input)},
		.reader = {.deliver = receive_sample, .measure = measure_sample,
			   .digests = &sample.digest, .count = 1},
		.authorize = permit_sample, .handoff = transfer_sample, .context = &sample.file,
	};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, policy->boot_epoch}, .owner = {1, 1}, .recipient = {17, 1},
		.records = sample.records, .count = FileRequests, .envelopes = sample.envelope,
		.envelope_capacity = sizeof(sample.envelope), .issue = ipm_storage_issue,
		.context = &sample.file,
		.controls = {&sample.control, 1, ipm_storage_close, ipm_storage_stop_status, &sample.file},
	};
#ifdef IPM_TEST_FILE_METADATA
	static const ipm_data_metadata_t metadata[] = IPM_TEST_FILE_METADATA;
	policy->metadata = metadata;
	policy->metadata_count = sizeof(metadata) / sizeof(metadata[0]);
#endif
	sample.extent.storage = &sample.file;
	policy->files = &sample.registry;
	policy->space = sample.file.backing.space;
	return ipm_ea01_bind(&sample.scope, &config) &&
	       register_parent(policy->boot_epoch) &&
	       ipm_storage_register_initial(&sample.registry, &sample.extent, 1, &sample.parent);
}

/* 試験用コピーで起動直前に観測した配置を、最初の読み取り完了時に通知する。 */
static void observe_data_file(void) {
#ifdef IPM_TEST_OBSERVED_SECTOR
	const ipm_storage_mapping_t observed = {
		.backing = sample.file.backing, .file = sample.file.file, .medium = sample.file.medium,
		.first_block = IPM_TEST_OBSERVED_SECTOR, .blocks = 1,
	};
#ifdef IPM_TEST_OBSERVED_NAME
	static const uint8_t name[] = IPM_TEST_OBSERVED_NAME;
	const ipm_storage_binding_t binding = {
		.mapping = observed, .parent = {5, 1}, .owner = {1, 1},
		.name = {name, sizeof(name) - 1}, .links = IPM_TEST_OBSERVED_LINKS};
	ipm_storage_observe_file(&sample.registry, 0, &binding);
#else
	ipm_storage_observe_mapping(&sample.registry, 0, &observed);
#endif
#endif
}

/* 毎起動で異なるスコープを使い、内容版の検査と更新を別の権限で申請する。 */
static bool file_request(uint8_t serial, uint8_t authority, const char *name, size_t length,
			 const uint8_t *args, size_t count, uint8_t phase, uint8_t outcome) {
	uint8_t frame[IpmFrameHeaderSize + FileEnvelopeSize] = {0}, reply[IpmEa01ReplyCapacity];
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	uint8_t *payload = frame + IpmFrameHeaderSize;
	memcpy(payload, (const uint8_t[]){0x8a, 0x82, 11}, 3);
	const size_t width = ipm_write_cbor_uint(payload + 3, sample.scope.config.scope.generation);
	size_t at = 3 + width;
	payload[at++] = serial;
	payload[at++] = 0;
	payload[at++] = (uint8_t)(0x60 + length);
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 17, 1};
	if (length > 23 || count > FileEnvelopeSize - at - length - sizeof(refs)) return false;
	memcpy(payload + at, name, length);
	at += length;
	memcpy(payload + at, refs, sizeof(refs));
	at += sizeof(refs);
	memcpy(payload + at, args, count);
	at += count;

	ipm_write_frame_header(frame, '0', IpmEa01Submit, (uint32_t)at, serial);
	const size_t size = ipm_ea01_receive(&sample.scope, source, frame, IpmFrameHeaderSize + at, reply, sizeof(reply));
	const uint8_t *body = reply + IpmFrameHeaderSize;
	const uint8_t reason = phase == IpmEa01NotIssued ? IpmEa01ReasonDenied : IpmEa01ReasonNone;
	return size == IpmFrameHeaderSize + 11 + width && !memcmp(body + 6, payload + 3, width) &&
	       body[6 + width] == serial && body[7 + width] == phase && body[8 + width] == outcome &&
	       body[9 + width] == reason;
}

static bool read_data_file(uint8_t serial, bool permitted) {
	static const char name[] = "::ea::core::file_read";
	const uint8_t args[] = {0x84, 0x82, 3, 1, 5, 11, 0x82, 17, 1};
	sample.received = false;
	return file_request(serial, 7, name, sizeof(name) - 1, args, sizeof(args),
			    permitted ? IpmEa01Completed : IpmEa01NotIssued,
			    permitted ? IpmEa01OutcomeSuccess : IpmEa01OutcomeFailure) &&
	       sample.received == permitted;
}

static bool seal_data_file(uint8_t serial, bool permitted) {
	static const char seal[] = "::ea::core::file_seal";
	const uint8_t target[] = {0x81, 0x82, 3, 1};
	return file_request(serial, 9, seal, sizeof(seal) - 1, target, sizeof(target),
			    permitted ? IpmEa01Completed : IpmEa01NotIssued,
			    permitted ? IpmEa01OutcomeSuccess : IpmEa01OutcomeFailure) &&
	       sample.file.sealed == permitted;
}

/* 媒体の同期は完了済み。完了記録の前後とも公開までは封印も読み取りも認めない。 */
static bool pending_write(uint8_t serial, ipm_storage_phase_t phase) {
	const ipm_storage_t *file = &sample.file;
	const uint64_t issued = file->registry->volume->issued;
	if (file->phase != phase || ipm_data_extent_synced(file) || !seal_data_file(serial, false) ||
	    !read_data_file(serial + 1, false)) return false;

	return file->registry->volume->issued == issued && file->phase == phase &&
	       file->ticket.serial == 2 && file->version == 1 &&
	       !ipm_storage_visible(file, file->file, 1) && !ipm_storage_visible(file, file->file, 2);
}

static bool write_data_file(void) {
	static const char write[] = "::ea::core::file_write";
	const uint8_t args[] = {0x84, 0x82, 3, 1, 0, 0x19, 2, 0, 0x82, 4, 1};
	ipm_storage_t *file = &sample.file;

	/* 初期内容を媒体から採用しない。前回の更新が残っていればここで止める。 */
	memset(sample.input, '0', sizeof(sample.input));
	if (!measure_sample(sample.input, sizeof(sample.input), sample.digest.bytes) ||
	    ipm_storage_visible(file, file->file, 1) || ipm_data_extent_synced(file) ||
	    !read_data_file(1, true) || !ipm_data_extent_synced(file) ||
	    !ipm_storage_visible(file, file->file, 1)) return false;

	/* 同じ権限でも、同期済みの初期版は封印対象に含めない。 */
	if (!seal_data_file(12, false)) return false;

	memset(sample.input, 'B', sizeof(sample.input));
	if (!file_request(2, 8, write, sizeof(write) - 1, args, sizeof(args), IpmEa01InProgress, IpmEa01OutcomeNone) ||
	    !pending_write(3, IpmStorageWriting) ||
	    !ipm_storage_observe(file, file->adapter, &file->ticket, IpmStorageBlock, true) ||
	    !pending_write(5, IpmStorageRecorded) ||
	    !ipm_storage_publish(file) || !ipm_storage_visible(file, file->file, 2)) return false;

	/* 公開後も拒否済みの要求番号では再評価しない。新規の要求だけを受け付ける。 */
	if (!seal_data_file(3, false) || !read_data_file(4, false) ||
	    !seal_data_file(5, false) || !read_data_file(6, false)) return false;

	static const char seal[] = "::ea::core::file_seal";
	const uint8_t target[] = {0x81, 0x82, 3, 1};
	const uint64_t issued = file->registry->volume->issued;
	if (!ipm_data_extent_synced(file) || !seal_data_file(12, false) ||
	    !file_request(7, 8, seal, sizeof(seal) - 1, target, sizeof(target),
			  IpmEa01NotIssued, IpmEa01OutcomeFailure) || file->sealed ||
	    !seal_data_file(8, true) || !seal_data_file(8, true) ||
	    !file_request(9, 9, seal, sizeof(seal) - 1, target, sizeof(target),
			  IpmEa01NotIssued, IpmEa01OutcomeFailure)) return false;

	return file->sealed && file->registry->volume->issued == issued && read_data_file(10, true) &&
	       file_request(11, 8, write, sizeof(write) - 1, args, sizeof(args),
			    IpmEa01NotIssued, IpmEa01OutcomeFailure);
}

#endif
