/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/data_volume.h"
#include "framework/test.h"
#include <string.h>

#ifdef IPM_TEST_POSIX
#include <stdio.h>
#include <unistd.h>
#endif

static const ipm_device_contract_t contract = {
	.group = {1, 2}, .driver = {2, 1}, .profile = {3, 1},
	.members = {{1}}, .expires = 100,
};
static const ipm_data_policy_t policy = {
	.client = {1, 1}, .adapter = {2, 1}, .group = {1, 2},
	.boot_epoch = 42, .first = 8, .sectors = 24, .rights = IpmDataRead | IpmDataWrite | IpmDataFlush,
};
static const ipm_data_request_t write_last = {1, 24, 8, IpmDataWrite};
static ipm_device_table_t table;
static ipm_data_volume_t volume;

static const ipm_device_lease_t *fresh_lease(void) {
	table = (ipm_device_table_t){0};
	return ipm_device_issue(&table, &contract, &contract, 1);
}

static void setup(void) {
	volume = (ipm_data_volume_t){0};
	const ipm_device_lease_t *lease = fresh_lease();
	Assert(ipm_data_open(&volume, &policy, &table, lease, 1));
}

static void final_exchange(const ipm_data_policy_t *fixed, const uint8_t *inventory, size_t size) {
	ipm_device_table_t separate = {0};
	const ipm_device_lease_t *lease = ipm_device_bind_data(&separate, inventory, size);
	ipm_data_volume_t last = {0};
	Assert(ipm_data_open(&last, fixed, &separate, lease, 0));
	uint8_t frame[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [16] = 1, [24] = 24, [32] = 8, [36] = 2, [40] = 43,
	};
	for (size_t i = 48; i < sizeof(frame); ++i) frame[i] = 0xff;

	/* 完了報告を受け付けられない場合、発行番号も媒体も消費しない。 */
	last.exchange = UINT64_MAX - 1;
	Assert(!ipm_data_dispatch(&last, frame, sizeof(frame)));
	Assert(!last.issued && !last.pending.serial && last.exchange == UINT64_MAX - 1);

	/* 別の受付先では残り二件から申請し、最後の枠を本来の報告に残す。 */
	separate = (ipm_device_table_t){0};
	lease = ipm_device_bind_data(&separate, inventory, size);
	ipm_data_volume_t pair = {0};
	Assert(ipm_data_open(&pair, fixed, &separate, lease, 0));
	pair.exchange = UINT64_MAX - 2;
	frame[48] = 0xfe;
	Assert(ipm_data_dispatch(&pair, frame, sizeof(frame)));
	frame[48] = 0xff;
	Assert(!ipm_data_dispatch(&pair, frame, sizeof(frame)));
	frame[1] = 2;
	frame[2] = 1;
	Assert(!ipm_data_dispatch(&pair, frame, sizeof(frame)));
	Assert(pair.exchange == UINT64_MAX - 1 && pair.pending.serial == 1);
	frame[4] = 2;
	Assert(ipm_data_dispatch(&pair, frame, sizeof(frame)));
	Assert(pair.exchange == UINT64_MAX && !pair.pending.serial);
	frame[48] = 0;
	Assert(!ipm_data_dispatch(&pair, frame, sizeof(frame)));
}

static void inventory_and_frames(void) {
	uint8_t inventory[48] = {
		4, 3, 7, 1, 24, 0, 0xf4, 0x1a, 0x42, 0x10,
		[12] = 2, [16] = 1, [34] = 4, [40] = 1, [44] = 1,
	};
	table = (ipm_device_table_t){0};
	for (size_t i = 0; i < sizeof(inventory); ++i) {
		if (i == 2) continue;
		inventory[i] ^= 1;
		Assert(!ipm_device_bind_data(&table, inventory, sizeof(inventory)));
		inventory[i] ^= 1;
	}
	Assert(!ipm_device_bind_block(&table, inventory, 24));
	const ipm_device_lease_t *lease = ipm_device_bind_data(&table, inventory, sizeof(inventory));
	ipm_data_policy_t fixed = policy;
	fixed.group.generation = 1;
	volume = (ipm_data_volume_t){0};
	Assert(ipm_data_open(&volume, &fixed, &table, lease, 0));

	uint8_t frame[IpmDataFrameSize] = {
		2, 1, [4] = 1, [8] = 1, [16] = 1, [24] = 24, [32] = 8, [36] = 2, [40] = 42, [48] = 1,
	};
	Assert(!ipm_data_dispatch(&volume, frame, 40));
	frame[12] = 1;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	frame[12] = 0;
	frame[40] = 41;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(!volume.exchange && !volume.issued);
	frame[40] = 42;
	Assert(ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	frame[1] = 2;
	frame[2] = 1;
	frame[48] = 2;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(volume.exchange == 2 && volume.pending.serial == 1);
	frame[4] = 2;
	frame[48] = 3;
	frame[40] = 41;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(volume.exchange == 2 && volume.pending.serial == 1);
	frame[40] = 42;
	Assert(ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));

	/* 再構築した受付先では、前回の先頭要求や完了報告を再利用できない。 */
	volume = (ipm_data_volume_t){0};
	table = (ipm_device_table_t){0};
	lease = ipm_device_bind_data(&table, inventory, sizeof(inventory));
	fixed.boot_epoch = 0;
	Assert(!ipm_data_open(&volume, &fixed, &table, lease, 0));
	fixed.boot_epoch = 43;
	Assert(ipm_data_open(&volume, &fixed, &table, lease, 0));
	frame[1] = frame[4] = frame[48] = 1;
	frame[2] = 0;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	frame[40] = 43;
	Assert(ipm_data_dispatch(&volume, frame, sizeof(frame)));
	frame[1] = frame[4] = frame[48] = 2;
	frame[2] = 1;
	frame[40] = 42;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(volume.pending.serial == 1 && volume.exchange == 1);
	frame[40] = 43;
	Assert(ipm_data_dispatch(&volume, frame, sizeof(frame)));
	final_exchange(&fixed, inventory, sizeof(inventory));

	/* 正しい送信元でも未定義の結果を失敗の証拠にはしない。 */
	frame[1] = frame[4] = 1;
	frame[2] = 0;
	frame[16] = 2;
	frame[48] = 3;
	Assert(ipm_data_dispatch(&volume, frame, sizeof(frame)));
	frame[1] = frame[4] = frame[2] = 2;
	frame[48] = 4;
	Assert(!ipm_data_dispatch(&volume, frame, sizeof(frame)));
	Assert(volume.stopped && !volume.reported_failure && volume.pending.serial == 2);
	Assert(volume.last_write == 1 && !volume.flushed_write);
}

enum directory_fault { NoFault, WrongBase, MissingFlush, WrongReadback, WrongExtent };
static enum directory_fault fault;
static unsigned rejections;
static uint8_t page[4096], media[4096], candidate[4096];
static const uint8_t empty[4096];

static uint64_t report_directory(void) {
	const ipm_data_request_t request = volume.pending;
	memset(page, 0, sizeof(page));
	page[0] = 2;
	page[1] = 2;
	page[2] = 1;
	page[4] = 2;
	page[8] = 1;
	page[16] = request.serial;
	page[24] = request.lba;
	page[25] = request.lba >> 8;
	page[26] = request.lba >> 16;
	page[32] = request.sectors;
	page[36] = request.operation;
	page[40] = 42;
	page[48] = volume.exchange + 1;
	if (fault == WrongExtent && request.operation == IpmDataWrite) page[24] ^= 1;
	return DataSubmit;
}

static uint64_t directory_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c) {
	Assert(c == volume.exchange);
	if (number == DataFileRejected) {
		Assert(volume.stopped && a == volume.issued && b == policy.boot_epoch);
		rejections++;
		return 0;
	}
	if (number == DataDefer) return 0;
	if (number == DataResume) return DataSubmit;
	if (number == DataMetadataRead) return report_directory();

	if (number == DataDecide) {
		Assert(b == policy.boot_epoch);
		if (!a) return 1;
		if (volume.issued == 1) memset(page, 0, sizeof(page));
		if (volume.issued == 2 || volume.issued == 5) memcpy(page, media, sizeof(page));
		if (volume.issued == 5 && fault == WrongReadback) page[4095] ^= 1;
		if (volume.pending.operation != IpmDataFlush) return 0;
		return fault == MissingFlush ? 1 : report_directory();
	}

	Assert(a == volume.pending.serial && a == volume.issued);
	Assert(b == ((UINT64_C(8) << 32) | (IpmDataSectors - 8)));
	Assert(!ipm_data_replace_directory(&volume, empty, candidate));
	if (number == DataFileWrite) {
		Assert(a == 3 && !memcmp(page, candidate, sizeof(page)));
		memcpy(media, page, sizeof(page));
	} else {
		Assert(number == DataFileRead && (a == 2 || a == 5));
	}
	return report_directory();
}

static void directory_round_trip(void) {
	const uint8_t inventory[48] = {
		4, 3, 7, 1, 24, 0, 0xf4, 0x1a, 0x42, 0x10,
		[12] = 2, [16] = 1, [34] = 4, [40] = 1, [44] = 1,
	};
	const ipm_data_metadata_t range = {.offset = 1028, .size = 4};
	ipm_data_policy_t fixed = policy;
	fixed.group.generation = 1;
	fixed.first = 0;
	fixed.sectors = IpmDataSectors - IpmDirectorySectors;
	fixed.directory_reserved = true;
	fixed.metadata = &range;
	fixed.metadata_count = 1;
	fixed.call = directory_call;
	fixed.page = page;
	candidate[4095] = 42;

	for (fault = NoFault; fault <= WrongExtent; ++fault) {
		table = (ipm_device_table_t){0};
		volume = (ipm_data_volume_t){0};
		rejections = 0;
		memset(media, 0, sizeof(media));
		if (fault == WrongBase) media[0] = 1;

		const ipm_device_lease_t *lease = ipm_device_bind_data(&table, inventory, sizeof(inventory));
		Assert(ipm_data_open(&volume, &fixed, &table, lease, 0));
		Assert(!ipm_data_replace_directory(&volume, empty, candidate));
		Assert(ipm_data_verify_metadata(&volume));
		Assert(!ipm_data_replace_directory(&volume, page, candidate));
		Assert(!ipm_data_replace_directory(&volume, empty, page + 1));
		Assert(!ipm_data_replace_directory(&volume, empty, (const uint8_t *)&volume));
		Assert(!ipm_data_replace_directory(&volume, empty, empty));
		Assert(volume.issued == 1);

		Assert(ipm_data_replace_directory(&volume, empty, candidate) == (fault == NoFault));
		Assert(volume.stopped == (fault != NoFault));
		Assert(rejections == (fault == WrongBase || fault == WrongReadback));
		Assert(!volume.busy && !memcmp(page, empty, sizeof(page)));
		if (fault == WrongBase) Assert(volume.issued == 2 && !volume.last_write);
		if (fault == MissingFlush) Assert(volume.pending.operation == IpmDataFlush && !volume.flushed_write);
		if (fault == WrongExtent) Assert(!volume.last_write && volume.pending.serial == 3);
		if (fault == NoFault) Assert(volume.issued == 5 && volume.flushed_write == 3);
		if (fault != NoFault) Assert(!ipm_data_replace_directory(&volume, empty, candidate));
	}
}

static void ordinary_io_excludes_directory(void) {
	const ipm_device_lease_t *lease = fresh_lease();
	ipm_data_policy_t limits = policy;
	limits.first = 0;
	limits.sectors = IpmDataSectors - IpmDirectorySectors;
	ipm_data_volume_t disk = {0};
	Assert(ipm_data_open(&disk, &limits, &table, lease, 1));

	const uint64_t end = limits.sectors;
	const ipm_data_request_t denied[] = {
		{1, end, 1, IpmDataRead}, {1, end - 1, 2, IpmDataRead},
		{1, end, 8, IpmDataWrite}, {1, end - 7, 8, IpmDataWrite},
	};
	for (size_t i = 0; i < sizeof(denied) / sizeof(*denied); ++i)
		Assert(!ipm_data_issue(&disk, limits.client, denied[i], 2));
	Assert(!disk.issued && !disk.last_write && !disk.pending.serial);

	const ipm_data_request_t last = {1, end - 8, 8, IpmDataWrite};
	Assert(ipm_data_issue(&disk, limits.client, last, 3));
	Assert(ipm_data_complete(&disk, limits.adapter, last, true, 4));
}

static void policy_must_fit_medium(void) {
	const ipm_device_lease_t *lease = fresh_lease();
	ipm_data_volume_t range = {0};
	ipm_data_policy_t limits = policy;
	limits.first = 262144 - 8;
	limits.sectors = 9;
	Assert(!ipm_data_open(&range, &limits, &table, lease, 1));
	limits.first = 262144;
	limits.sectors = 1;
	Assert(!ipm_data_open(&range, &limits, &table, lease, 1));
	limits.first = UINT64_MAX;
	Assert(!ipm_data_open(&range, &limits, &table, lease, 1));
	limits.first = 1;
	limits.sectors = UINT64_MAX;
	Assert(!ipm_data_open(&range, &limits, &table, lease, 1));

	/* 先頭がゼロでない区画でも最終セクターまでは使用できる。 */
	limits.first = 262144 - 8;
	limits.sectors = 8;
	Assert(ipm_data_open(&range, &limits, &table, lease, 1));
	const ipm_data_request_t end = {1, limits.first, 8, IpmDataWrite};
	Assert(ipm_data_issue(&range, policy.client, end, 2));
	Assert(ipm_data_complete(&range, policy.adapter, end, true, 3));
}

static void extent_and_rights(void) {
	setup();
	const ipm_data_request_t invalid[] = {
		{1, 7, 1, IpmDataRead}, {1, 25, 8, IpmDataWrite}, {1, UINT64_MAX, 2, IpmDataRead},
		{1, 8, 9, IpmDataRead}, {1, 8, 0, IpmDataWrite}, {1, 8, 1, 3},
		{1, 1, 0, IpmDataFlush}, {1, 0, 1, IpmDataFlush}, {0, 8, 1, IpmDataRead},
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
		Assert(!ipm_data_issue(&volume, policy.client, invalid[i], 2));

	Assert(!volume.issued);
	ipm_device_table_t separate = {0};
	const ipm_device_lease_t *lease = ipm_device_issue(&separate, &contract, &contract, 1);
	ipm_data_volume_t read_only = {0};
	ipm_data_policy_t limits = policy;
	limits.rights = IpmDataRead;
	Assert(ipm_data_open(&read_only, &limits, &separate, lease, 1));
	Assert(!ipm_data_issue(&read_only, policy.client, write_last, 2));
	Assert(ipm_data_issue(&read_only, policy.client, (ipm_data_request_t){1, 8, 1, IpmDataRead}, 2));
	Assert(!volume.issued);
}

static void owner_and_sequence(void) {
	setup();
	const ipm_resource_ref_t stale = {1, 2};
	Assert(!ipm_data_issue(&volume, stale, write_last, 2));
	Assert(!ipm_data_issue(&volume, policy.adapter, write_last, 2));
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	Assert(!ipm_data_issue(&volume, policy.client, (ipm_data_request_t){2, 0, 0, IpmDataFlush}, 2));
	Assert(!ipm_data_complete(&volume, policy.client, write_last, true, 3));
	Assert(ipm_data_complete(&volume, policy.adapter, write_last, true, 3));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 3));
	Assert(!ipm_data_issue(&volume, policy.client, write_last, 4));
	volume.issued = UINT64_MAX;
	Assert(!ipm_data_issue(&volume, policy.client, (ipm_data_request_t){0, 8, 1, IpmDataRead}, 4));
}

static void uncertain_result(void) {
	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	ipm_data_request_t other = write_last;
	other.lba--;
	Assert(!ipm_data_complete(&volume, policy.adapter, other, true, 3));
	Assert(volume.stopped && volume.pending.serial == 1);
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 4));
	Assert(!ipm_data_open(&volume, &policy, &table, volume.lease, 4));
	Assert(!volume.reported_failure && !volume.last_write);

	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	other = write_last;
	other.serial++;
	Assert(!ipm_data_complete(&volume, policy.adapter, other, false, 3));
	Assert(volume.stopped && !volume.reported_failure && volume.pending.serial == 1);
	Assert(ipm_data_unflushed_word(&volume, 0) == UINT64_C(0xff000000));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, false, 4));
	Assert(!volume.reported_failure);

	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, false, 3));
	Assert(volume.stopped && volume.reported_failure && volume.pending.serial == 1);
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 4));
	Assert(volume.reported_failure && !volume.last_write);
}

static void flush_covers_only_confirmed_writes(void) {
	const ipm_data_request_t flush = {2, 0, 0, IpmDataFlush};
	const ipm_data_request_t next = {3, 8, 1, IpmDataWrite};
	const ipm_data_request_t read = {4, 8, 1, IpmDataRead};
	const ipm_data_request_t retry = {5, 0, 0, IpmDataFlush};
	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	Assert(ipm_data_complete(&volume, policy.adapter, write_last, true, 3));
	Assert(volume.last_write == 1 && !volume.flushed_write);
	Assert(ipm_data_issue(&volume, policy.client, flush, 4));
	Assert(!volume.flushed_write);
	Assert(ipm_data_complete(&volume, policy.adapter, flush, true, 5));
	Assert(volume.flushed_write == 1);
	Assert(ipm_data_issue(&volume, policy.client, next, 6));
	Assert(ipm_data_complete(&volume, policy.adapter, next, true, 7));
	Assert(ipm_data_issue(&volume, policy.client, read, 8));
	Assert(ipm_data_complete(&volume, policy.adapter, read, true, 9));
	Assert(volume.last_write == 3 && volume.flushed_write == 1);

	/* 同期失敗の後に成功通知を受けても、未同期の書き込みを確定しない。 */
	Assert(ipm_data_issue(&volume, policy.client, retry, 10));
	Assert(!ipm_data_complete(&volume, policy.adapter, retry, false, 11));
	Assert(!ipm_data_complete(&volume, policy.adapter, retry, true, 12));
	Assert(volume.stopped && volume.reported_failure && volume.pending.serial == 5);
	Assert(ipm_data_unflushed_word(&volume, 0) == (UINT64_C(1) << 8));
	Assert(volume.last_write == 3 && volume.flushed_write == 1);
}

static void write_range(ipm_data_volume_t *target, uint64_t lba, uint32_t count) {
	const ipm_data_request_t write = {target->issued + 1, lba, count, IpmDataWrite};
	Assert(ipm_data_issue(target, policy.client, write, 2));
	Assert(ipm_data_complete(target, policy.adapter, write, true, 2));
}

static void unflushed_ranges(void) {
	setup();
	ipm_data_policy_t full = policy;
	full.first = 0;
	full.sectors = IpmDataSectors;
	ipm_device_table_t separate = {0};
	const ipm_device_lease_t *lease = ipm_device_issue(&separate, &contract, &contract, 1);
	ipm_data_volume_t disk = {0};
	Assert(ipm_data_open(&disk, &full, &separate, lease, 1));

	/* 隣接する語と上位表の境界、重複する書き込み、媒体末尾を別々に検査する。 */
	write_range(&disk, 60, 8);
	write_range(&disk, 62, 8);
	write_range(&disk, 4095, 2);
	write_range(&disk, IpmDataSectors - 1, 1);
	Assert(ipm_data_unflushed_word(&disk, 0) == (UINT64_C(15) << 60));
	Assert(ipm_data_unflushed_word(&disk, 1) == 63);
	Assert(ipm_data_unflushed_word(&disk, 63) == (UINT64_C(1) << 63));
	Assert(ipm_data_unflushed_word(&disk, 64) == 1);
	Assert(ipm_data_unflushed_word(&disk, IpmDataWords - 1) == (UINT64_C(1) << 63));
	Assert(!ipm_data_unflushed_word(&disk, IpmDataWords));
	Assert(!ipm_data_unflushed_word(&volume, 0));

	const ipm_data_request_t flush = {5, 0, 0, IpmDataFlush};
	Assert(ipm_data_issue(&disk, policy.client, flush, 2));
	Assert(ipm_data_unflushed_word(&disk, 1) == 63);
	Assert(ipm_data_complete(&disk, policy.adapter, flush, true, 2));

	/* 同期前と同じ語、同じ上位表の別の語を再使用しても旧範囲を復活させない。 */
	write_range(&disk, 1, 1);
	write_range(&disk, 4096 + 64, 1);
	for (size_t i = 0; i < IpmDataWords; ++i) {
		const uint64_t expected = i == 0 ? 2 : i == 65 ? 1 : 0;
		Assert(ipm_data_unflushed_word(&disk, i) == expected);
	}

	for (uint64_t lba = 0; lba < IpmDataSectors; lba += 8) write_range(&disk, lba, 8);
	ipm_data_stop(&disk);
	for (size_t i = 0; i < IpmDataWords; ++i)
		Assert(ipm_data_unflushed_word(&disk, i) == UINT64_MAX);
}

/* mBoot が旧起動の報告を破棄した場合、IPM には隔離だけが通知される。 */
static void quarantine_without_completion(ipm_data_request_t request) {
	setup();
	write_range(&volume, 8, 1);
	Assert(ipm_data_issue(&volume, policy.client, request, 3));
	const uint64_t affected = request.operation == IpmDataWrite ? UINT64_C(0xff000100) : UINT64_C(0x100);
	Assert(ipm_data_unflushed_word(&volume, 0) == affected);

	ipm_data_stop(&volume);
	Assert(ipm_device_stop(&table, policy.group, volume.original.sequence));
	Assert(ipm_device_quarantine(&table, policy.group, volume.original.sequence));

	/* 失敗も成功も確認していない。停止後の通知では確定位置を動かさない。 */
	Assert(!ipm_data_complete(&volume, policy.adapter, request, false, 4));
	Assert(!ipm_data_complete(&volume, policy.adapter, request, true, 5));
	Assert(!ipm_data_issue(&volume, policy.client, request, 6));
	Assert(volume.stopped && !volume.reported_failure);
	Assert(volume.pending.serial == request.serial && volume.pending.operation == request.operation);
	Assert(volume.pending.lba == request.lba && volume.pending.sectors == request.sectors);
	Assert(volume.last_write == 1 && !volume.flushed_write);
	Assert(ipm_data_unflushed_word(&volume, 0) == affected);
}

static void quarantine_preserves_unconfirmed_io(void) {
	quarantine_without_completion((ipm_data_request_t){2, 24, 8, IpmDataRead});
	quarantine_without_completion((ipm_data_request_t){2, 24, 8, IpmDataWrite});
	quarantine_without_completion((ipm_data_request_t){2, 0, 0, IpmDataFlush});
}

static void uncertain_write_retains_entire_range(void) {
	setup();
	const ipm_data_request_t denied = {1, 7, 2, IpmDataWrite};
	Assert(!ipm_data_issue(&volume, policy.client, denied, 2));
	Assert(!ipm_data_unflushed_word(&volume, 0));
	write_range(&volume, 8, 1);
	const ipm_data_request_t next = {2, 24, 8, IpmDataWrite};
	const uint64_t affected = UINT64_C(0xff000100);
	Assert(ipm_data_issue(&volume, policy.client, next, 2));
	Assert(ipm_data_unflushed_word(&volume, 0) == affected);
	Assert(!ipm_data_complete(&volume, policy.adapter, next, false, 3));
	Assert(!ipm_data_complete(&volume, policy.adapter, next, true, 4));
	Assert(ipm_data_unflushed_word(&volume, 0) == affected);
}

static void delayed_completion_after_regrouping(void) {
	table = (ipm_device_table_t){0};
	volume = (ipm_data_volume_t){0};

	/* 旧機器の消去範囲は機能0と1。機能1と2を別の所有者がまとめて使用する。 */
	ipm_device_contract_t previous = contract;
	previous.group.generation = 1;
	previous.members.words[0] = 3;
	Assert(ipm_device_issue(&table, &previous, &previous, 1));
	Assert(ipm_device_stop(&table, previous.group, 1));
	Assert(ipm_device_retire(&table, previous.group, 1, true, true, true));

	ipm_device_contract_t peer = contract;
	peer.group.id++;
	peer.driver.id++;
	peer.members.words[0] = 6;
	ipm_device_clearance_t proof = {.destination = peer, .after_retirement = 1, .complete = true};
	Assert(ipm_device_reissue(&table, &peer, &peer, &proof, 2));
	proof.destination = contract;
	const ipm_device_lease_t *lease = ipm_device_reissue(&table, &contract, &contract, &proof, 2);
	Assert(ipm_data_open(&volume, &policy, &table, lease, 2));
	Assert(ipm_data_issue(&volume, policy.client, write_last, 3));

	/* 機能2の遅延書き込みで機能0も失効する。通知順に関係なく元の要求を残す。 */
	const ipm_device_set_t delayed = {{4}};
	ipm_device_invalidate(&table, &delayed);
	Assert(lease->phase == IpmDeviceStopping);
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 4));
	Assert(volume.stopped && volume.pending.serial == write_last.serial);
	Assert(!ipm_device_retire(&table, previous.group, 1, true, true, true));
	Assert(ipm_device_quarantine(&table, policy.group, volume.original.sequence));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 5));
	Assert(!ipm_data_issue(&volume, policy.client, write_last, 6));
	Assert(volume.issued == 1 && volume.pending.lba == write_last.lba &&
	       volume.pending.sectors == write_last.sectors && volume.pending.operation == write_last.operation);
}

static void changed_assignment_stays_closed(void) {
	setup();
	ipm_device_lease_t *current = &table.leases[0];
	const ipm_device_lease_t saved = *current;
	current->window_requester++;
	Assert(!ipm_data_issue(&volume, policy.client, write_last, 2));
	*current = saved;
	Assert(volume.stopped && !volume.issued && !ipm_data_issue(&volume, policy.client, write_last, 3));

	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	current->contract.members.words[IpmDeviceWords - 1] |= UINT64_C(1) << 63;
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 3));
	*current = saved;
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 4));
	Assert(volume.stopped && volume.pending.serial == 1 && volume.issued == 1);
}

static void changed_conditions_stop_delivery(void) {
	setup();
	ipm_device_lease_t *current = &table.leases[0];
	uint64_t *changes[] = {&current->contract.access.dma_bytes, &current->contract.expires,
			       &current->cleared_after, &current->sequence, &current->contract.group.generation};
	for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); ++i) {
		setup();
		Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
		++*changes[i];
		Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 3));
		Assert(volume.stopped && volume.pending.serial == 1);
	}
}

static void clock_rollback_stops_delivery(void) {
	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 98));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 97));
	Assert(volume.stopped && volume.pending.serial == 1);
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 99));
}

static void lease_lifetime(void) {
	setup();
	Assert(!ipm_data_issue(&volume, policy.client, write_last, 100));
	Assert(volume.stopped && !ipm_data_issue(&volume, policy.client, write_last, 99));

	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 99));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 100));
	Assert(volume.stopped);

	setup();
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	Assert(ipm_device_stop(&table, policy.group, volume.original.sequence));
	Assert(!ipm_data_complete(&volume, policy.adapter, write_last, true, 3));
	Assert(volume.stopped);
}

#ifdef IPM_TEST_POSIX
static void file_round_trip(void) {
	setup();
	FILE *file = tmpfile();
	Assert(file != NULL);
	unsigned char bytes[4096], result[4096];
	memset(bytes, 0x5a, sizeof(bytes));
	Assert(ipm_data_issue(&volume, policy.client, write_last, 2));
	Assert(pwrite(fileno(file), bytes, sizeof(bytes), 24 * 512) == 4096);
	Assert(ipm_data_complete(&volume, policy.adapter, write_last, true, 3));

	const ipm_data_request_t flush = {2, 0, 0, IpmDataFlush};
	Assert(ipm_data_issue(&volume, policy.client, flush, 4));
	Assert(!volume.flushed_write && volume.last_write == 1);
	Assert(ipm_data_unflushed_word(&volume, 0) == UINT64_C(0xff000000));
	Assert(fsync(fileno(file)) == 0);
	Assert(ipm_data_complete(&volume, policy.adapter, flush, true, 5));

	Assert(volume.flushed_write == 1);
	Assert(!ipm_data_unflushed_word(&volume, 0));
	const ipm_data_request_t read_back = {3, 24, 8, IpmDataRead};
	Assert(ipm_data_issue(&volume, policy.client, read_back, 6));
	Assert(pread(fileno(file), result, sizeof(result), 24 * 512) == 4096);
	Assert(ipm_data_complete(&volume, policy.adapter, read_back, true, 7));
	Assert(!memcmp(bytes, result, sizeof(bytes)));
	Assert(fclose(file) == 0);
}
#endif

int main(void) {
	RunTest(inventory_and_frames);
	RunTest(policy_must_fit_medium);
	RunTest(ordinary_io_excludes_directory);
	RunTest(directory_round_trip);
	RunTest(extent_and_rights);
	RunTest(owner_and_sequence);
	RunTest(uncertain_result);
	RunTest(flush_covers_only_confirmed_writes);
	RunTest(unflushed_ranges);
	RunTest(quarantine_preserves_unconfirmed_io);
	RunTest(uncertain_write_retains_entire_range);
	RunTest(changed_assignment_stays_closed);
	RunTest(changed_conditions_stop_delivery);
	RunTest(clock_rollback_stops_delivery);
	RunTest(lease_lifetime);
	RunTest(delayed_completion_after_regrouping);
#ifdef IPM_TEST_POSIX
	RunTest(file_round_trip);
#endif
	return ipm_test_end();
}
