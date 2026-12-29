/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage_fixture.h"
#include "../src/data_volume.h"
#include "../src/clock_page.h"

#ifdef IPM_TEST_POSIX
#include <stdio.h>
#include <unistd.h>
#endif

enum change { None, Revoke, Stop, Remap, NewVersion, NewRecipient, ShortRead, Expire, RemoveLimit, ExtendLimit, ReplaceReader, DetachedScope, StopOnDelivery };

struct reader {
	struct fixture file;
	uint8_t media[10 * IpmStorageBlock], received[IpmStorageLimit];
	unsigned reads, disclosures, deliveries;
	ipm_storage_digest_t digests[10];
	size_t size;
	ipm_storage_delivery_t result;
	enum change change;
	ipm_clock_page_t clock;
#ifdef IPM_TEST_POSIX
	FILE *disk;
#endif
};

static bool check_read(void *context, ipm_storage_boundary_t boundary,
		       const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	struct reader *test = context;
	if (boundary != IpmStorageRead && boundary != IpmStorageDisclose)
		return authorize(context, boundary, submit, ticket);
	if (boundary == IpmStorageDisclose) {
		test->disclosures++;
		if (test->change == NewRecipient) test->file.scope.config.recipient.generation++;
	}
	return submit->authority.id == 7 && submit->authority.generation == 1 &&
	       ticket->recipient.id == 17 && ticket->recipient.generation == 1 && !test->file.revoked;
}

static size_t fetch(void *context, const ipm_storage_ticket_t *ticket, uint8_t *out, size_t size) {
	struct reader *test = context;
	struct fixture *file = &test->file;
	test->reads++;
	Assert(file->storage.phase == IpmStorageReading && ticket->version == file->storage.version);
	Assert(ticket->extent_start == 148 && ticket->first_block == 148 + ticket->offset / IpmStorageBlock);
	Assert(ticket->blocks * IpmStorageBlock == size && out == file->storage.snapshot);
	const uint64_t start = (ticket->first_block - ticket->extent_start) * IpmStorageBlock;
	if (size > sizeof(test->media) || start > sizeof(test->media) - size) return 0;
#ifdef IPM_TEST_POSIX
	if (test->disk) {
		const off_t position = (off_t)(ticket->first_block * IpmStorageBlock);
		const ssize_t n = pread(fileno(test->disk), out, size, position);
		return n < 0 ? 0 : (size_t)n;
	}
#endif
	memcpy(out, test->media + start, size);
	switch (test->change) {
	case Revoke: file->revoked = true; break;
	case Stop: request_pending_stop(file); break;
	case Remap: Assert(!ipm_storage_observe_backing(&file->registry, 0, NULL)); break;
	case NewVersion: file->storage.version++; break;
	case RemoveLimit: file->storage.limit = NULL; break;
	case DetachedScope: file->storage.scope = NULL; break;
	case ReplaceReader: file->storage.reader.deliver = NULL; break;
	case ShortRead: return size - 1;
	case ExtendLimit:
		file->storage.limit->deadline.expires_at++;
		test->clock.sequence++;
		break;
	case Expire:
		test->clock.sequence++;
		test->clock.latest = 20;
		break;
	default: break;
	}
	return size;
}

static ipm_storage_delivery_t deliver(void *context, const ipm_storage_ticket_t *ticket, ipm_cbor_span_t bytes) {
	struct reader *test = context;
	Assert(test->file.storage.phase == IpmStorageDelivering);
	Assert(bytes.len == ticket->length && bytes.data == test->file.storage.snapshot + ticket->offset % IpmStorageBlock);
	Assert(ticket->recipient.id == 17 && ticket->recipient.generation == 1);
	test->deliveries++;
	test->file.ticket = *ticket;
	test->size = bytes.len;
	if (test->change == StopOnDelivery) request_pending_stop(&test->file);
	if (test->result != IpmStorageNotDelivered) memcpy(test->received, bytes.data, bytes.len);
	return test->result;
}

static bool write_media(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct reader *test = context;
	if (!handoff(&test->file, ticket, bytes, size)) return false;
	memcpy(test->media + (ticket->first_block - ticket->extent_start) * IpmStorageBlock, bytes, size);
	return true;
}

static void prepare_reader(struct reader *test) {
	*test = (struct reader){.result = IpmStorageDelivered};
	for (size_t i = 0; i < sizeof(test->media); i++) test->media[i] = (uint8_t)(i % 251 + 1);
	prepare(&test->file, 11, 3);
	partition(&test->file, 128, 128);
	ipm_storage_t *storage = &test->file.storage;
	storage->blocks = 10;
	storage->authorize = check_read;
	storage->handoff = write_media;
	storage->reader = (ipm_storage_reader_t){.fetch = fetch, .deliver = deliver,
		.measure = measure_block, .digests = test->digests, .count = 10};
	for (size_t i = 0; i < storage->reader.count; ++i)
		Assert(measure_block(test->media + i * IpmStorageBlock, IpmStorageBlock, test->digests[i].bytes));
	storage->context = test;
}

static void setup(struct reader *test) {
	prepare_reader(test);
	register_file(&test->file);
}

static void sealed_contents_and_replay(void) {
	struct reader test;
	setup(&test);
	Assert(submit(&test.file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(complete(&test.file, 512, true) && ipm_storage_publish(&test.file.storage));
	Assert(submit(&test.file, 2, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(read_request(&test.file, 3, 7, 511, 7, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.file.ticket.version == 2 && test.file.ticket.blocks == 2 && test.size == 7);
	Assert(test.received[1] == 7 && !memcmp(test.received + 2, (uint8_t[5]){0}, 5));
	Assert(!memcmp(test.received, test.media + 511, 7) && !test.received[7]);
	Assert(read_request(&test.file, 3, 7, 511, 7, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.reads == 1 && test.disclosures == 1 && test.deliveries == 1);
	Assert(submit(&test.file, 4, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(test.file.storage.sealed && test.file.storage.version == 2);
}

static void ranges_and_authority(void) {
	struct reader test;
	setup(&test);
	Assert(read_request(&test.file, 1, 8, 0, 1, 1).phase == IpmEa01NotIssued);
	Assert(read_request(&test.file, 2, 7, 0, 1, 2).phase == IpmEa01NotIssued);
	Assert(read_request(&test.file, 3, 7, UINT64_MAX, 2, 1).phase == IpmEa01NotIssued);
	Assert(read_request(&test.file, 4, 7, 5119, 2, 1).phase == IpmEa01NotIssued);
	Assert(read_request(&test.file, 5, 7, 0, 0, 1).phase == IpmEa01NotIssued);
	Assert(read_request(&test.file, 6, 7, 0, 4097, 1).phase == IpmEa01NotIssued);
	Assert(!test.reads && !test.deliveries);
	Assert(read_request(&test.file, 7, 7, 5119, 1, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.received[0] == test.media[5119] && test.size == 1);
	Assert(read_request(&test.file, 8, 7, 1, 4096, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.size == 4096 && !memcmp(test.received, test.media + 1, 4096));
}

static void recheck_before_disclosure(void) {
	const enum change changes[] = {Revoke, Stop, Remap, NewVersion, NewRecipient, ShortRead, Expire, RemoveLimit, ExtendLimit, ReplaceReader, DetachedScope};
	static const uint8_t zero[sizeof(((ipm_storage_t *)0)->snapshot)];
	for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); ++i) {
		struct reader test;
		setup(&test);
		test.change = changes[i];
		test.clock = (ipm_clock_page_t){.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
			.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
		ipm_time_limit_t limit = {.clock = {.page = &test.clock}, .deadline = {2, 12, 20}};
		if (test.change == Expire || test.change == RemoveLimit || test.change == ExtendLimit)
			test.file.storage.limit = &limit;
		Assert(read_request(&test.file, 1, 7, 11, 32, 1).outcome == IpmEa01OutcomeFailure);
		Assert(test.reads == 1 && !test.deliveries);
		Assert(!memcmp(test.file.storage.snapshot, zero, sizeof(zero)));
		if (test.change == DetachedScope) {
			Assert(!test.file.scope.receiving);
			Assert(test.file.storage.phase == IpmStorageQuarantined);
		}
		if (test.change == Stop) check_stopped_scope(&test.file, IpmEa01ControlStopped);
		if (test.change == Remap) expect_stop(&test.file, IpmEa01ControlQuarantined);
		if (test.change == Expire) Assert(limit.closed);
		if (test.change == ExtendLimit) Assert(limit.clock.sampled == 1 && !limit.closed);
	}
}

static void protected_tables(void) {
	struct reader test;
	prepare_reader(&test);
	struct fixture other;
	prepare(&other, 13, 4);
	ipm_storage_extent_t entries[] = {{.storage = &test.file.storage}, {.storage = &other.storage}};
	ipm_storage_registry_t *registry = &test.file.registry;
	ipm_storage_digest_t tables[12] = {0};
	ipm_storage_reader_t *reader = &test.file.storage.reader;
	memcpy(tables, test.digests, sizeof(test.digests));
	reader->digests = tables;
	other.storage.reader = *reader;
	other.storage.reader.digests = tables + 9;
	other.storage.reader.count = 2;
	Assert(!ipm_storage_register(registry, entries, 2));
	Assert(!test.file.storage.registry && !other.storage.registry);

	other.storage.reader.digests = tables + 10;
	other.storage.reader.count = 1;
	Assert(!ipm_storage_register(registry, entries, 2));
	other.storage.reader.count = 2;
	other.storage.reader.measure = NULL;
	Assert(!ipm_storage_register(registry, entries, 2));
	other.storage.reader.measure = measure_block;
	Assert(ipm_storage_register(registry, entries, 2));
	reader->digests = test.digests;
	Assert(read_request(&test.file, 1, 7, 0, 1, 1).phase == IpmEa01NotIssued);
	Assert(!test.reads);
}

static bool unavailable(const uint8_t *bytes, size_t size, uint8_t *out) {
	(void)bytes;
	(void)size;
	(void)out;
	return false;
}

static void failed_measurement(void) {
	struct reader test;
	prepare_reader(&test);
	test.file.storage.reader.measure = unavailable;
	register_file(&test.file);
	Assert(read_request(&test.file, 1, 7, 0, 1, 1).outcome == IpmEa01OutcomeFailure);
	Assert(!test.deliveries && test.file.storage.phase == IpmStorageQuarantined);

	prepare_reader(&test);
	test.file.storage.reader.measure = unavailable;
	register_file(&test.file);
	Assert(submit(&test.file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(!complete(&test.file, 512, true) && !ipm_storage_publish(&test.file.storage));
	Assert(test.file.storage.version == 1 && test.file.storage.phase == IpmStorageQuarantined);
}

static void stale_or_misdirected_contents(void) {
	struct reader test;
	setup(&test);
	uint8_t previous[IpmStorageBlock];
	memcpy(previous, test.media + IpmStorageBlock, sizeof(previous));
	Assert(submit(&test.file, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(complete(&test.file, 512, true) && ipm_storage_publish(&test.file.storage));
	memcpy(test.media + IpmStorageBlock, previous, sizeof(previous));
	Assert(read_request(&test.file, 2, 7, 512, 1, 1).outcome == IpmEa01OutcomeFailure);
	Assert(!test.deliveries && !test.disclosures && test.file.storage.phase == IpmStorageQuarantined);
	Assert(!ipm_storage_visible(&test.file.storage, test.file.storage.file, 2));

	setup(&test);
	memcpy(test.media, test.media + IpmStorageBlock, IpmStorageBlock);
	Assert(read_request(&test.file, 1, 7, 0, 512, 1).outcome == IpmEa01OutcomeFailure);
	Assert(!test.deliveries && test.file.storage.closed);
}

static void changed_last_block(void) {
	struct reader test;
	setup(&test);
	test.media[9 * IpmStorageBlock - 1] ^= 1;
	Assert(read_request(&test.file, 1, 7, 1, 4096, 1).outcome == IpmEa01OutcomeFailure);
	Assert(!test.deliveries && test.file.storage.phase == IpmStorageQuarantined);
	static const uint8_t zero[sizeof(test.file.storage.snapshot)];
	Assert(!memcmp(test.file.storage.snapshot, zero, sizeof(zero)));
}

static void refused_delivery(void) {
	struct reader test;
	setup(&test);
	test.result = IpmStorageNotDelivered;
	Assert(read_request(&test.file, 1, 7, 0, 32, 1).reason == IpmEa01ReasonDeviceFailure);
	Assert(!test.received[0] && test.file.storage.phase == IpmStorageReady);
	test.result = IpmStorageDelivered;
	Assert(read_request(&test.file, 1, 7, 0, 32, 1).outcome == IpmEa01OutcomeFailure);
	Assert(test.deliveries == 1);
	Assert(read_request(&test.file, 2, 7, 0, 32, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.deliveries == 2 && !memcmp(test.received, test.media, 32));
}

static void lost_delivery_is_not_repeated(void) {
	struct reader test;
	setup(&test);
	test.result = IpmStorageUncertain;
	test.change = StopOnDelivery;
	Assert(read_request(&test.file, 1, 7, 2, 3, 1).phase == IpmEa01IssuedUnknown);
	check_stopped_scope(&test.file, IpmEa01ControlDraining);
	Assert(read_request(&test.file, 1, 7, 2, 3, 1).phase == IpmEa01IssuedUnknown);
	Assert(test.deliveries == 1 && test.reads == 1);
	acknowledge(&test.file, 1, false);
	ipm_storage_ticket_t ticket = test.file.ticket;
	ipm_storage_t *storage = &test.file.storage;
	Assert(!ipm_storage_confirm_read(storage, ticket.adapter, &ticket, IpmStorageDelivered));
	ticket.length++;
	Assert(!ipm_storage_confirm_read(storage, ticket.recipient, &ticket, IpmStorageDelivered));
	ticket = test.file.ticket;
	ticket.version++;
	Assert(!ipm_storage_confirm_read(storage, ticket.recipient, &ticket, IpmStorageDelivered));
	ticket = test.file.ticket;
	ticket.offset++;
	Assert(!ipm_storage_confirm_read(storage, ticket.recipient, &ticket, IpmStorageDelivered));
	Assert(!ipm_storage_observe_backing(&test.file.registry, 0, NULL));
	acknowledge(&test.file, 1, false);
	ticket = test.file.ticket;
	Assert(ipm_storage_confirm_read(storage, ticket.recipient, &ticket, IpmStorageDelivered));
	Assert(!ipm_storage_confirm_read(storage, ticket.recipient, &ticket, IpmStorageDelivered));
	Assert(read_request(&test.file, 1, 7, 2, 3, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.deliveries == 1);
	acknowledge(&test.file, 1, true);
	expect_stop(&test.file, IpmEa01ControlQuarantined);
}

#ifdef IPM_TEST_POSIX
static void temporary_medium(void) {
	struct reader test;
	setup(&test);
	test.disk = tmpfile();
	Assert(test.disk);
	if (!test.disk) return;
	const size_t size = sizeof(test.media);
	Assert(pwrite(fileno(test.disk), test.media, size, 148 * IpmStorageBlock) == (ssize_t)size);
	Assert(fsync(fileno(test.disk)) == 0);
	Assert(read_request(&test.file, 1, 7, 505, 1024, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(test.size == 1024 && !memcmp(test.received, test.media + 505, 1024));
	const uint8_t changed = 0;
	Assert(pwrite(fileno(test.disk), &changed, 1, 148 * IpmStorageBlock) == 1);
	Assert(fsync(fileno(test.disk)) == 0);
	Assert(read_request(&test.file, 2, 7, 505, 1024, 1).outcome == IpmEa01OutcomeFailure);
	Assert(test.deliveries == 1 && test.file.storage.phase == IpmStorageQuarantined);
	Assert(fclose(test.disk) == 0);
}
#endif

/* 4096 バイトをブロック境界の直前から読む。最後の 1 セクターも照合対象。 */
static struct {
	struct fixture *file;
	const uint8_t *media;
	uint8_t page[IpmStorageLimit];
	unsigned step, fault;
} adapter;

static uint64_t read_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c) {
	if (number == DataFileRejected) {
		Assert(adapter.fault == 2 && adapter.step == 4 && a == 2 && b == StorageBootEpoch && c == 2);
		adapter.step++;
		return 1;
	}
	const unsigned step = adapter.step++;
	const unsigned part = step / 2;
	const uint8_t expected[] = {157, 148, 148, 155};
	const bool overlap = adapter.fault == 9;
	Assert(part < (overlap ? 4 : 2));
	const uint8_t sectors = overlap ? (part == 3 ? 3 : part == 1 ? 8 : 1) : (part ? 1 : 8);
	const uint8_t lba = overlap ? expected[part] : (part ? 156 : 148);
	if (!(step % 2)) {
		Assert(number == DataFileRead && a == part + 1 && c == part);
		Assert(b == ((uint64_t)sectors << 32 | lba));
		const uint8_t report[IpmDataFrameSize] = {
			2, 2, 1, [4] = 2, [8] = 1, [16] = (uint8_t)a, [24] = lba, [32] = sectors,
			[36] = IpmDataRead, [40] = StorageBootEpoch, [48] = (uint8_t)a,
		};
		memcpy(adapter.page, report, sizeof(report));
		if (part && adapter.fault == 1) adapter.page[24]--;
		return DataSubmit;
	}

	Assert(number == DataDecide && b == StorageBootEpoch && c == part + 1);
	Assert(a == !(part && adapter.fault == 1));
	memcpy(adapter.page, adapter.media + (lba - 148) * IpmStorageBlock, sectors * IpmStorageBlock);
	if (part && adapter.fault == 2) adapter.page[511] ^= 1;
	if (!part && adapter.fault == 8) request_pending_stop(adapter.file);
	return 0;
}

/* 末尾の先読みと先頭の重複では進まず、未確認部分を含む読み取りで初めて公開する。 */
static void check_prefix(struct fixture *file) {
	ipm_storage_t *storage = &file->storage;
	Assert(!ipm_storage_visible(storage, storage->file, 1));
	Assert(read_request(file, 1, 7, 9 * 512, 1, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(storage->unverified_blocks == 10);
	Assert(read_request(file, 2, 7, 0, 4096, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(storage->unverified_blocks == 2);
	Assert(read_request(file, 3, 7, 0, 1, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(storage->unverified_blocks == 2 && !ipm_storage_visible(storage, storage->file, 1));
	Assert(read_request(file, 4, 7, 7 * 512, 3 * 512, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(!storage->unverified_blocks && ipm_storage_visible(storage, storage->file, 1));
	Assert(submit(file, 5, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess && storage->sealed);
}

static void attached_read(unsigned fault) {
	struct reader test;
	setup(&test);
	adapter.step = 0;
	adapter.fault = fault;
	adapter.media = test.media;
	adapter.file = &test.file;
	ipm_device_table_t devices = {0};
	const ipm_device_contract_t contract = {
		.group = {1, 1}, .driver = {2, 1}, .profile = {IpmDataProfile, 1},
		.members = {{1}}, .expires = UINT64_MAX,
	};
	const ipm_device_lease_t *lease = ipm_device_issue(&devices, &contract, &contract, 0);
	ipm_data_volume_t volume = {0};
	const ipm_data_policy_t policy = {
		.client = {1, 1}, .adapter = {2, 1}, .group = {1, 1}, .boot_epoch = StorageBootEpoch,
		.space = {1, 1}, .files = &test.file.registry, .first = 148, .sectors = fault == 3 ? 8 : fault == 9 ? 10 : 9,
		.rights = fault == 4 ? IpmDataFlush : IpmDataRead,
		.page = adapter.page, .call = fault == 5 ? NULL : read_call,
	};
	Assert(ipm_data_open(&volume, &policy, &devices, lease, 0));
	if (fault == 9) {
		check_prefix(&test.file);
		return;
	}
	if (fault == 6) volume.exchange = UINT64_MAX - 1;
	if (fault == 7) volume.issued = UINT64_MAX - 1;

	const ipm_ea01_result_t result = read_request(&test.file, 1, 7, 511, IpmStorageLimit, 1);
	Assert(!test.reads && !memcmp(adapter.page, (uint8_t[IpmStorageLimit]){0}, IpmStorageLimit));
	Assert(!memcmp(test.file.storage.snapshot, (uint8_t[4608]){0}, sizeof(test.file.storage.snapshot)));
	if (fault == 8) {
		Assert(adapter.step == 2 && volume.issued == 1 && !volume.pending.serial && !volume.stopped);
		Assert(!test.deliveries && result.outcome == IpmEa01OutcomeFailure);
		Assert(test.file.storage.closed);
		return;
	}
	if (fault >= 3) {
		Assert(result.phase == IpmEa01NotIssued && !adapter.step && !test.deliveries);
		return;
	}

	Assert(adapter.step == (fault == 2 ? 5 : 4) && volume.stopped == (fault == 1 || fault == 2));
	if (fault) {
		Assert(!test.deliveries && result.outcome == IpmEa01OutcomeFailure);
		return;
	}
	Assert(test.deliveries == 1 && result.outcome == IpmEa01OutcomeSuccess);
	Assert(test.size == IpmStorageLimit && !memcmp(test.received, test.media + 511, test.size));
	Assert(test.file.storage.unverified_blocks == 1 && !ipm_storage_visible(&test.file.storage, test.file.storage.file, 1));
	Assert(submit(&test.file, 2, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(submit(&test.file, 3, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!test.file.calls && !test.file.storage.sealed);
}

static void attached_reads_use_only_data(void) {
	for (unsigned fault = 0; fault < 10; ++fault) attached_read(fault);
}

int main(void) {
	RunTest(attached_reads_use_only_data);
	RunTest(sealed_contents_and_replay);
	RunTest(ranges_and_authority);
	RunTest(recheck_before_disclosure);
	RunTest(protected_tables);
	RunTest(failed_measurement);
	RunTest(stale_or_misdirected_contents);
	RunTest(changed_last_block);
	RunTest(refused_delivery);
	RunTest(lost_delivery_is_not_repeated);
#ifdef IPM_TEST_POSIX
	RunTest(temporary_medium);
#endif
	return ipm_test_end();
}
