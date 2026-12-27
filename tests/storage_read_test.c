/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage_fixture.h"
#include "../src/clock_page.h"

#ifdef IPM_TEST_POSIX
#include <stdio.h>
#include <unistd.h>
#endif

enum change { None, Revoke, Stop, Remap, NewVersion, NewRecipient, ShortRead, Expire, RemoveLimit, ReplaceReader, StopOnDelivery };

struct reader {
	struct fixture file;
	uint8_t media[10 * IpmStorageBlock], received[IpmStorageLimit];
	unsigned reads, disclosures, deliveries;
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
	Assert(ticket->length == size && out == file->storage.snapshot);
	if (size > sizeof(test->media) || ticket->offset > sizeof(test->media) - size) return 0;
#ifdef IPM_TEST_POSIX
	if (test->disk) {
		const off_t start = (off_t)(ticket->extent_start * IpmStorageBlock + ticket->offset);
		const ssize_t n = pread(fileno(test->disk), out, size, start);
		return n < 0 ? 0 : (size_t)n;
	}
#endif
	memcpy(out, test->media + ticket->offset, size);
	switch (test->change) {
	case Revoke: file->revoked = true; break;
	case Stop: expect_stop(file, IpmEa01ControlDraining); break;
	case Remap: Assert(!ipm_storage_observe_backing(&file->registry, 0, NULL)); break;
	case NewVersion: file->storage.version++; break;
	case RemoveLimit: file->storage.limit = NULL; break;
	case ReplaceReader: file->storage.reader.deliver = NULL; break;
	case ShortRead: return size - 1;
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
	Assert(bytes.len == ticket->length && bytes.data == test->file.storage.snapshot);
	Assert(ticket->recipient.id == 17 && ticket->recipient.generation == 1);
	test->deliveries++;
	test->file.ticket = *ticket;
	test->size = bytes.len;
	if (test->change == StopOnDelivery) expect_stop(&test->file, IpmEa01ControlDraining);
	if (test->result != IpmStorageNotDelivered) memcpy(test->received, bytes.data, bytes.len);
	return test->result;
}

static bool write_media(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct reader *test = context;
	if (!handoff(&test->file, ticket, bytes, size)) return false;
	memcpy(test->media + (ticket->first_block - ticket->extent_start) * IpmStorageBlock, bytes, size);
	return true;
}

static void setup(struct reader *test) {
	*test = (struct reader){.result = IpmStorageDelivered};
	for (size_t i = 0; i < sizeof(test->media); i++) test->media[i] = (uint8_t)(i % 251 + 1);
	prepare(&test->file, 11, 3);
	partition(&test->file, 128, 128);
	ipm_storage_t *storage = &test->file.storage;
	storage->blocks = 10;
	storage->authorize = check_read;
	storage->handoff = write_media;
	storage->reader = (ipm_storage_reader_t){fetch, deliver};
	storage->context = test;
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
	const enum change changes[] = {Revoke, Stop, Remap, NewVersion, NewRecipient, ShortRead, Expire, RemoveLimit, ReplaceReader};
	static const uint8_t zero[IpmStorageLimit];
	for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); ++i) {
		struct reader test;
		setup(&test);
		test.change = changes[i];
		test.clock = (ipm_clock_page_t){.version = IpmClockVersion, .epoch = 2, .sequence = 1,
			.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
		ipm_time_limit_t limit = {.clock = {.page = &test.clock}, .deadline = {2, 12, 20}};
		if (test.change == Expire || test.change == RemoveLimit) test.file.storage.limit = &limit;
		Assert(read_request(&test.file, 1, 7, 11, 32, 1).outcome == IpmEa01OutcomeFailure);
		Assert(test.reads == 1 && !test.deliveries);
		Assert(!memcmp(test.file.storage.snapshot, zero, sizeof(zero)));
		if (test.change == Stop) expect_stop(&test.file, IpmEa01ControlStopped);
		if (test.change == Remap) expect_stop(&test.file, IpmEa01ControlQuarantined);
		if (test.change == Expire) Assert(limit.closed);
	}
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
	Assert(fclose(test.disk) == 0);
}
#endif

int main(void) {
	RunTest(sealed_contents_and_replay);
	RunTest(ranges_and_authority);
	RunTest(recheck_before_disclosure);
	RunTest(refused_delivery);
	RunTest(lost_delivery_is_not_repeated);
#ifdef IPM_TEST_POSIX
	RunTest(temporary_medium);
#endif
	return ipm_test_end();
}
