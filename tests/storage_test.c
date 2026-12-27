/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/storage.h"
#include "../src/clock_page.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

#ifdef IPM_TEST_POSIX
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

struct fixture {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t records[8];
	ipm_ea01_control_record_t control;
	uint8_t envelopes[8 * 96];
	uint8_t input[1024];
	ipm_storage_t storage;
	ipm_storage_extent_t extent;
	ipm_storage_registry_t registry;
	ipm_write_ticket_t ticket;
	uint64_t sequence;
	unsigned calls;
	bool lost, revoked, move_on_seal, disconnect;
};

static bool authorize(void *context, ipm_storage_boundary_t boundary,
		      const ipm_ea01_submit_t *submit, const ipm_write_ticket_t *ticket) {
	struct fixture *test = context;
	if (test->revoked || submit->authority.generation != 1) return false;
	if (boundary == IpmStorageSeal) {
		if (test->move_on_seal) test->storage.first_block++;
		return !ticket && submit->authority.id == 9;
	}
	return ticket && submit->authority.id == 8 && ticket->buffer.id == 4;
}

static bool handoff(void *context, const ipm_write_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct fixture *test = context;
	Assert(test->storage.phase == IpmStorageWriting);
	Assert(ticket->first_block == test->storage.backing.base + 21);
	Assert(ticket->blocks == 1 && ticket->input_version == 2);
	Assert(size == 512 && bytes != test->input && !memcmp(bytes, test->input, size));
	test->ticket = *ticket;
	test->calls++;
	if (test->disconnect) Assert(!ipm_storage_observe_backing(&test->registry, 0, NULL));
	return !test->lost;
}

static void prepare(struct fixture *test, uint8_t scope, uint8_t file) {
	*test = (struct fixture){
		.control = {.target = {file, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}},
		.input = {7},
		.storage = {
			.backing = {.space = {1, 1}, .resource = {10, 2}, .blocks = 128},
			.scope = &test->scope, .file = {file, 1}, .medium = {6, 2}, .adapter = {2, 1},
			.buffer = {4, 1}, .first_block = 20, .blocks = 2, .version = 1, .input_version = 2,
			.input = {test->input, sizeof(test->input)}, .authorize = authorize,
			.handoff = handoff, .context = test}};
	const ipm_ea01_scope_config_t config = {
		.scope = {scope, 1}, .owner = {1, 1}, .recipient = {17, 1},
		.records = test->records, .count = 8, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .issue = ipm_storage_issue,
		.context = &test->storage,
		.controls = {&test->control, 1, ipm_storage_close, ipm_storage_stop_status, &test->storage}};
	Assert(ipm_ea01_bind(&test->scope, &config));
}

static void register_file(struct fixture *test) {
	test->extent.storage = &test->storage;
	Assert(ipm_storage_register(&test->registry, &test->extent, 1));
}

static void setup(struct fixture *test) {
	prepare(test, 11, 3);
	register_file(test);
}

static size_t exchange(struct fixture *test, uint16_t kind, const uint8_t *payload, size_t size,
		   uint8_t *reply) {
	uint8_t frame[IpmFrameHeaderSize + 96];
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	return ipm_ea01_receive(&test->scope, source, frame, IpmFrameHeaderSize + size, reply,
				IpmEa01ReplyCapacity);
}

static void submit_request(struct fixture *test, uint64_t serial, uint8_t authority, bool seal,
			   uint64_t offset, uint64_t size, ipm_ea01_result_t *result) {
	const char *name = seal ? "::ea::core::file_seal" : "::ea::core::file_write";
	uint8_t payload[96] = {0x8a, 0x82, (uint8_t)test->scope.config.scope.id,
			       (uint8_t)test->scope.config.scope.generation};
	const size_t width = ipm_write_cbor_uint(payload + 4, serial);
	size_t at = 4 + width;
	payload[at++] = 0;
	payload[at++] = (uint8_t)(0x60 + strlen(name));
	memcpy(payload + at, name, strlen(name));
	at += strlen(name);

	const uint8_t tail[] = {
		1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 17, 1, seal ? 0x81 : 0x84,
		0x82, (uint8_t)test->storage.file.id, 1};
	memcpy(payload + at, tail, sizeof(tail));
	at += sizeof(tail);
	if (!seal) {
		at += ipm_write_cbor_uint(payload + at, offset);
		at += ipm_write_cbor_uint(payload + at, size);
		memcpy(payload + at, (uint8_t[]){0x82, 4, 1}, 3);
		at += 3;
	}

	uint8_t reply[IpmEa01ReplyCapacity] = {0};
	const size_t length = exchange(test, IpmEa01Submit, payload, at, reply);
	const uint8_t *body = reply + IpmFrameHeaderSize;
	if (!result) {
		const uint8_t none[] = {0x83, 1, 0, 0xf6};
		Assert(length == IpmFrameHeaderSize + sizeof(none));
		Assert(!memcmp(body, none, sizeof(none)));
		return;
	}

	Assert(length == IpmFrameHeaderSize + 11 + width);
	Assert(!memcmp(body, (uint8_t[]){0x83, 0, 1, 0x86, 0x82, payload[2], payload[3]}, 7));
	Assert(!memcmp(body + 7, payload + 4, width));
	const uint8_t *fields = body + 7 + width;
	*result = (ipm_ea01_result_t){fields[0], fields[1], fields[2]};
}

static ipm_ea01_result_t submit(struct fixture *test, uint64_t serial, uint8_t authority,
				bool seal, uint64_t offset, uint64_t size) {
	ipm_ea01_result_t result = {0};
	submit_request(test, serial, authority, seal, offset, size, &result);
	return result;
}

static void acknowledge(struct fixture *test, uint64_t through, bool accepted) {
	uint8_t ack[13] = {0x82, 0x82, 11, 1};
	const size_t length = 4 + ipm_write_cbor_uint(ack + 4, through);
	uint8_t reply[IpmEa01ReplyCapacity];
	const uint8_t expected[] = {0x83, 0, 3, accepted ? 0 : 1};
	Assert(exchange(test, IpmEa01Ack, ack, length, reply) == IpmFrameHeaderSize + sizeof(expected));
	Assert(!memcmp(reply + IpmFrameHeaderSize, expected, sizeof(expected)));
}

static bool complete(struct fixture *test, uint64_t written, bool durable) {
	return ipm_storage_observe(&test->storage, test->storage.adapter, &test->ticket, written, durable);
}

static void fill_records(struct fixture *test, uint64_t base) {
	const ipm_write_ticket_t old = test->ticket;
	Assert(submit(test, base + 1, 8, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(submit(test, base + 3, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	if (old.serial)
		Assert(!ipm_storage_observe(&test->storage, test->storage.adapter, &old, 512, true));

	for (uint64_t i = 4; i <= 9; i++)
		Assert(submit(test, base + i, 9, true, 0, 0).phase == IpmEa01NotIssued);

	/* 満杯の新規要求と同じ番号で内容が異なる要求には結果を返さない。 */
	submit_request(test, base + 10, 8, false, 512, 512, NULL);
	submit_request(test, base + 3, 8, false, 0, 512, NULL);
	acknowledge(test, base + 9, false);
	Assert(test->scope.retired_through == base);
	submit_request(test, base + 10, 8, false, 512, 512, NULL);
}

static void recover_records(struct fixture *test, uint64_t base) {
	/* 未使用の番号も回収済みになる。結果不明の書き込みは再発行しない。 */
	acknowledge(test, base + 2, true);
	submit_request(test, base + 1, 8, true, 0, 0, NULL);
	submit_request(test, base + 2, 8, false, 512, 512, NULL);
	Assert(submit(test, base + 3, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(complete(test, 512, true) && !complete(test, 512, true));
	acknowledge(test, base + 9, false);
	Assert(ipm_storage_publish(&test->storage) && !ipm_storage_publish(&test->storage));
	Assert(submit(test, base + 3, 8, false, 512, 512).outcome == IpmEa01OutcomeSuccess);

	/* 空きができれば、満杯で未受理だった番号は新規に使える。 */
	Assert(submit(test, base + 10, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(complete(test, 512, true) && ipm_storage_publish(&test->storage));
	acknowledge(test, base + 10, true);
	acknowledge(test, base + 2, true);
	submit_request(test, base + 3, 8, false, 512, 512, NULL);
	Assert(test->scope.retired_through == base + 10);
}

static void lost_writes_survive_repeated_exhaustion(void) {
	struct fixture test;
	setup(&test);
	test.lost = true;
	for (unsigned round = 0; round < 512; round++) {
		const uint64_t base = 10 * round;
		fill_records(&test, base);
		recover_records(&test, base);
		Assert(test.calls == 2 * (round + 1) && test.storage.version == test.calls + 1);
	}

	acknowledge(&test, UINT64_MAX - 10, true);
	fill_records(&test, UINT64_MAX - 10);
	recover_records(&test, UINT64_MAX - 10);
	submit_request(&test, UINT64_MAX, 8, false, 512, 512, NULL);
	submit_request(&test, 1, 8, false, 512, 512, NULL);
	Assert(test.calls == 1026 && test.storage.version == 1027);
}

static void registration_is_atomic(void) {
	struct fixture a, b;
	prepare(&a, 11, 3);
	prepare(&b, 13, 5);
	ipm_storage_extent_t entries[] = {{.storage = &a.storage}, {.storage = &b.storage}};
	Assert(!ipm_storage_visible(&a.storage, a.storage.file, 1));
	Assert(submit(&a, 1, 8, false, 512, 512).phase == IpmEa01NotIssued);

	const uint64_t invalid[] = {19, 20, 21, UINT64_MAX - 1};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		b.storage.first_block = invalid[i];
		Assert(!ipm_storage_register(&a.registry, entries, 2));
		Assert(!a.registry.count && !a.storage.registry && !b.storage.registry);
	}
	b.storage.first_block = 22;
	b.storage.medium.generation++;
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	b.storage.medium.generation--;
	Assert(ipm_storage_register(&a.registry, entries, 2));
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	Assert(!ipm_storage_register(&b.registry, entries, 2));

	a.lost = true;
	Assert(submit(&a, 2, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(!ipm_storage_visible(&a.storage, a.storage.file, 1));
	Assert(ipm_storage_visible(&b.storage, b.storage.file, 1));
	b.storage.first_block--;
	Assert(!ipm_storage_visible(&b.storage, b.storage.file, 1));
	Assert(submit(&b, 1, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(submit(&b, 2, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(!b.storage.sealed && !b.calls && a.calls == 1);

	b.storage.first_block++;
	Assert(submit(&b, 3, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(!complete(&a, 511, false) && a.storage.phase == IpmStorageQuarantined);
	Assert(b.storage.sealed && ipm_storage_visible(&b.storage, b.storage.file, 1));
}

static void registration_must_survive_until_publication(void) {
	struct fixture test;
	setup(&test);
	ipm_storage_t *file = &test.storage;
	file->slot++;
	Assert(!ipm_storage_visible(file, file->file, 1));
	file->slot--;
	test.scope.config.recipient.generation++;
	Assert(!ipm_storage_visible(file, file->file, 1));
	test.scope.config.recipient.generation--;

	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(complete(&test, 512, true));
	test.registry.count = 0;
	Assert(!ipm_storage_publish(file));
	Assert(file->closed && file->phase == IpmStorageQuarantined && file->version == 1);
	test.registry.count = 1;
	Assert(!ipm_storage_visible(file, file->file, 1) && !ipm_storage_publish(file));
}

static void partition(struct fixture *test, uint64_t base, uint64_t blocks) {
	test->storage.medium.id++;
	test->storage.backing.resource.id++;
	test->storage.backing.base = base;
	test->storage.backing.blocks = blocks;
}

static void registration_distinguishes_media_and_identities(void) {
	struct fixture a, b;
	prepare(&a, 11, 3);
	prepare(&b, 11, 5);
	ipm_storage_extent_t entries[] = {{.storage = &a.storage}, {.storage = &b.storage}};
	partition(&b, 128, 128);
	Assert(!ipm_storage_register(&a.registry, entries, 2));

	prepare(&b, 13, 3);
	partition(&b, 128, 128);
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	prepare(&b, 13, 5);
	partition(&b, 128, 128);
	Assert(ipm_storage_register(&a.registry, entries, 2));
	Assert(submit(&a, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(submit(&b, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(a.ticket.first_block == 21 && b.ticket.first_block == 149);
	Assert(!ipm_storage_observe(&a.storage, a.storage.adapter, &b.ticket, 512, true));
	Assert(complete(&b, 512, true) && ipm_storage_publish(&b.storage));
	Assert(complete(&a, 512, true) && ipm_storage_publish(&a.storage));
}

static void aliases_use_canonical_blocks(void) {
	struct fixture a, b;
	prepare(&a, 11, 3);
	prepare(&b, 13, 5);
	ipm_storage_extent_t entries[] = {{.storage = &a.storage}, {.storage = &b.storage}};
	partition(&b, 16, 8);
	b.storage.adapter.id++;
	b.storage.first_block = 5;
	/* 片方は全体の [20,22)、もう片方は区画内の [5,7) で、実際には 1 ブロック重なる。 */
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	b.storage.first_block = 6;
	b.storage.backing.space.id++;
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	b.storage.backing.space.id--;
	b.storage.backing.space.generation++;
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	b.storage.backing.space.generation--;
	b.storage.backing.resource = a.storage.backing.resource;
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	b.storage.backing.resource.id++;
	Assert(ipm_storage_register(&a.registry, entries, 2));
	Assert(ipm_storage_visible(&b.storage, b.storage.file, 1));

	b.storage.backing.base--;
	Assert(!ipm_storage_visible(&b.storage, b.storage.file, 1));
	Assert(submit(&b, 1, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!b.storage.sealed);
}

static void unresolved_partition_is_never_published(void) {
	struct fixture test;
	prepare(&test, 11, 3);
	ipm_storage_extent_t entry = {.storage = &test.storage};
	ipm_storage_backing_t *map = &test.storage.backing;
	uint64_t *fields[] = {&map->space.id, &map->space.generation, &map->resource.id,
			      &map->resource.generation, &map->blocks};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		const uint64_t saved = *fields[i];
		*fields[i] = 0;
		Assert(!ipm_storage_register(&test.registry, &entry, 1));
		*fields[i] = saved;
	}

	map->blocks = 21;
	Assert(!ipm_storage_register(&test.registry, &entry, 1));
	map->blocks = 22;
	map->base = UINT64_MAX - 21;
	Assert(!ipm_storage_register(&test.registry, &entry, 1));
	map->base--;
	Assert(ipm_storage_register(&test.registry, &entry, 1));
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(test.ticket.first_block == UINT64_MAX - 1);
	map->resource.generation++;
	Assert(!complete(&test, 512, true));
	Assert(test.storage.phase == IpmStorageQuarantined);
}

static void remap_stops_the_whole_space(void) {
	struct fixture a, b;
	prepare(&a, 11, 3);
	prepare(&b, 13, 5);
	partition(&b, 128, 128);
	ipm_storage_extent_t entries[] = {{.storage = &a.storage}, {.storage = &b.storage}};
	Assert(ipm_storage_register(&a.registry, entries, 2));
	Assert(ipm_storage_observe_backing(&a.registry, 1, &b.storage.backing));
	Assert(submit(&b, 1, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(submit(&a, 1, 8, false, 512, 512).phase == IpmEa01InProgress);

	ipm_storage_backing_t moved = b.storage.backing;
	moved.base = 0;
	Assert(!ipm_storage_observe_backing(&a.registry, 1, &moved));
	Assert(!ipm_storage_observe_backing(&a.registry, 1, &moved));
	Assert(!ipm_storage_observe_backing(&a.registry, 1, &b.storage.backing));
	Assert(a.registry.changed && !a.registry.unknown && a.registry.conflict_slot == 1);
	Assert(a.registry.conflict.base == 0 && entries[1].backing.base == 128);
	Assert(b.storage.sealed && !ipm_storage_visible(&b.storage, b.storage.file, 1));
	Assert(ipm_storage_stop_status(&b.storage, b.storage.file) == IpmEa01ControlQuarantined);
	Assert(ipm_storage_stop_status(&a.storage, a.storage.file) == IpmEa01ControlDraining);
	Assert(submit(&a, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	acknowledge(&a, 1, false);

	Assert(!complete(&a, 512, true));
	Assert(ipm_storage_stop_status(&a.storage, a.storage.file) == IpmEa01ControlQuarantined);
	Assert(submit(&a, 1, 8, false, 512, 512).outcome == IpmEa01OutcomeFailure);
	Assert(a.calls == 1 && a.storage.version == 1 && !ipm_storage_publish(&a.storage));
	moved.base++;
	Assert(!ipm_storage_observe_backing(&a.registry, 1, &moved));
	Assert(a.registry.unknown && a.registry.conflict.base == 0);
}

static void disconnect_during_handoff(void) {
	struct fixture test;
	setup(&test);
	test.disconnect = true;
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(test.calls == 1 && test.storage.snapshot[0] == 7);
	acknowledge(&test, 1, false);
	Assert(!complete(&test, 512, true));
	Assert(test.storage.phase == IpmStorageQuarantined && test.storage.version == 1);
}

static void unknown_backing_blocks_publication(void) {
	struct fixture test;
	for (unsigned i = 0; i < 3; ++i) {
		setup(&test);
		Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
		Assert(complete(&test, 512, true));
		ipm_storage_backing_t map = test.storage.backing;
		if (i == 1) map.base = UINT64_MAX;
		Assert(!ipm_storage_observe_backing(&test.registry, i == 2 ? SIZE_MAX : 0, i ? &map : NULL));
		Assert(test.registry.unknown && test.storage.phase == IpmStorageQuarantined);
		Assert(!ipm_storage_publish(&test.storage) && test.storage.version == 1);
		Assert(submit(&test, 1, 8, false, 512, 512).outcome == IpmEa01OutcomeFailure);
		Assert(submit(&test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	}
}

static void seal_waits_for_publication(void) {
	struct fixture test;
	setup(&test);
	ipm_storage_t *file = &test.storage;
	Assert(ipm_storage_visible(file, file->file, 1));
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	test.input[0]++;
	Assert(file->snapshot[0] == 7 && !ipm_storage_visible(file, file->file, 1));
	Assert(submit(&test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!file->sealed && !ipm_storage_publish(file));

	Assert(complete(&test, 512, true));
	Assert(!complete(&test, 512, true));
	Assert(submit(&test, 3, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!file->sealed && file->version == 1 && !ipm_storage_visible(file, file->file, 1));
	Assert(ipm_storage_publish(file) && !ipm_storage_publish(file));
	Assert(ipm_storage_visible(file, file->file, 2));
	Assert(submit(&test, 1, 8, false, 512, 512).outcome == IpmEa01OutcomeSuccess);
	Assert(submit(&test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(submit(&test, 4, 8, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(submit(&test, 5, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(file->sealed && submit(&test, 6, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(test.calls == 1 && file->version == 2);
}

static void seal_requires_unchanged_registration(void) {
	struct fixture test;
	setup(&test);
	test.move_on_seal = true;
	Assert(submit(&test, 1, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!test.storage.sealed && !test.calls);
}

static void deadline_before_publication(void) {
	struct fixture test;
	setup(&test);
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .epoch = 2, .sequence = 1,
		.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {2, 12, 20}};
	ipm_storage_t *storage = &test.storage;
	storage->limit = &limit;
	test.lost = true;
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	page.sequence++;
	page.latest = 20;
	Assert(complete(&test, 512, true));
	Assert(!ipm_storage_publish(storage) && limit.closed);
	Assert(storage->phase == IpmStorageQuarantined && storage->version == 1);
	Assert(!ipm_storage_visible(storage, storage->file, 1));
	Assert(!ipm_storage_visible(storage, storage->file, 2));
	Assert(submit(&test, 1, 8, false, 512, 512).outcome == IpmEa01OutcomeFailure);
	Assert(submit(&test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!storage->sealed && test.calls == 1);
}

static void lost_write_needs_exact_evidence(void) {
	struct fixture test;
	setup(&test);
	test.lost = true;
	ipm_storage_t *file = &test.storage;
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	uint8_t reply[IpmEa01ReplyCapacity];
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 1};
	Assert(exchange(&test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 1);
	Assert(submit(&test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!ipm_storage_observe(file, (ipm_ea01_ref_t){2, 2}, &test.ticket, 512, true));
	ipm_write_ticket_t stale;
	uint64_t *fields[] = {&stale.scope.generation, &stale.file.generation, &stale.medium.generation,
			      &stale.buffer.generation, &stale.serial, &stale.version,
			      &stale.input_version, &stale.first_block, &stale.blocks,
			      &stale.adapter.generation, &stale.extent_start, &stale.extent_blocks,
			      &stale.backing.resource.id, &stale.backing.resource.generation,
			      &stale.backing.space.id, &stale.backing.space.generation,
			      &stale.backing.base, &stale.backing.blocks};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		stale = test.ticket;
		(*fields[i])++;
		Assert(!ipm_storage_observe(file, file->adapter, &stale, 512, true));
	}
	Assert(file->phase == IpmStorageWriting && !file->sealed && test.calls == 1);
	Assert(complete(&test, 512, true) && ipm_storage_publish(file));
	Assert(exchange(&test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 0);
}

static bool replace_input(void *context, ipm_storage_boundary_t boundary,
			  const ipm_ea01_submit_t *submit, const ipm_write_ticket_t *ticket) {
	struct fixture *test = context;
	if (!authorize(context, boundary, submit, ticket) || boundary != IpmStorageWrite) return false;
	if (submit->serial == 1) test->storage.buffer.generation++;
	if (submit->serial == 2) test->storage.input_version++;
	return true;
}

static void input_must_stay_bound_until_handoff(void) {
	for (unsigned serial = 1; serial <= 2; serial++) {
		struct fixture test;
		prepare(&test, 11, 3);
		test.storage.authorize = replace_input;
		register_file(&test);

		Assert(submit(&test, serial, 8, false, 512, 512).phase == IpmEa01NotIssued);
		Assert(!test.calls && test.storage.phase == IpmStorageReady);
		Assert(ipm_storage_visible(&test.storage, test.storage.file, 1));
	}

	/* 引き渡し後の完了は、次の入力ではなく発行済みの写しに対応する。 */
	struct fixture test;
	setup(&test);
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	test.storage.buffer.generation++;
	test.storage.input_version++;
	test.input[0]++;
	Assert(complete(&test, 512, true) && ipm_storage_publish(&test.storage));
	Assert(test.calls == 1 && test.storage.version == 2 && test.storage.snapshot[0] == 7);
}

static void changed_registration_blocks_publication(void) {
	struct fixture test;
	setup(&test);
	ipm_storage_t *file = &test.storage;
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	file->adapter.generation++;
	Assert(!complete(&test, 512, true) && file->phase == IpmStorageWriting);
	Assert(!ipm_storage_observe(file, test.ticket.adapter, &test.ticket, 512, true));
	Assert(file->closed && file->phase == IpmStorageQuarantined);

	setup(&test);
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(complete(&test, 512, true));
	file->first_block++;
	Assert(!ipm_storage_publish(file));
	Assert(file->phase == IpmStorageQuarantined && file->version == test.ticket.version);
}

static void incomplete_write_is_quarantined(void) {
	for (unsigned i = 0; i < 4; i++) {
		struct fixture test;
		setup(&test);
		ipm_storage_t *file = &test.storage;
		Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
		test.revoked = i == 3;
		Assert(complete(&test, i < 2 ? i * 511 : 512, i != 2) == (i == 3));
		Assert(!ipm_storage_publish(file) && !complete(&test, 512, true));
		Assert(file->phase == IpmStorageQuarantined && file->closed);
		Assert(!ipm_storage_visible(file, file->file, 1));
		test.revoked = false;
		Assert(submit(&test, 1, 8, false, 512, 512).outcome == IpmEa01OutcomeFailure);
		Assert(submit(&test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
		Assert(test.calls == 1 && !file->sealed && file->version == 1);
	}
}

static void another_scope_cannot_borrow_the_record(void) {
	struct fixture owner, other;
	setup(&owner);
	setup(&other);
	other.scope.config.scope.generation++;
	other.scope.config.context = &owner.storage;
	Assert(submit(&other, 1, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(!owner.calls && !other.calls);
	Assert(submit(&owner, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(complete(&owner, 512, true) && ipm_storage_publish(&owner.storage));

	Assert(submit(&owner, 2, 8, false, 512, 512).phase == IpmEa01InProgress);
	ipm_write_ticket_t stale = owner.ticket;
	stale.serial--;
	stale.version--;
	Assert(!ipm_storage_observe(&owner.storage, owner.storage.adapter, &stale, 512, true));
	Assert(owner.storage.phase == IpmStorageWriting && owner.storage.version == 2);
	Assert(owner.calls == 2 && !other.calls);
}

static void stop_preserves_seal_and_owner(void) {
	struct fixture test;
	setup(&test);
	Assert(submit(&test, 1, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);

	/* 停止の対象以外に、封印や所有者を書き換える引数は受け付けない。 */
	const uint8_t unseal[] = {0x82, 0x82, 3, 1, 0};
	const uint8_t transfer[] = {0x82, 0x82, 3, 1, 0x82, 4, 1};
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	uint8_t reply[IpmEa01ReplyCapacity];
	exchange(&test, IpmEa01ControlStop, unseal, sizeof(unseal), reply);
	exchange(&test, IpmEa01ControlStop, transfer, sizeof(transfer), reply);
	Assert(!test.control.closed && test.storage.sealed);

	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test.control.closed && test.control.phase == IpmEa01ControlStopped);
	Assert(test.scope.config.owner.id == 1 && test.scope.config.owner.generation == 1);
	Assert(test.storage.sealed && test.storage.version == 1);
	Assert(submit(&test, 2, 8, false, 0, 512).phase == IpmEa01NotIssued && !test.calls);
}

static void extent_and_stop_are_enforced(void) {
	struct fixture test;
	setup(&test);
	Assert(submit(&test, 1, 8, false, UINT64_MAX - 511, 512).phase == IpmEa01NotIssued);
	Assert(submit(&test, 2, 8, false, 512, 1024).phase == IpmEa01NotIssued);
	Assert(submit(&test, 3, 8, false, 1, 512).phase == IpmEa01NotIssued);
	Assert(submit(&test, 4, 8, false, 0, 0).phase == IpmEa01NotIssued);
	Assert(submit(&test, 5, 9, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(submit(&test, 6, 8, false, 512, 512).phase == IpmEa01InProgress);
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlDraining && test.calls == 1);
	Assert(complete(&test, 512, true) && !ipm_storage_publish(&test.storage));
	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test.control.phase == IpmEa01ControlQuarantined);
}

#ifdef IPM_TEST_POSIX
struct disk {
	struct fixture test;
	int fd;
	ssize_t written;
};

static bool write_block(void *context, const ipm_write_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct disk *disk = context;
	disk->test.calls++;
	disk->test.ticket = *ticket;
	if (ticket->first_block != 21 || ticket->blocks != 1 || size != IpmStorageBlock) return false;

	/* 引き渡し通知を失った場合も、完了の観測までは上書きしない。 */
	disk->written = pwrite(disk->fd, bytes, size, (off_t)(ticket->first_block * IpmStorageBlock));
	return false;
}

static void verify_disk(const struct disk *disk, const uint8_t *expected, size_t size) {
	uint8_t actual[3 * IpmStorageBlock];
	Assert(size == sizeof(actual));
	const ssize_t count = pread(disk->fd, actual, sizeof(actual), 20 * IpmStorageBlock);
	Assert(count == (ssize_t)sizeof(actual) && !memcmp(actual, expected, sizeof(actual)));
}

enum write_stage { Partial, BeforeSync, LostReceipt, ClosedDuringWrite, Confirmed };

struct transfer {
	struct fixture test;
	int fd, channel;
	pid_t worker;
	enum write_stage stage;
};

/* 子プロセスが媒体だけを更新する。終了コードは試験の成否であり、完了証拠にはしない。 */
static int transfer_blocks(const struct transfer *run, int channel, const uint8_t *bytes) {
	const off_t at = (off_t)(run->test.ticket.first_block * IpmStorageBlock);
	if (pwrite(run->fd, bytes, IpmStorageBlock, at) != IpmStorageBlock) return 1;
	if (send(channel, "1", 1, MSG_NOSIGNAL) != 1) return 2;

	char next;
	if (read(channel, &next, 1) != 1 || next != '2') return 3;
	if (run->stage == Partial) return 0;
	if (pwrite(run->fd, bytes + IpmStorageBlock, IpmStorageBlock, at + IpmStorageBlock) != IpmStorageBlock)
		return 4;
	if (run->stage == BeforeSync) return 0;
	if (fsync(run->fd)) return 5;
	if (run->stage == LostReceipt) return 0;
	if (send(channel, "D", 1, MSG_NOSIGNAL) != 1) return 6;
	return 0;
}

static bool start_transfer(void *context, const ipm_write_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct transfer *run = context;
	run->test.calls++;
	run->test.ticket = *ticket;
	if (run->test.calls != 1 || ticket->first_block != 20 || ticket->blocks != 2 ||
	    size != 2 * IpmStorageBlock || bytes != run->test.storage.snapshot) return false;

	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return false;
	run->worker = fork();
	if (run->worker == 0) {
		close(pair[0]);
		_exit(transfer_blocks(run, pair[1], bytes));
	}

	close(pair[1]);
	run->channel = pair[0];
	/* 引き渡しの応答を失う。後続の完了通知は別に受け取る。 */
	return false;
}

static void check_extent(const struct transfer *run, bool second) {
	uint8_t expected[4 * IpmStorageBlock], actual[sizeof(expected)];
	memset(expected, 0xa5, sizeof(expected));
	memcpy(expected + IpmStorageBlock, run->test.input, (second ? 2u : 1u) * IpmStorageBlock);
	const ssize_t n = pread(run->fd, actual, sizeof(actual), 19 * IpmStorageBlock);
	Assert(n == (ssize_t)sizeof(actual) && !memcmp(actual, expected, sizeof(expected)));
}

static void check_unpublished(struct fixture *test, uint64_t serial) {
	Assert(submit(test, serial, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!test->storage.sealed && test->storage.version == 1);
	Assert(!ipm_storage_visible(&test->storage, test->storage.file, 1));
	Assert(!ipm_storage_visible(&test->storage, test->storage.file, 2));
	Assert(submit(test, 1, 8, false, 0, 1024).phase == IpmEa01IssuedUnknown);
	Assert(test->calls == 1);
	acknowledge(test, 1, false);
}

static void expect_stop(struct fixture *test, ipm_ea01_control_phase_t phase) {
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(exchange(test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test->control.closed && test->control.phase == phase);
}

static void after_sync(struct transfer *run) {
	struct fixture *test = &run->test;
	Assert(run->stage == Confirmed || run->stage == ClosedDuringWrite);
	Assert(complete(test, 1024, true));
	check_unpublished(test, 4);

	/* 発行済みの書込みは完了しても、閉鎖後に内容版や封印を確定しない。 */
	if (run->stage == ClosedDuringWrite) {
		Assert(!ipm_storage_publish(&test->storage));
		expect_stop(test, IpmEa01ControlQuarantined);
		Assert(test->storage.version == 1 && !test->storage.sealed);
		Assert(!ipm_storage_visible(&test->storage, test->storage.file, 2));
		Assert(submit(test, 5, 9, true, 0, 0).phase == IpmEa01NotIssued);
		return;
	}

	Assert(ipm_storage_publish(&test->storage));
	Assert(submit(test, 5, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(test->storage.sealed && ipm_storage_visible(&test->storage, test->storage.file, 2));
	Assert(submit(test, 6, 8, false, 0, 1024).phase == IpmEa01NotIssued);
	Assert(test->calls == 1);
	check_extent(run, true);
}

static void check_neighbor(struct fixture *neighbor) {
	ipm_storage_t *file = &neighbor->storage;
	Assert(file->sealed && ipm_storage_visible(file, file->file, 1));
	Assert(submit(neighbor, 2, 8, false, 0, 512).phase == IpmEa01NotIssued);
	Assert(!neighbor->calls);
}

static void check_transfer(struct transfer *run, struct fixture *left, struct fixture *right) {
	struct fixture *test = &run->test;
	char message;
	Assert(read(run->channel, &message, 1) == 1 && message == '1');
	check_extent(run, false);
	/* 書き込み途中の 2 ブロックだけを非公開にし、両隣は独立に封印する。 */
	Assert(submit(left, 1, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(submit(right, 1, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	check_unpublished(test, 2);
	Assert(!ipm_storage_publish(&test->storage));
	if (run->stage == ClosedDuringWrite) expect_stop(test, IpmEa01ControlDraining);

	Assert(send(run->channel, "2", 1, MSG_NOSIGNAL) == 1);
	const ssize_t received = read(run->channel, &message, 1);
	int status;
	Assert(waitpid(run->worker, &status, 0) == run->worker && WIFEXITED(status) && !WEXITSTATUS(status));
	check_extent(run, run->stage != Partial);
	check_neighbor(left);
	check_neighbor(right);
	check_unpublished(test, 3);
	Assert(!ipm_storage_publish(&test->storage));

	/* 全量を読み戻せても、同期の通知がなければ版を確定しない。 */
	if (received != 1 || message != 'D') {
		Assert(received == 0 && run->stage != Confirmed && run->stage != ClosedDuringWrite);
		Assert(submit(test, 4, 8, false, 0, 1024).phase == IpmEa01NotIssued);
		Assert(test->calls == 1 && test->storage.phase == IpmStorageWriting);
		return;
	}

	after_sync(run);
}

static void seal_during_transfer(enum write_stage stage) {
	FILE *file = tmpfile();
	Assert(file != NULL);
	if (!file) return;

	struct transfer run = {.fd = fileno(file), .channel = -1, .stage = stage};
	prepare(&run.test, 11, 3);
	run.test.storage.context = &run;
	run.test.storage.handoff = start_transfer;
	struct fixture left, right;
	prepare(&left, 13, 5);
	prepare(&right, 14, 7);
	/* 同じ一時ファイルを全体と部分区画の双方から参照する。 */
	partition(&run.test, 20, 2);
	run.test.storage.first_block = 0;
	left.storage.first_block = 19;
	right.storage.first_block = 22;
	left.storage.blocks = right.storage.blocks = 1;
	ipm_storage_extent_t entries[] = {
		{.storage = &run.test.storage}, {.storage = &right.storage}, {.storage = &left.storage}};
	Assert(ipm_storage_register(&run.test.registry, entries, 3));

	memset(run.test.input, 0x37, IpmStorageBlock);
	memset(run.test.input + IpmStorageBlock, 0x49, IpmStorageBlock);

	uint8_t original[4 * IpmStorageBlock];
	memset(original, 0xa5, sizeof(original));
	Assert(pwrite(run.fd, original, sizeof(original), 19 * IpmStorageBlock) == (ssize_t)sizeof(original));
	Assert(fsync(run.fd) == 0);
	Assert(submit(&run.test, 1, 8, false, 0, 1024).phase == IpmEa01IssuedUnknown);
	Assert(run.worker > 0);
	if (run.worker > 0) check_transfer(&run, &left, &right);
	if (run.channel >= 0) Assert(close(run.channel) == 0);
	Assert(fclose(file) == 0);
}

static void interrupted_media_write(void) {
	seal_during_transfer(Partial);
	seal_during_transfer(BeforeSync);
	seal_during_transfer(LostReceipt);
}

static void closed_media_write(void) {
	seal_during_transfer(ClosedDuringWrite);
}

static void confirmed_media_write(void) {
	seal_during_transfer(Confirmed);
}

static void seal_after_file_sync(void) {
	FILE *file = tmpfile();
	Assert(file != NULL);
	if (!file) return;

	struct disk disk = {.fd = fileno(file), .written = -1};
	struct fixture *test = &disk.test;
	prepare(test, 11, 3);
	test->storage.context = &disk;
	test->storage.handoff = write_block;
	register_file(test);

	uint8_t expected[3 * IpmStorageBlock];
	memset(expected, 0xa5, sizeof(expected));
	Assert(pwrite(disk.fd, expected, sizeof(expected), 20 * IpmStorageBlock) == (ssize_t)sizeof(expected));
	for (size_t i = 0; i < IpmStorageBlock; i++)
		test->input[i] = (uint8_t)i;
	memcpy(expected + IpmStorageBlock, test->input, IpmStorageBlock);

	Assert(submit(test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	memset(test->input, 0, sizeof(test->input));
	Assert(submit(test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(submit(test, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!ipm_storage_visible(&test->storage, test->storage.file, 1));
	Assert(test->calls == 1 && disk.written == IpmStorageBlock);

	const bool synced = fsync(disk.fd) == 0;
	Assert(synced && complete(test, (uint64_t)disk.written, synced));
	Assert(submit(test, 3, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(ipm_storage_publish(&test->storage));
	Assert(submit(test, 4, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	Assert(submit(test, 5, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(test->calls == 1 && test->storage.version == 2 && test->storage.sealed);
	verify_disk(&disk, expected, sizeof(expected));
	Assert(fclose(file) == 0);
}
#endif

int main(void) {
#ifdef IPM_TEST_POSIX
	RunTest(interrupted_media_write);
	RunTest(closed_media_write);
	RunTest(confirmed_media_write);
	RunTest(seal_after_file_sync);
#endif
	RunTest(lost_writes_survive_repeated_exhaustion);
	RunTest(registration_is_atomic);
	RunTest(registration_distinguishes_media_and_identities);
	RunTest(registration_must_survive_until_publication);
	RunTest(aliases_use_canonical_blocks);
	RunTest(unresolved_partition_is_never_published);
	RunTest(remap_stops_the_whole_space);
	RunTest(disconnect_during_handoff);
	RunTest(unknown_backing_blocks_publication);
	RunTest(seal_waits_for_publication);
	RunTest(seal_requires_unchanged_registration);
	RunTest(deadline_before_publication);
	RunTest(lost_write_needs_exact_evidence);
	RunTest(input_must_stay_bound_until_handoff);
	RunTest(changed_registration_blocks_publication);
	RunTest(incomplete_write_is_quarantined);
	RunTest(another_scope_cannot_borrow_the_record);
	RunTest(stop_preserves_seal_and_owner);
	RunTest(extent_and_stop_are_enforced);
	return ipm_test_end();
}
