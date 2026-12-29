/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage_fixture.h"
#include "../src/clock_page.h"

#ifdef IPM_TEST_POSIX
#include <pthread.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static void setup(struct fixture *test) {
	prepare(test, 11, 3);
	register_file(test);
}

static void fill_records(struct fixture *test, uint64_t base) {
	const ipm_storage_ticket_t old = test->ticket;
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

static void registration_requires_private_records(void) {
	struct fixture a, b;
	prepare(&a, 11, 3);
	prepare(&b, 13, 5);
	b.storage.first_block = 22;
	ipm_storage_extent_t entries[] = {{.storage = &a.storage}, {.storage = &b.storage}};

	/* 媒体上では隣接していても、受付記録と要求本文は別々に保持する。 */
	b.scope.config.records = a.records;
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	b.scope.config.records = b.records;

	b.scope.config.envelopes = a.envelopes + 1;
	b.scope.config.envelope_capacity = sizeof(a.envelopes) - 1;
	Assert(!ipm_storage_register(&a.registry, entries, 2));
	Assert(!a.registry.count && !a.storage.registry && !b.storage.registry);

	b.scope.config.envelopes = b.envelopes;
	b.scope.config.envelope_capacity = sizeof(b.envelopes);
	Assert(ipm_storage_register(&a.registry, entries, 2));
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

static void changed_file_mapping_blocks_publication(void) {
	for (unsigned change = 0; change < 7; ++change) {
		struct fixture test;
		setup(&test);
		ipm_storage_t *file = &test.storage;
		const ipm_storage_mapping_t original = {
			.backing = file->backing, .file = file->file, .medium = file->medium,
			.first_block = file->first_block, .blocks = file->blocks,
		};
		Assert(ipm_storage_observe_mapping(&test.registry, 0, &original));
		Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
		Assert(complete(&test, 512, true));

		ipm_storage_mapping_t moved = original;
		switch (change) {
		case 0: moved.first_block++; break;
		case 1: moved.blocks--; break;
		case 2: moved.file.generation++; break;
		case 3: moved.medium.generation++; break;
		case 4: moved.first_block = UINT64_MAX; break;
		case 5: moved.blocks = 0; break;
		case 6: moved.file.id = 0; break;
		}
		Assert(!ipm_storage_observe_mapping(&test.registry, 0, &moved));
		Assert(!ipm_storage_observe_mapping(&test.registry, 0, &moved));
		Assert(!ipm_storage_observe_mapping(&test.registry, 0, &original));
		Assert(!ipm_storage_observe_backing(&test.registry, 0, &original.backing));
		Assert(test.registry.changed && test.registry.unknown == (change >= 4));
		Assert(test.registry.conflict.first_block == moved.first_block);
		Assert(!ipm_storage_publish(file) && file->version == 1 && file->closed);
		Assert(file->phase == IpmStorageQuarantined);
		Assert(submit(&test, 2, 8, false, 512, 512).phase == IpmEa01NotIssued);
		Assert(test.calls == 1);
	}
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
	Assert(a.registry.conflict.backing.base == 0 && entries[1].backing.base == 128);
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
	Assert(a.registry.unknown && a.registry.conflict.backing.base == 0);
}

#ifdef IPM_TEST_CONCURRENCY
struct paused_write {
	struct fixture file;
	pthread_barrier_t pause;
};

static bool hold_write(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct paused_write *transfer = context;
	Assert(handoff(context, ticket, bytes, size));
	pthread_barrier_wait(&transfer->pause);
	pthread_barrier_wait(&transfer->pause);
	return true;
}

static void *write_while_moving(void *context) {
	struct paused_write *transfer = context;
	Assert(submit(&transfer->file, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	return NULL;
}

static void remap_while_writing(void) {
	struct paused_write transfer;
	struct fixture *file = &transfer.file, peer;
	prepare(file, 11, 3);
	prepare(&peer, 13, 5);
	partition(&peer, 128, 128);
	file->storage.handoff = hold_write;
	ipm_storage_extent_t entries[] = {{.storage = &file->storage}, {.storage = &peer.storage}};
	Assert(ipm_storage_register(&file->registry, entries, 2));

	pthread_t writer;
	Assert(!pthread_barrier_init(&transfer.pause, NULL, 2));
	Assert(!pthread_create(&writer, NULL, write_while_moving, &transfer));
	pthread_barrier_wait(&transfer.pause);

	/* 別区画の観測で全体を閉じる。送出側の記録は受付を返すまで変更しない。 */
	request_pending_stop(file);
	Assert(!ipm_storage_observe_backing(&file->registry, 1, NULL));
	Assert(!file->storage.closed && file->storage.phase == IpmStorageWriting);
	check_stopped_scope(&peer, IpmEa01ControlQuarantined);
	Assert(submit(&peer, 1, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(!peer.storage.sealed);

	pthread_barrier_wait(&transfer.pause);
	Assert(!pthread_join(writer, NULL));
	Assert(!pthread_barrier_destroy(&transfer.pause));
	check_stopped_scope(file, IpmEa01ControlDraining);
	Assert(submit(file, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);
	Assert(file->calls == 1 && !complete(file, 512, true));
	check_stopped_scope(file, IpmEa01ControlQuarantined);
	Assert(file->storage.version == 1 && !ipm_storage_publish(&file->storage));
}

struct observation {
	ipm_storage_registry_t *registry;
	ipm_storage_backing_t map;
	pthread_barrier_t *start;
};

static void *move_partition(void *context) {
	struct observation *event = context;
	pthread_barrier_wait(event->start);
	Assert(!ipm_storage_observe_backing(event->registry, 0, &event->map));
	return NULL;
}

static void competing_remaps(void) {
	pthread_barrier_t start;
	Assert(!pthread_barrier_init(&start, NULL, 2));
	for (unsigned i = 0; i < 128; ++i) {
		struct fixture test;
		setup(&test);
		struct observation a = {&test.registry, test.storage.backing, &start}, b = a;
		a.map.base = 1;
		b.map.base = 2;

		pthread_t observer;
		Assert(!pthread_create(&observer, NULL, move_partition, &a));
		move_partition(&b);
		Assert(!pthread_join(observer, NULL));
		Assert(test.registry.changed && test.registry.conflict_ready && test.registry.unknown);
		Assert(test.registry.conflict.backing.base == 1 || test.registry.conflict.backing.base == 2);
		check_stopped_scope(&test, IpmEa01ControlQuarantined);
	}
	Assert(!pthread_barrier_destroy(&start));
}
#endif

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
		.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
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

static void publication_keeps_accepted_limit(void) {
	for (unsigned change = 0; change < 4; ++change) {
		struct fixture test;
		setup(&test);
		ipm_clock_page_t page = {
			.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
			.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
		ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {2, 12, 20}};
		ipm_time_limit_t replacement = limit;
		ipm_storage_t *file = &test.storage;
		file->limit = &limit;
		test.lost = true;
		Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01IssuedUnknown);

		page.sequence++;
		if (change == 0) file->limit = NULL;
		if (change == 1) file->limit = &replacement;
		if (change == 2) limit.deadline.expires_at++;
		ipm_clock_page_t next = page;
		if (change == 3) limit.clock.page = &next;
		Assert(complete(&test, 512, true));
		Assert(!ipm_storage_publish(file));
		Assert(file->phase == IpmStorageQuarantined && file->version == 1);
		Assert(limit.clock.sampled == 1 && !replacement.clock.sampled);
		Assert(submit(&test, 1, 8, false, 512, 512).outcome == IpmEa01OutcomeFailure);
		Assert(test.calls == 1);
	}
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
	ipm_storage_ticket_t stale;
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
			  const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	struct fixture *test = context;
	if (!authorize(context, boundary, submit, ticket) || boundary != IpmStorageWrite) return false;
	if (submit->serial == 1) test->storage.buffer.generation++;
	if (submit->serial == 2) test->storage.input_version++;
	return true;
}

static bool snapshot_empty(const ipm_storage_t *file) {
	static const uint8_t empty[sizeof(file->snapshot)];
	return !memcmp(file->snapshot, empty, sizeof(empty));
}

static void rejected_write_clears_only_its_copy(void) {
	struct fixture test;
	setup(&test);
	memset(test.input, 0x49, sizeof(test.input));
	Assert(submit(&test, 1, 9, false, 512, sizeof(test.input)).phase == IpmEa01NotIssued);
	Assert(snapshot_empty(&test.storage) && !test.calls);
	for (size_t i = 0; i < sizeof(test.input); ++i) Assert(test.input[i] == 0x49);
}

static void input_must_stay_bound_until_handoff(void) {
	for (unsigned serial = 1; serial <= 2; serial++) {
		struct fixture test;
		prepare(&test, 11, 3);
		test.storage.authorize = replace_input;
		register_file(&test);

		Assert(submit(&test, serial, 8, false, 512, 512).phase == IpmEa01NotIssued);
		Assert(!test.calls && test.storage.phase == IpmStorageReady);
		Assert(snapshot_empty(&test.storage));
		Assert(ipm_storage_visible(&test.storage, test.storage.file, 1));
	}

	/* 引き渡し後の完了は、次の入力ではなく発行済みの写しに対応する。 */
	struct fixture test;
	setup(&test);
	Assert(submit(&test, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	test.storage.buffer.generation++;
	test.storage.input_version++;
	test.input[0]++;
	Assert(complete(&test, 512, true) && test.storage.snapshot[0] == 7);
	Assert(ipm_storage_publish(&test.storage));
	Assert(test.calls == 1 && test.storage.version == 2 && snapshot_empty(&test.storage));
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
	ipm_storage_ticket_t stale = owner.ticket;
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

static bool write_block(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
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

static bool start_transfer(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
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

#ifdef IPM_TEST_CONCURRENCY
#include "storage_stop.h"
#endif

int main(void) {
#ifdef IPM_TEST_CONCURRENCY
	RunTest(stop_at_write_boundary);
#endif
#ifdef IPM_TEST_POSIX
	RunTest(interrupted_media_write);
	RunTest(closed_media_write);
	RunTest(confirmed_media_write);
	RunTest(seal_after_file_sync);
#endif
	RunTest(lost_writes_survive_repeated_exhaustion);
	RunTest(registration_is_atomic);
	RunTest(registration_requires_private_records);
	RunTest(registration_distinguishes_media_and_identities);
	RunTest(registration_must_survive_until_publication);
	RunTest(aliases_use_canonical_blocks);
	RunTest(unresolved_partition_is_never_published);
	RunTest(changed_file_mapping_blocks_publication);
	RunTest(remap_stops_the_whole_space);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(remap_while_writing);
	RunTest(competing_remaps);
#endif
	RunTest(disconnect_during_handoff);
	RunTest(unknown_backing_blocks_publication);
	RunTest(seal_waits_for_publication);
	RunTest(seal_requires_unchanged_registration);
	RunTest(deadline_before_publication);
	RunTest(publication_keeps_accepted_limit);
	RunTest(lost_write_needs_exact_evidence);
	RunTest(rejected_write_clears_only_its_copy);
	RunTest(input_must_stay_bound_until_handoff);
	RunTest(changed_registration_blocks_publication);
	RunTest(incomplete_write_is_quarantined);
	RunTest(another_scope_cannot_borrow_the_record);
	RunTest(stop_preserves_seal_and_owner);
	RunTest(extent_and_stop_are_enforced);
	return ipm_test_end();
}
