/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage_fixture.h"
#include "../src/directory.h"
#include "data_reservation.h"

#ifdef IPM_TEST_POSIX
#include <stdio.h>
#include <unistd.h>
#endif

#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>
#endif

struct named_file {
	struct fixture file;
	ipm_directory_t parent;
	ipm_directory_slot_t slot;
	ipm_directory_catalog_t catalog;
	ipm_directory_entry_t entries[2];
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[8];
	uint8_t envelopes[8 * 96];
	uint8_t media[11 * IpmStorageBlock];
	uint64_t parent_sequence;
	bool write, link;
#ifdef IPM_TEST_CONCURRENCY
	pthread_barrier_t *during_write, *during_unlink;
#endif
	unsigned reads, deliveries;
	ipm_storage_digest_t digests[9];
#ifdef IPM_TEST_POSIX
	int fd;
#endif
};

static ipm_directory_status_t commit_name(void *context, const ipm_directory_change_t *change) {
	const struct named_file *test = context;
	Assert(change->version == test->parent.version);
	return IpmDirectoryCommitted;
}

static bool name_permission(void *context, const ipm_ea01_submit_t *submit, ipm_directory_action_t action,
			    ipm_ea01_ref_t parent, const ipm_directory_entry_t *entry) {
	(void)context;
	return parent.id == 5 && entry->owner.id == 1 && submit->authority.generation == 1 &&
	       submit->authority.id == (action == IpmFileCreate ? 6u : 7u);
}

#ifdef IPM_TEST_CONCURRENCY
static void pause_change(pthread_barrier_t *pause) {
	if (!pause) return;
	pthread_barrier_wait(pause);
	pthread_barrier_wait(pause);
}
#endif

static bool no_dependents(void *context, ipm_ea01_ref_t file) {
#ifdef IPM_TEST_CONCURRENCY
	pause_change(((struct named_file *)context)->during_unlink);
#else
	(void)context;
#endif
	return file.id == 3 && file.generation == 1;
}

static bool change_name(struct named_file *test, uint8_t serial, bool create) {
	const char *operation = create ? "::ea::core::file_create" : "::ea::core::file_unlink";
	uint8_t frame[IpmFrameHeaderSize + 96], reply[IpmEa01ReplyCapacity];
	uint8_t *payload = frame + IpmFrameHeaderSize;
	const uint8_t head[] = {0x8a, 0x82, 13, 1, serial, 0, (uint8_t)(0x60 + strlen(operation))};
	const uint8_t tail[] = {1, 0x82, 1, 1, 0x82, create ? 6 : 7, 1, 0xf6, 0x82, 17, 1,
				create ? 0x83 : 0x82, 0x82, 5, 1, 0x61, 'x', 0x82, 1, 1};
	memcpy(payload, head, sizeof(head));
	memcpy(payload + sizeof(head), operation, strlen(operation));
	size_t at = sizeof(head) + strlen(operation);
	memcpy(payload + at, tail, sizeof(tail));
	at += sizeof(tail) - (create ? 0u : 3u);
	ipm_write_frame_header(frame, '0', IpmEa01Submit, (uint32_t)at, ++test->parent_sequence);
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	const size_t size = ipm_directory_receive(&test->catalog, source, frame, IpmFrameHeaderSize + at,
						 reply, sizeof(reply));
	Assert(size == IpmFrameHeaderSize + 12);
	return size == IpmFrameHeaderSize + 12 && reply[IpmFrameHeaderSize + 9] == IpmEa01OutcomeSuccess;
}

static bool extent_permission(void *context, ipm_storage_boundary_t action,
			      const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	const struct named_file *test = context;
#ifdef IPM_TEST_CONCURRENCY
	if (action == IpmStorageWrite) pause_change(test->during_write);
#endif
	if (action == IpmStorageRead || action == IpmStorageDisclose)
		return submit->authority.id == 7 && submit->authority.generation == 1;
	if (action != IpmStorageBind && action != IpmStorageBindPublish)
		return authorize(context, action, submit, ticket);
	return test->write && test->link && ticket && !ticket->version &&
	       submit->authority.id == 10 && submit->authority.generation == 1;
}

static bool media_write(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct named_file *test = context;
	if (ticket->first_block < 20 || ticket->first_block >= 29 || size > IpmStorageLimit ||
	    size != ticket->blocks * IpmStorageBlock || ticket->blocks > 29 - ticket->first_block)
		return false;
	memcpy(test->media + (ticket->first_block - 19) * IpmStorageBlock, bytes, size);
	test->file.ticket = *ticket;
	test->file.calls++;
	return !test->file.lost;
}

static void prepare_parent_at(struct named_file *test, uint64_t parent_epoch, uint64_t file_epoch,
			      const ipm_directory_rule_t *rule) {
	*test = (struct named_file){.write = true, .link = true, .control = {
		.target = {5, 1}, .id = {14, 1}, .stopper = {1, 1}, .observer = {1, 1}}};
	memset(test->media, 0x5a, sizeof(test->media));
	prepare_epoch(&test->file, 11, 3, file_epoch);
	test->catalog = (ipm_directory_catalog_t){.slots = &test->slot, .capacity = 1};
	const ipm_directory_policy_t policy = {.directory = {5, 1}, .first_file = 3, .rule = rule,
		.authorize = name_permission, .handoff = commit_name, .can_unlink = no_dependents, .context = test};
	const ipm_ea01_scope_config_t config = {
		.scope = {13, rule ? 1 : parent_epoch}, .reference_epoch = rule ? parent_epoch : 0,
		.owner = {1, 1}, .recipient = {17, 1},
		.records = test->records, .count = 8, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .controls = {.records = &test->control, .count = 1}};
	Assert(ipm_directory_bind(&test->catalog, &test->parent, &policy, test->entries, 2, &config));
}

static void prepare_parent(struct named_file *test) {
	prepare_parent_at(test, StorageBootEpoch, StorageBootEpoch, NULL);
}

static void prepare_named(struct named_file *test) {
	prepare_parent(test);
	Assert(change_name(test, 1, true));
	ipm_storage_t *file = &test->file.storage;
	file->directory = &test->parent;
	file->version = 0;
	file->blocks = 9;
	file->authorize = extent_permission;
	file->handoff = media_write;
	file->context = test;
}

static ipm_ea01_result_t bind_request(struct fixture *test, uint8_t serial, uint8_t generation,
				      uint8_t start, uint8_t blocks) {
	const char operation[] = "::ea::core::file_bind_extent";
	uint8_t payload[96] = {0x8a, 0x82, 11, 1, serial, 0, 0x78, sizeof(operation) - 1};
	const uint8_t tail[] = {1, 0x82, 1, 1, 0x82, 10, 1, 0xf6, 0x82, 17, 1,
				0x84, 0x82, 3, 1, 0x82, 10, generation, start, blocks};
	memcpy(payload + 8, operation, sizeof(operation) - 1);
	const size_t at = 8 + sizeof(operation) - 1;
	memcpy(payload + at, tail, sizeof(tail));
	uint8_t reply[IpmEa01ReplyCapacity] = {0};
	const size_t size = exchange(test, IpmEa01Submit, payload, at + sizeof(tail), reply);
	Assert(size == IpmFrameHeaderSize + 12);
	const uint8_t *result = reply + IpmFrameHeaderSize + 8;
	return (ipm_ea01_result_t){result[0], result[1], result[2]};
}

static size_t media_read(void *context, const ipm_storage_ticket_t *ticket, uint8_t *out, size_t size) {
	struct named_file *test = context;
	if (ticket->extent_start != 20 || ticket->extent_blocks != 9 || ticket->version != 1 ||
	    ticket->first_block != 27 || size != 2 * IpmStorageBlock) return 0;
	test->reads++;
	memcpy(out, test->media + (ticket->first_block - 19) * IpmStorageBlock, size);
	return size;
}

static ipm_storage_delivery_t receive_zeroes(void *context, const ipm_storage_ticket_t *ticket,
					     ipm_cbor_span_t bytes) {
	struct named_file *test = context;
	static const uint8_t zero[2];
	Assert(ticket->offset == 4095 && bytes.len == sizeof(zero));
	Assert(!memcmp(bytes.data, zero, sizeof(zero)));
	test->deliveries++;
	return IpmStorageDelivered;
}

/* 同じ親に予約があっても署名された名前、番号、起動世代を代用できない。 */
static void signed_directory_reservation(void) {
	const uint64_t epoch = (UINT64_C(1) << 32) | StorageBootEpoch;
	for (uint8_t id = 3; id <= 4; ++id) {
		const uint8_t bytes[] = {1,0,0,0, 5,0,0,0, id,0,0,0, 2, 'x'};
		ipm_directory_rule_t rule;
		Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));

		struct named_file test;
		prepare_parent_at(&test, epoch, epoch, &rule);
		ipm_storage_t *file = &test.file.storage;
		file->directory = &test.parent;
		file->reader = (ipm_storage_reader_t){.measure = measure_block, .deliver = receive_zeroes,
			.digests = test.digests, .count = 2};
		test.entries[0] = (ipm_directory_entry_t){
			.file = file->file, .owner = {1, 1}, .name = {'x'}, .length = 1};
		test.file.extent.storage = file;
		ipm_storage_registry_t *files = &test.file.registry;
		Assert(ipm_storage_register_initial(files, &test.file.extent, 1, &test.parent));
		Assert(ipm_directory_matches_rule(&test.parent, &rule, epoch));
		Assert(ipm_directory_reserved(files, &rule, epoch) == (id == 3));
		Assert(!ipm_directory_reserved(files, &rule, StorageBootEpoch));

		test.entries[0].name[0] = 'y';
		Assert(!ipm_directory_reserved(files, &rule, epoch));
		test.entries[0].name[0] = 'x';
		test.entries[0].reservation = NULL;
		Assert(!ipm_directory_reserved(files, &rule, epoch));
	}
}

/* 下位 32 ビットが一致しても、旧起動の受付を新しい媒体に接続しない。 */
static void initial_scope_epoch(void) {
	const uint64_t epoch = (UINT64_C(1) << 32) | StorageBootEpoch;
	for (unsigned old = 0; old < 4; ++old) {
		struct named_file test;
		prepare_parent_at(&test, old & 1 ? StorageBootEpoch : epoch, old & 2 ? StorageBootEpoch : epoch, NULL);
		ipm_storage_t *file = &test.file.storage;
		file->directory = &test.parent;
		file->sealed = 1;
		file->reader = (ipm_storage_reader_t){.measure = measure_block, .deliver = receive_zeroes,
			.digests = test.digests, .count = 2};
		test.entries[0] = (ipm_directory_entry_t){
			.file = file->file, .owner = {1, 1}, .name = {'x'}, .length = 1};
		test.file.extent.storage = file;
		Assert(ipm_storage_register_initial(&test.file.registry, &test.file.extent, 1, &test.parent));

		ipm_device_table_t table = {0};
		ipm_data_volume_t disk = {0};
		ipm_data_policy_t policy = raw_policy(&test.file.registry);
		policy.boot_epoch = epoch;
		const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
		Assert(ipm_data_open(&disk, &policy, &table, lease, 0) == !old);
		Assert(table.data_owner == (old ? NULL : &disk));
		Assert(test.file.registry.volume == (old ? NULL : &disk));
		Assert(!disk.issued && !disk.exchange && file->sealed && file->unverified_blocks == 2);
		Assert(!ipm_storage_visible(file, file->file, file->version));
	}
}

/* 同じファイルと通番を使う次の起動に、旧要求・完了通知を持ち込めない。 */
static void previous_boot_write(void) {
	struct fixture old;
	prepare(&old, 11, 3);
	register_file(&old);
	Assert(submit(&old, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(old.records[0].size && old.calls == 1);
	Assert(complete(&old, 512, true) && ipm_storage_publish(&old.storage));

	struct fixture current;
	prepare_epoch(&current, 11, 3, StorageBootEpoch + 1);
	register_file(&current);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	ipm_data_policy_t policy = raw_policy(&current.registry);
	policy.boot_epoch = current.scope.config.scope.generation;
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));

	uint8_t reply[IpmEa01ReplyCapacity];
	const uint8_t none[] = {0x83, 1, 0, 0xf6};
	Assert(exchange(&current, IpmEa01Submit, old.envelopes, old.records[0].size, reply) ==
	       IpmFrameHeaderSize + sizeof(none));
	Assert(!memcmp(reply + IpmFrameHeaderSize, none, sizeof(none)));
	Assert(!current.calls && !current.records[0].serial && !disk.issued);

	Assert(submit(&current, 1, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(current.ticket.serial == old.ticket.serial && current.ticket.version == old.ticket.version);
	finish_data_write(&disk, &current, -1);
	Assert(!ipm_storage_observe(&current.storage, current.storage.adapter, &old.ticket, 512, true));
	Assert(!ipm_storage_publish(&current.storage));
	Assert(complete(&current, 512, true) && ipm_storage_publish(&current.storage));
	Assert(current.calls == 1 && current.storage.version == 2);
}

static void initial_directory(void) {
	struct named_file test;
	prepare_parent(&test);
	struct fixture next;
	prepare(&next, 15, 4);
	next.storage.first_block = 22;
	next.control.target.generation = next.storage.file.generation = 3;
	ipm_storage_extent_t entries[] = {{.storage = &test.file.storage}, {.storage = &next.storage}};
	ipm_storage_registry_t *registry = &test.file.registry;
	for (size_t i = 0; i < 2; ++i) {
		ipm_storage_t *file = entries[i].storage;
		file->directory = &test.parent;
		file->reader = (ipm_storage_reader_t){.measure = measure_block, .deliver = receive_zeroes,
			.digests = &test.digests[2 * i], .count = 2};
		test.entries[i] = (ipm_directory_entry_t){
			.file = file->file, .owner = {1, 1}, .name = {'x'}, .length = 1};
	}

	/* 末尾の名前・対応・照合値のどれを拒否しても、先頭の登録は残らない。 */
	ipm_directory_entry_t *last = &test.entries[1];
	for (size_t i = 0; i < 5; ++i) {
		last->name[0] = (uint8_t[]){'x', '/', 0, '.', 0xc2}[i];
		Assert(!ipm_storage_register_initial(registry, entries, 2, &test.parent));
	}
	last->name[0] = 'X';
	last->owner.generation++;
	Assert(!ipm_storage_register_initial(registry, entries, 2, &test.parent));
	last->owner.generation--;
	last->file.generation--;
	Assert(!ipm_storage_register_initial(registry, entries, 2, &test.parent));
	last->file.generation++;
	next.storage.reader.count--;
	Assert(!ipm_storage_register_initial(registry, entries, 2, &test.parent));
	next.storage.reader.count++;
	Assert(!test.parent.count && !test.parent.version && !test.entries[0].reservation);
	Assert(!registry->entries && !test.file.storage.registry && !next.storage.registry);

	next.storage.sealed = 1;
	Assert(ipm_storage_register_initial(registry, entries, 2, &test.parent));
	Assert(test.parent.count == 2 && test.parent.version == 3);
	Assert(last->linked && last->bound && last->reservation == &next.storage);
	Assert(next.storage.sealed && next.storage.unverified_blocks == 2);
	Assert(!ipm_storage_visible(&next.storage, next.storage.file, 1));
	Assert(!ipm_storage_register_initial(registry, entries, 2, &test.parent));
	Assert(submit(&test.file, 1, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(!test.file.calls);
}

static void changed_directory_entry(void) {
	for (unsigned change = 0; change < 10; ++change) {
		struct named_file test;
		prepare_named(&test);
		register_file(&test.file);
		ipm_storage_t *file = &test.file.storage;
		ipm_storage_registry_t *registry = &test.file.registry;
		ipm_storage_binding_t observed = {
			.mapping = {.backing = file->backing, .medium = file->medium, .file = file->file,
				    .first_block = file->first_block, .blocks = file->blocks},
			.parent = {5, 1}, .owner = {1, 1}, .name = {(const uint8_t *)"x", 1}, .links = 1};
		Assert(ipm_storage_observe_file(registry, 0, &observed));
		const ipm_storage_binding_t original = observed;
		switch (change) {
		case 0: observed.parent.generation++; break;
		case 1: observed.owner.generation++; break;
		case 2: observed.name.data = (const uint8_t *)"X"; break;
		case 3: observed.name.len = SIZE_MAX; break;
		case 4: observed.name.data = NULL; break;
		case 5: observed.links++; break;
		case 6: observed.links = 0; break;
		case 7: observed.mapping.file.generation++; break;
		case 8: observed.mapping.first_block++; break;
		case 9: Assert(change_name(&test, 2, false) && change_name(&test, 3, true)); break;
		}
		Assert(!ipm_storage_observe_file(registry, 0, &observed));
		Assert(registry->changed && file->closed && !test.file.calls);
		Assert(!ipm_storage_observe_file(registry, 0, &original));
		Assert(!ipm_storage_observe_mapping(registry, 0, &original.mapping));
		Assert(registry->unknown == (change != 7 && change != 8));
	}
}

static void read_published_extent(void) {
	struct named_file test;
	prepare_named(&test);
	struct fixture *request = &test.file;
	ipm_storage_t *file = &request->storage;
	file->reader = (ipm_storage_reader_t){.fetch = media_read, .deliver = receive_zeroes,
		.measure = measure_block, .digests = test.digests, .count = 9};
	register_file(request);

	Assert(read_request(request, 1, 7, 4095, 2, 1).phase == IpmEa01NotIssued);
	Assert(bind_request(request, 2, 2, 20, 9).phase == IpmEa01InProgress);
	Assert(complete(request, 4096, true));
	Assert(read_request(request, 3, 7, 4095, 2, 1).phase == IpmEa01NotIssued);
	Assert(ipm_storage_initialize_next(file) && complete(request, 512, true));
	Assert(read_request(request, 4, 7, 4095, 2, 1).phase == IpmEa01NotIssued);
	Assert(!test.reads && !test.deliveries);

	Assert(ipm_storage_publish(file));
	Assert(read_request(request, 5, 7, 4095, 2, 1).outcome == IpmEa01OutcomeSuccess);
	Assert(change_name(&test, 2, false) && change_name(&test, 3, true));
	Assert(read_request(request, 6, 7, 4095, 2, 1).phase == IpmEa01NotIssued);
	Assert(test.reads == 1 && test.deliveries == 1);
}

static void initialize_before_publication(void) {
	struct named_file test;
	prepare_named(&test);
	struct fixture *request = &test.file;
	ipm_storage_t *file = &request->storage;
	register_file(request);
	ipm_device_table_t table = {0};
	ipm_data_volume_t disk = {0};
	const ipm_data_policy_t policy = raw_policy(&request->registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&disk, &policy, &table, lease, 0));
	reject_raw(&disk, 19, 2);
	Assert(!ipm_storage_visible(file, file->file, 0));
	Assert(submit(request, 1, 8, false, 512, 512).phase == IpmEa01NotIssued);
	Assert(submit(request, 2, 9, true, 0, 0).phase == IpmEa01NotIssued);
	Assert(bind_request(request, 3, 2, 20, 9).phase == IpmEa01InProgress);
	const ipm_storage_ticket_t first = request->ticket;
	Assert(first.first_block == 20 && first.blocks == 8 && request->calls == 1);
	reject_raw(&disk, 28, 2);
	Assert(!change_name(&test, 2, false));
	Assert(!ipm_storage_initialize_next(file) && !ipm_storage_publish(file));
	finish_data_write(&disk, request, -1);
	Assert(complete(request, 4096, true));
	Assert(!ipm_storage_publish(file) && !test.entries[0].bound && !file->version);
	Assert(test.media[9 * IpmStorageBlock] == 0x5a);
	Assert(ipm_storage_initialize_next(file));
	Assert(request->ticket.first_block == 28 && request->ticket.blocks == 1);
	Assert(!ipm_storage_observe(file, file->adapter, &first, 4096, true));
	Assert(bind_request(request, 3, 2, 20, 9).phase == IpmEa01InProgress && request->calls == 2);
	finish_data_write(&disk, request, -1);
	Assert(complete(request, 512, true));
	Assert(!ipm_storage_initialize_next(file) && !ipm_storage_visible(file, file->file, 1));
	Assert(ipm_storage_publish(file) && test.entries[0].bound && ipm_storage_visible(file, file->file, 1));
	Assert(bind_request(request, 3, 2, 20, 9).outcome == IpmEa01OutcomeSuccess);
	Assert(bind_request(request, 4, 2, 20, 9).phase == IpmEa01NotIssued && request->calls == 2);

	uint8_t expected[sizeof(test.media)] = {0};
	memset(expected, 0x5a, IpmStorageBlock);
	memset(expected + 10 * IpmStorageBlock, 0x5a, IpmStorageBlock);
	Assert(!memcmp(test.media, expected, sizeof(expected)));
	Assert(submit(request, 5, 8, false, 512, 512).phase == IpmEa01InProgress);
	finish_data_write(&disk, request, -1);
	Assert(complete(request, 512, true) && ipm_storage_publish(file) && file->version == 2);
	Assert(submit(request, 6, 9, true, 0, 0).outcome == IpmEa01OutcomeSuccess);
	reject_raw(&disk, 21, 1);
	Assert(change_name(&test, 3, false) && change_name(&test, 4, true));
	reject_raw(&disk, 20, 8);
	Assert(!disk.unflushed.groups);
	Assert(!ipm_storage_visible(file, file->file, 2) && file->sealed);
	Assert(test.entries[0].reservation == file && !test.entries[1].reservation);
	Assert(test.entries[1].file.id != file->file.id && test.media[2 * IpmStorageBlock] == 7);
}

static void reservation_needs_owner_and_exclusivity(void) {
	struct named_file test;
	prepare_named(&test);
	struct fixture *request = &test.file;
	ipm_storage_t *file = &request->storage;
	ipm_storage_extent_t rows[] = {{.storage = file}, {0}};
	request->scope.config.owner.generation++;
	Assert(!ipm_storage_register(&request->registry, rows, 1));
	request->scope.config.owner.generation--;
	test.entries[0].file.generation++;
	Assert(!ipm_storage_register(&request->registry, rows, 1));
	test.entries[0].file.generation--;
	file->version = 1;
	Assert(!ipm_storage_register(&request->registry, rows, 1));
	file->version = 0;

	struct fixture alias;
	prepare(&alias, 15, 7);
	partition(&alias, 8, 64);
	rows[1].storage = &alias.storage;
	Assert(!ipm_storage_register(&request->registry, rows, 2));
	Assert(!test.entries[0].reservation && !file->registry && !alias.storage.registry);
	alias.storage.first_block++;
	Assert(ipm_storage_register(&request->registry, rows, 2));
	Assert(test.entries[0].reservation == file && !test.entries[0].bound);
}

static void binding_requires_both_rights_and_exact_range(void) {
	struct named_file test;
	prepare_named(&test);
	struct fixture *file = &test.file;
	register_file(file);
	Assert(bind_request(file, 1, 1, 20, 9).phase == IpmEa01NotIssued);
	Assert(bind_request(file, 2, 2, 21, 9).phase == IpmEa01NotIssued);
	Assert(bind_request(file, 3, 2, 20, 8).phase == IpmEa01NotIssued);
	test.link = false;
	Assert(bind_request(file, 4, 2, 20, 9).phase == IpmEa01NotIssued);
	test.link = true;
	test.write = false;
	Assert(bind_request(file, 5, 2, 20, 9).phase == IpmEa01NotIssued);
	Assert(!file->calls && !test.entries[0].bound && !file->storage.version);
}

static bool stop_at_extent_check(void *context, ipm_storage_boundary_t action,
				 const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	struct named_file *test = context;
	const bool permitted = extent_permission(context, action, submit, ticket);
	if (test->file.revoked) request_pending_stop(&test->file);
	return permitted;
}

static void stop_before_initialization_commit(void) {
	for (unsigned stage = 0; stage < 3; ++stage) {
		struct named_file test;
		prepare_named(&test);
		struct fixture *file = &test.file;
		ipm_storage_t *storage = &file->storage;
		storage->authorize = stop_at_extent_check;
		register_file(file);

		file->revoked = stage == 0;
		const ipm_ea01_result_t start = bind_request(file, 1, 2, 20, 9);
		Assert(start.phase == (stage ? IpmEa01InProgress : IpmEa01NotIssued));
		if (stage) {
			Assert(complete(file, 4096, true));
			file->revoked = stage == 1;
			Assert(ipm_storage_initialize_next(storage) == (stage == 2));
		}
		if (stage == 2) {
			Assert(complete(file, 512, true));
			file->revoked = true;
			Assert(!ipm_storage_publish(storage));
		}

		check_stopped_scope(file, stage ? IpmEa01ControlQuarantined : IpmEa01ControlStopped);
		Assert(!test.entries[0].bound && !storage->version && file->calls == stage);
		Assert(!ipm_storage_initialize_next(storage) && !ipm_storage_publish(storage));
		Assert(!ipm_storage_visible(storage, storage->file, 1));
	}
}

static void changed_reservation_keeps_name(void) {
	struct named_file test;
	prepare_named(&test);
	register_file(&test.file);
	test.file.storage.file.generation++;
	Assert(!change_name(&test, 2, false));
	Assert(test.entries[0].linked && test.parent.version == 1);
	Assert(!test.file.scope.receiving && !test.parent.scope.receiving);
}

static void stop_during_initialization(void) {
	struct named_file test;
	for (unsigned stage = 0; stage < 3; ++stage) {
		prepare_named(&test);
		struct fixture *file = &test.file;
		ipm_storage_t *storage = &file->storage;
		register_file(file);
		Assert(bind_request(file, 1, 2, 20, 9).phase == IpmEa01InProgress);
		if (!stage) {
			expect_stop(file, IpmEa01ControlDraining);
			acknowledge(file, 1, false);
			Assert(!complete(file, 4096, true));
		} else {
			Assert(complete(file, 4096, true));
		}
		if (stage == 2) {
			Assert(ipm_storage_initialize_next(storage));
			Assert(complete(file, 512, true));
		}
		expect_stop(file, IpmEa01ControlQuarantined);
		Assert(!ipm_storage_initialize_next(storage) && !ipm_storage_publish(storage));
		Assert(!test.entries[0].bound && !storage->version);
		Assert(bind_request(file, 1, 2, 20, 9).outcome == IpmEa01OutcomeFailure);
		Assert(file->calls == (stage == 2 ? 2u : 1u));
	}
}

static void incomplete_initialization_stays_private(void) {
	struct named_file test;
	for (unsigned scenario = 0; scenario < 5; ++scenario) {
		prepare_named(&test);
		struct fixture *file = &test.file;
		register_file(file);
		Assert(bind_request(file, 1, 2, 20, 9).phase == IpmEa01InProgress);
		Assert(complete(file, 4096, true));
		ipm_storage_t *storage = &file->storage;
		if (scenario == 0) {
			test.link = false;
			Assert(!ipm_storage_initialize_next(storage) && file->calls == 1);
		} else if (scenario == 1) {
			storage->initialized_blocks++;
			Assert(!ipm_storage_publish(storage));
		} else {
			file->lost = true;
			Assert(ipm_storage_initialize_next(storage));
			Assert(bind_request(file, 1, 2, 20, 9).phase == IpmEa01IssuedUnknown);
			acknowledge(file, 1, false);
			Assert(complete(file, scenario == 2 ? 128 : 512, scenario != 3) == (scenario == 4));
			test.write = false;
			Assert(!ipm_storage_publish(storage));
		}
		Assert(storage->phase == IpmStorageQuarantined && !storage->version);
		Assert(!test.entries[0].bound && !ipm_storage_visible(storage, storage->file, 1));
		Assert(bind_request(file, 1, 2, 20, 9).outcome == IpmEa01OutcomeFailure);
		Assert(!change_name(&test, 2, false) && test.entries[0].reservation == storage);
	}
}

#ifdef IPM_TEST_POSIX
static bool write_extent(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct named_file *test = context;
	test->file.ticket = *ticket;
	const off_t offset = (off_t)(ticket->first_block * IpmStorageBlock);
	return pwrite(test->fd, bytes, size, offset) == (ssize_t)size;
}

static void verify_old_blocks(struct named_file *test, size_t cleared) {
	uint8_t actual[sizeof(test->media)];
	const off_t start = 19 * IpmStorageBlock;
	Assert(pread(test->fd, actual, sizeof(actual), start) == (ssize_t)sizeof(actual));
	memset(test->media + IpmStorageBlock, 0, cleared * IpmStorageBlock);
	Assert(!memcmp(actual, test->media, sizeof(actual)));
}

static void initialize_temporary_file(void) {
	struct named_file test;
	prepare_named(&test);
	FILE *disk = tmpfile();
	Assert(disk != NULL);
	if (!disk) return;
	test.fd = fileno(disk);
	const size_t size = sizeof(test.media);
	Assert(pwrite(test.fd, test.media, size, 19 * IpmStorageBlock) == (ssize_t)size);
	Assert(fsync(test.fd) == 0);

	ipm_storage_t *storage = &test.file.storage;
	storage->handoff = write_extent;
	register_file(&test.file);
	ipm_device_table_t table = {0};
	ipm_data_volume_t volume = {0};
	const ipm_data_policy_t policy = raw_policy(&test.file.registry);
	const ipm_device_lease_t *lease = ipm_device_issue(&table, &data_contract, &data_contract, 0);
	Assert(ipm_data_open(&volume, &policy, &table, lease, 0));
	Assert(bind_request(&test.file, 1, 2, 20, 9).phase == IpmEa01InProgress);
	finish_data_write(&volume, &test.file, test.fd);
	Assert(complete(&test.file, 4096, true));
	verify_old_blocks(&test, 8);
	Assert(!ipm_storage_publish(storage));
	Assert(ipm_storage_initialize_next(storage));
	finish_data_write(&volume, &test.file, test.fd);
	Assert(complete(&test.file, 512, true));
	verify_old_blocks(&test, 9);
	Assert(ipm_storage_publish(storage) && test.entries[0].bound);
	Assert(fclose(disk) == 0);
}
#endif

#ifdef IPM_TEST_CONCURRENCY
#include "file_unlink.h"
#endif

int main(void) {
#ifdef IPM_TEST_CONCURRENCY
	RunTest(competing_file_writes);
	RunTest(write_and_unlink_are_exclusive);
#endif
#ifdef IPM_TEST_POSIX
	RunTest(initialize_temporary_file);
#endif
	RunTest(reserved_frames);
	RunTest(shared_metadata);
	RunTest(reserved_partition_aliases);
	RunTest(data_registration_and_stop);
	RunTest(paired_file_transfer);
	RunTest(exclusive_data_owner);
	RunTest(final_file_reports);
	RunTest(moved_file_during_transfer);
	RunTest(failed_file_sync);
	RunTest(reservation_needs_owner_and_exclusivity);
	RunTest(binding_requires_both_rights_and_exact_range);
	RunTest(stop_before_initialization_commit);
	RunTest(changed_reservation_keeps_name);
	RunTest(stop_during_initialization);
	RunTest(incomplete_initialization_stays_private);
	RunTest(signed_directory_reservation);
	RunTest(initial_scope_epoch);
	RunTest(previous_boot_write);
	RunTest(initial_directory);
	RunTest(changed_directory_entry);
	RunTest(read_published_extent);
	RunTest(initialize_before_publication);
	return ipm_test_end();
}
