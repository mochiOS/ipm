/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/directory.h"
#include "../src/clock_page.h"
#include "../src/ea01_gate.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>
#include "directory_disk.h"

#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>
#endif

struct fixture {
	ipm_directory_slot_t slots[2];
	ipm_directory_catalog_t catalog;
	ipm_directory_catalog_t *table;
	ipm_directory_port_t *port;
	uint8_t parent, scope, scope_generation, authority_generation;
	ipm_time_limit_t *limit;
	ipm_directory_t directory;
	ipm_directory_entry_t entries[8];
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[16];
	uint8_t envelopes[16 * 320];
	uint64_t sequence, generation;
	bool dependent, stop, replace;
	unsigned calls, issued, disclosures;
	bool check_reference, permit_reference, stop_at_disclosure, short_reply;
	ipm_ea01_ref_t expected;
	ipm_clock_page_t *expire_at_disclosure;
	ipm_clock_page_t *replacement_page;
	bool extend_before_commit, extend_at_disclosure;
	ipm_directory_status_t status;
	ipm_directory_change_t last;
	const ipm_directory_rule_t *rule;
#ifdef IPM_TEST_CONCURRENCY
	pthread_barrier_t *pause;
#endif
};

static void before_commit(struct fixture *test) {
	if (test->extend_before_commit) test->limit->deadline.expires_at++;
#ifdef IPM_TEST_CONCURRENCY
	if (test->pause) {
		pthread_barrier_wait(test->pause);
		pthread_barrier_wait(test->pause);
	}
#else
	(void)test;
#endif
}

static bool authorize(void *context, const ipm_ea01_submit_t *request, ipm_directory_action_t action,
		      ipm_ea01_ref_t parent, const ipm_directory_entry_t *entry) {
	struct fixture *test = context;
	test->calls++;
	if (test->stop) {
		const uint8_t stop[] = {0x81, 0x82, test->parent, 1};
		uint8_t frame[IpmFrameHeaderSize + sizeof(stop)], reply[IpmEa01ReplyCapacity];
		const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
		ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(stop), ++test->sequence);
		memcpy(frame + IpmFrameHeaderSize, stop, sizeof(stop));
		Assert(ipm_directory_receive(test->table, source, frame, sizeof(frame), reply, sizeof(reply)) == 28);
		Assert(reply[25] == 1 && !test->control.closed);
	}
	if (parent.id != test->parent || parent.generation != 1 || request->authority.generation != 1) return false;
	if (entry->owner.id != request->principal.id || entry->owner.generation != request->principal.generation)
		return false;
	if (action == IpmFileCreate) {
		before_commit(test);
		return request->authority.id == 8;
	}
	return request->authority.id == 9 && entry->file.generation == test->generation;
}

static bool can_unlink(void *context, ipm_ea01_ref_t file) {
	struct fixture *test = context;
	before_commit(test);
	if (test->replace) test->entries[0].file.generation++;
	return !test->dependent && file.generation == test->generation;
}

static ipm_ea01_scope_config_t receiver_for(struct fixture *test) {
	return (ipm_ea01_scope_config_t){
		.scope = {test->scope, 1}, .owner = {1, 1}, .recipient = {17, 1},
		.records = test->records, .count = 16, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .controls = {.records = &test->control, .count = 1}};
}

static ipm_directory_status_t store_name(void *context, const ipm_directory_change_t *change) {
	struct fixture *test = context;
	Assert(change->version == test->directory.version && change->parent.id == test->parent);
	test->issued++;
	test->last = *change;
	if (test->replacement_page) test->limit->clock.page = test->replacement_page;
	return test->status;
}

static bool disclose_created(void *, const ipm_ea01_submit_t *, ipm_ea01_source_t, ipm_ea01_ref_t);

static bool bind_with(struct fixture *test, uint64_t first, size_t count, ipm_directory_entry_t *entries,
		      ipm_ea01_scope_config_t receiver) {
	const ipm_directory_policy_t policy = {.directory = test->control.target, .first_file = first,
		.rule = test->rule, .authorize = authorize, .handoff = store_name, .can_unlink = can_unlink,
		.disclose = test->check_reference ? disclose_created : NULL,
		.context = test, .limit = test->limit};
	return ipm_directory_bind(test->table, &test->directory, &policy, entries, count, &receiver);
}

static bool bind_directory(struct fixture *test, uint64_t first, size_t count) {
	return bind_with(test, first, count, test->entries, receiver_for(test));
}

static void prepare(struct fixture *test) {
	*test = (struct fixture){.status = IpmDirectoryCommitted, .control = {
		.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}}, .generation = 1, .scope = 11, .parent = 3,
		.scope_generation = 1, .authority_generation = 1};
	test->catalog = (ipm_directory_catalog_t){.slots = test->slots, .capacity = 2};
	test->table = &test->catalog;
}

static void prepare_neighbor(struct fixture *owner, struct fixture *neighbor) {
	prepare(neighbor);
	neighbor->table = owner->table;
	neighbor->parent = 4;
	neighbor->scope = 13;
	neighbor->control.target.id = neighbor->parent;
	neighbor->control.id.id = 14;
}

enum { InvalidFrame = 254, NoRecord = 255 };

static unsigned submit(struct fixture *test, uint8_t serial, uint8_t authority, uint8_t parent_generation,
		       const char *name, size_t length, uint8_t owner) {
	const char *operation = owner ? "::ea::core::file_create" : "::ea::core::file_unlink";
	uint8_t frame[IpmFrameHeaderSize + 320], reply[IpmEa01ReferenceReplyCapacity];
	uint8_t *body = frame + IpmFrameHeaderSize;
	const uint8_t head[] = {0x8a, 0x82, test->scope, test->scope_generation, serial, 0, (uint8_t)(0x60 + strlen(operation))};
	const uint8_t args[] = {1, 0x82, 1, 1, 0x82, authority, test->authority_generation, 0xf6, 0x82, 17, 1,
				owner ? 0x83 : 0x82, 0x82, test->parent, parent_generation};
	Assert(serial < 24 && length <= 256 && strlen(operation) < 24);
	memcpy(body, head, sizeof(head));
	memcpy(body + sizeof(head), operation, strlen(operation));
	size_t at = sizeof(head) + strlen(operation);
	memcpy(body + at, args, sizeof(args));
	at += sizeof(args);
	const size_t width = ipm_write_cbor_uint(body + at, length);
	body[at] |= 0x60;
	at += width;
	memcpy(body + at, name, length);
	at += length;
	if (owner) {
		body[at++] = 0x82;
		body[at++] = owner;
		body[at++] = 1;
	}

	ipm_write_frame_header(frame, '0', IpmEa01Submit, (uint32_t)at, ++test->sequence);
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	const size_t capacity = test->short_reply ? IpmEa01ReplyCapacity : sizeof(reply);
	size_t size;
	if (test->port) {
		memcpy(page + 4, frame, IpmFrameHeaderSize + at);
		size = ipm_directory_submit(test->port, page + 4, IpmFrameHeaderSize + at);
		Assert(size <= sizeof(reply));
		memcpy(reply, page + 4, size);
	} else {
		size = ipm_directory_receive(test->table, source, frame, IpmFrameHeaderSize + at,
					     reply, capacity);
	}
	if (!size) return InvalidFrame;
	const uint8_t *result = reply + IpmFrameHeaderSize;
	if (size == IpmFrameHeaderSize + 4) {
		Assert(!memcmp(result, (uint8_t[]){0x83, 1, 0, 0xf6}, 4));
		return NoRecord;
	}
	uint8_t value[19] = {0xf6};
	size_t bytes = 1;
	if (test->expected.id) {
		value[0] = 0x82;
		bytes += ipm_write_cbor_uint(value + bytes, test->expected.id);
		bytes += ipm_write_cbor_uint(value + bytes, test->expected.generation);
	}
	Assert(size == IpmFrameHeaderSize + 11 + bytes && result[7] == serial);
	Assert(!memcmp(result + 11, value, bytes));
	if (result[10] == IpmEa01ReasonResultUnavailable) {
		Assert(result[8] == IpmEa01IssuedUnknown && result[9] == IpmEa01OutcomeNone);
		return result[10];
	}
	if (result[10] == IpmEa01ReasonDeviceFailure) {
		Assert(result[8] == IpmEa01Completed && result[9] == IpmEa01OutcomeFailure);
		return result[10];
	}
	Assert(result[8] == (result[10] ? IpmEa01NotIssued : IpmEa01Completed));
	Assert(result[9] == (result[10] ? IpmEa01OutcomeFailure : IpmEa01OutcomeSuccess));
	return result[10];
}

static void directory_rule_has_no_implicit_rights(void) {
	uint8_t bytes[] = {1,0,0,0, 3,0,0,0, 20,0,0,0, 1, 'a'};
	ipm_directory_rule_t rule;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	Assert(rule.create.id == 8 && !rule.unlink.id && !rule.reserved_tail);
	bytes[12] = 0x81;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	Assert(rule.create.id == 8 && !rule.unlink.id && rule.reserved_tail);
	bytes[12] = 2;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	Assert(!rule.create.id && rule.unlink.id == 9);

	for (size_t length = 0; length < sizeof(bytes); ++length)
		Assert(!ipm_directory_decode_rule(&rule, bytes, length));
	const uint8_t invalid[][2] = {{0, 2}, {4, 0}, {8, 3}, {12, 0}, {12, 4}, {12, 0x80}, {12, 0x84},
				      {13, 0}, {13, '.'}, {13, '/'}, {13, 0xff}};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
		const uint8_t at = invalid[i][0], original = bytes[at];
		bytes[at] = invalid[i][1];
		Assert(!ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
		bytes[at] = original;
	}
}

static void content_rights_are_separate(void) {
	uint8_t bytes[] = {1,0,0,0, 3,0,0,0, 20,0,0,0, 0xf1, 'a'};
	ipm_directory_rule_t rule;
	for (unsigned flags = 0; flags <= UINT8_MAX; ++flags) {
		bytes[12] = (uint8_t)flags;
		const bool allowed = flags == 1 || flags == 2 || flags == 3 ||
			flags == 0x81 || flags == 0x82 || flags == 0x83 || flags == 0xc1 || flags == 0xf1;
		Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)) == allowed);
		if (allowed) Assert(ipm_directory_valid_rights(&rule));
	}

	bytes[12] = 0xf1;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	Assert(rule.bind.id == 10 && rule.write.id == 8 && rule.read.id == 7);

	ipm_directory_rule_t changed = rule;
	changed.read = rule.write;
	Assert(!ipm_directory_valid_rights(&changed));
	changed.write = rule.read;
	Assert(!ipm_directory_valid_rights(&changed));
	changed = rule;
	changed.bind = rule.write;
	Assert(!ipm_directory_valid_rights(&changed));
	changed = rule;
	changed.read.generation++;
	Assert(!ipm_directory_valid_rights(&changed));

	bytes[12] = 0xc1;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	Assert(ipm_directory_valid_rights(&rule));
	rule.write = changed.write;
	Assert(!ipm_directory_valid_rights(&rule));
}

static void reservation_matches_the_entire_rule(void) {
	const uint8_t bytes[] = {1, 0, 0, 0, 3, 0, 0, 0, 20, 0, 0, 0, 3, 'a'};
	ipm_directory_rule_t rule;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));

	struct fixture test;
	prepare(&test);
	test.rule = &rule;
	ipm_ea01_scope_config_t receiver = receiver_for(&test);
	receiver.reference_epoch = 7;
	Assert(bind_with(&test, 20, 2, test.entries, receiver));
	Assert(ipm_directory_matches_rule(&test.directory, &rule, 7));
	Assert(!ipm_directory_matches_rule(&test.directory, &rule, 0));
	Assert(!ipm_directory_matches_rule(&test.directory, &rule, 8));

	rule.name[0] = 'b';
	Assert(!ipm_directory_matches_rule(&test.directory, &rule, 7));
	rule.name[0] = 'a';
	rule.unlink.generation++;
	Assert(!ipm_directory_matches_rule(&test.directory, &rule, 7));
	rule.unlink.generation--;
	test.directory.closed = true;
	Assert(!ipm_directory_matches_rule(&test.directory, &rule, 7));
}

static void only_the_named_generation_reaches_storage(void) {
	const uint8_t bytes[] = {1,0,0,0, 3,0,0,0, 20,0,0,0, 3, 'a'};
	ipm_directory_rule_t rule;
	Assert(ipm_directory_decode_rule(&rule, bytes, sizeof(bytes)));
	struct fixture test;
	prepare(&test);
	test.rule = &rule;
	Assert(!bind_directory(&test, 21, 2));
	Assert(bind_directory(&test, 20, 2));
	/* 起動時の入力を再利用しても、登録された名前と権限は変化しない。 */
	memset(&rule, 0, sizeof(rule));
	Assert(submit(&test, 1, 8, 1, "b", 1, 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 2, 9, 1, "a", 1, 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 3, 8, 1, "a", 1, 2) == IpmEa01ReasonDenied);
	Assert(!test.issued && !submit(&test, 4, 8, 1, "a", 1, 1));
	Assert(submit(&test, 5, 8, 1, "a", 1, 0) == IpmEa01ReasonDenied);
	Assert(!submit(&test, 6, 9, 1, "a", 1, 0));
	Assert(submit(&test, 7, 8, 1, "a", 1, 1) == IpmEa01ReasonDenied);
	Assert(test.issued == 2 && test.directory.version == 2);
}

static void storage_confirms_name_changes(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 2));
	test.status = IpmDirectoryUnchanged;
	Assert(submit(&test, 1, 8, 1, "a", 1, 1) == IpmEa01ReasonDeviceFailure);
	Assert(!test.directory.count && !test.directory.version && test.issued == 1);

	test.status = IpmDirectoryCommitted;
	Assert(submit(&test, 1, 8, 1, "a", 1, 1) == IpmEa01ReasonDeviceFailure);
	Assert(!submit(&test, 2, 8, 1, "a", 1, 1));
	Assert(test.issued == 2 && test.last.serial == 2 && test.last.action == IpmFileCreate);
	Assert(test.last.length == 1 && test.last.name[0] == 'a' && test.last.file.id == 20);

	test.dependent = true;
	Assert(submit(&test, 3, 9, 1, "a", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.issued == 2);
	test.dependent = false;
	test.status = IpmDirectoryUnknown;
	Assert(submit(&test, 4, 9, 1, "a", 1, 0) == IpmEa01ReasonResultUnavailable);
	Assert(test.directory.closed && test.directory.version == 1 && test.entries[0].linked);
	Assert(test.issued == 3 && test.last.action == IpmFileUnlink);
	Assert(submit(&test, 5, 8, 1, "b", 1, 1) != 0 && test.issued == 3);
	Assert(!ipm_ea01_disconnect(&test.directory.scope));
	Assert(test.control.phase == IpmEa01ControlQuarantined);
	Assert(submit(&test, 4, 9, 1, "a", 1, 0) == IpmEa01ReasonResultUnavailable);
	Assert(test.issued == 3 && test.entries[0].linked);
}

static void names_are_exact_bytes(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 8));
	const char *names[] = {"A", "a", "\xc3\xa9", "e\xcc\x81", "...", ".hidden"};
	for (uint8_t i = 0; i < 6; i++) {
		Assert(!submit(&test, i + 1, 8, 1, names[i], strlen(names[i]), 1));
		Assert(!memcmp(test.entries[i].name, names[i], strlen(names[i])));
	}
	Assert(submit(&test, 7, 8, 1, names[2], 2, 1) == IpmEa01ReasonDenied);
	char limit[256];
	memset(limit, 'a', sizeof(limit));
	Assert(!submit(&test, 8, 8, 1, limit, 255, 1));
	Assert(submit(&test, 9, 8, 1, limit, 256, 1) == IpmEa01ReasonDenied);
	Assert(test.directory.count == 7 && test.directory.version == 7);
}

static void invalid_names_never_reach_policy(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 8));
	const char *names[] = {"", ".", "..", "a/b", "/a"};
	for (uint8_t i = 0; i < 5; ++i)
		Assert(submit(&test, i + 1, 8, 1, names[i], strlen(names[i]), 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 6, 8, 1, "a\0b", 3, 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 7, 8, 1, "\xc0\xaf", 2, 1) == InvalidFrame);
	Assert(submit(&test, 8, 8, 1, "\xed\xa0\x80", 3, 1) == InvalidFrame);
	Assert(!test.calls && !test.directory.count && !test.directory.version);
	Assert(!submit(&test, 7, 8, 1, "valid", 5, 1));
	Assert(!submit(&test, 8, 8, 1, "other", 5, 1));
}

static void unlink_preserves_the_file(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 2));
	Assert(!submit(&test, 1, 8, 1, "a", 1, 1));
	Assert(!submit(&test, 1, 8, 1, "a", 1, 1));
	Assert(submit(&test, 1, 8, 1, "b", 1, 1) == NoRecord);
	Assert(test.calls == 1 && test.directory.count == 1);
	test.dependent = true;
	Assert(submit(&test, 2, 9, 1, "a", 1, 0) == IpmEa01ReasonDenied);
	test.dependent = false;
	Assert(submit(&test, 2, 9, 1, "a", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[0].linked && test.directory.version == 1);
	Assert(!submit(&test, 3, 9, 1, "a", 1, 0));
	Assert(!test.entries[0].linked && test.entries[0].owner.id == 1 && test.entries[0].file.id == 20);

	Assert(!submit(&test, 4, 8, 1, "a", 1, 1));
	Assert(!submit(&test, 3, 9, 1, "a", 1, 0));
	Assert(submit(&test, 5, 9, 1, "a", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[1].linked && test.entries[1].file.id == 21 && test.entries[1].file.generation == 3);
	Assert(submit(&test, 6, 8, 1, "b", 1, 1) == IpmEa01ReasonResourceLimit);
	test.generation = 3;
	Assert(!submit(&test, 7, 9, 1, "a", 1, 0));
	Assert(!test.entries[1].linked && test.directory.version == 4);
}

static void permission_and_closure(void) {
	struct fixture test;
	prepare(&test);
	Assert(!bind_directory(&test, UINT64_MAX, 2));
	Assert(bind_directory(&test, UINT64_MAX, 1));
	Assert(!bind_directory(&test, 10, 2));
	Assert(submit(&test, 1, 9, 1, "x", 1, 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 2, 8, 2, "x", 1, 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 3, 8, 1, "x", 1, 2) == IpmEa01ReasonDenied);
	test.stop = true;
	Assert(submit(&test, 4, 8, 1, "x", 1, 1) == IpmEa01ReasonDenied);
	Assert(test.directory.closed && !test.directory.count && !test.directory.version);
}

static void changed_target_keeps_the_name(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 2));
	Assert(!submit(&test, 1, 8, 1, "x", 1, 1));
	test.replace = true;
	Assert(submit(&test, 2, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[0].linked && test.entries[0].file.generation == 2 && test.directory.version == 1);
}

static void last_version_cannot_wrap(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, UINT64_MAX, 1));
	test.directory.version = UINT64_MAX - 1;
	Assert(!submit(&test, 1, 8, 1, "x", 1, 1));
	Assert(test.entries[0].file.generation == UINT64_MAX && test.entries[0].file.id == UINT64_MAX);
	test.generation = UINT64_MAX;
	Assert(submit(&test, 2, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[0].linked && test.directory.version == UINT64_MAX);
}

static void expired_unlink_keeps_the_name(void) {
	struct fixture test;
	prepare(&test);
	ipm_clock_page_t clock_page = {
		.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
		.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &clock_page}, .deadline = {2, 12, 20}};
	test.limit = &limit;
	Assert(bind_directory(&test, 20, 1));
	Assert(!submit(&test, 1, 8, 1, "x", 1, 1));
	clock_page.sequence++;
	clock_page.latest = 20;
	Assert(submit(&test, 2, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[0].linked && test.directory.version == 1);
}

static void changing_deadline_prevents_handoff(void) {
	struct fixture test;
	prepare(&test);
	ipm_clock_page_t clock_page = {
		.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
		.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &clock_page}, .deadline = {2, 12, 20}};
	test.limit = &limit;
	Assert(bind_directory(&test, 20, 1));

	test.extend_before_commit = true;
	Assert(submit(&test, 1, 8, 1, "x", 1, 1) == IpmEa01ReasonDenied);
	Assert(!test.issued && !test.directory.count && !limit.clock.sampled);

	test.extend_before_commit = false;
	limit.deadline.expires_at = 20;
	Assert(!submit(&test, 2, 8, 1, "x", 1, 1));
	clock_page.sequence++;
	test.extend_before_commit = true;
	Assert(submit(&test, 3, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.issued == 1 && test.entries[0].linked && limit.clock.sampled == 1);
}

static void parents_have_separate_names_and_receipts(void) {
	struct fixture a, b;
	prepare(&a);
	prepare_neighbor(&a, &b);
	Assert(bind_directory(&a, 22, 2));
	Assert(bind_directory(&b, 20, 2));
	Assert(!submit(&a, 1, 8, 1, "x", 1, 1));
	Assert(!submit(&b, 1, 8, 1, "x", 1, 1));
	Assert(a.entries[0].file.id == 22 && b.entries[0].file.id == 20);
	Assert(!submit(&a, 2, 9, 1, "x", 1, 0));
	Assert(!a.entries[0].linked && b.entries[0].linked);

	b.stop = true;
	Assert(submit(&b, 2, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(b.control.closed && !a.control.closed && b.entries[0].linked);
	Assert(!submit(&a, 3, 8, 1, "x", 1, 1));
	Assert(a.entries[1].file.id == 23 && a.entries[1].file.generation == 3);
	Assert(!submit(&b, 1, 8, 1, "x", 1, 1));
	Assert(b.calls == 2 && b.directory.count == 1);
}

static unsigned control_request(struct fixture *test, uint16_t kind, uint8_t id, uint8_t generation,
				ipm_ea01_source_t source) {
	const uint8_t body[] = {0x81, 0x82, id, generation};
	uint8_t frame[IpmFrameHeaderSize + sizeof(body)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', kind, sizeof(body), ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, body, sizeof(body));
	const size_t size = ipm_directory_receive(test->table, source, frame, sizeof(frame), reply, sizeof(reply));
	if (!size) return InvalidFrame;
	if (size == IpmFrameHeaderSize + 4) return NoRecord;
	Assert(size == IpmFrameHeaderSize + 8 && reply[IpmFrameHeaderSize + 2] == 2);
	if (reply[IpmFrameHeaderSize + 5] == test->control.id.id)
		Assert(reply[IpmFrameHeaderSize + 7] == test->control.phase);
	return reply[IpmFrameHeaderSize + 5];
}

static bool disclose_created(void *context, const ipm_ea01_submit_t *request,
			     ipm_ea01_source_t source, ipm_ea01_ref_t file) {
	struct fixture *test = context;
	test->disclosures++;
	Assert(test->last.action == IpmFileCreate && test->last.serial == request->serial);
	Assert(source.principal.id == 1 && source.reply_endpoint.id == 17);
	Assert(test->last.file.id == file.id && test->last.file.generation == file.generation);
	if (test->stop_at_disclosure)
		Assert(control_request(test, IpmEa01ControlStop, 3, 1, source) == NoRecord);
	if (test->expire_at_disclosure) {
		test->expire_at_disclosure->sequence++;
		if (test->extend_at_disclosure) test->limit->deadline.expires_at++;
		else test->expire_at_disclosure->latest = 20;
	}
	return test->permit_reference;
}

static void created_reference_is_not_replayed(void) {
	struct fixture test;
	prepare(&test);
	test.check_reference = test.permit_reference = true;
	test.scope_generation = test.authority_generation = 7;
	ipm_ea01_scope_config_t receiver = receiver_for(&test);
	receiver.reference_epoch = 7;
	Assert(bind_with(&test, UINT64_MAX, 1, test.entries, receiver));
	test.expected = (ipm_ea01_ref_t){UINT64_MAX, 7};
	Assert(!submit(&test, 1, 8, 7, "x", 1, 1));

	/* 本文を要求する状態照会にも作成時の参照を含めない。 */
	const uint8_t status[] = {0x83, 0x82, 11, 7, 1, 0xf5};
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	uint8_t frame[IpmFrameHeaderSize + sizeof(status)], reply[IpmEa01ReferenceReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01Status, sizeof(status), ++test.sequence);
	memcpy(frame + IpmFrameHeaderSize, status, sizeof(status));
	Assert(ipm_directory_receive(test.table, source, frame, sizeof(frame), reply, sizeof(reply)) ==
	       IpmFrameHeaderSize + 12);
	Assert(reply[IpmFrameHeaderSize + 11] == 0xf6);

	test.expected = (ipm_ea01_ref_t){0};
	Assert(!submit(&test, 1, 8, 7, "x", 1, 1));
	Assert(!submit(&test, 2, 9, 7, "x", 1, 0));
	Assert(!submit(&test, 1, 8, 7, "x", 1, 1));
	Assert(test.issued == 2 && test.disclosures == 1 && !test.entries[0].linked);
}

static void denied_disclosure_preserves_creation(void) {
	enum { Deny, Stop, ShortReply, Expire, Extend, ReplacePage };
	for (unsigned mode = Deny; mode <= ReplacePage; ++mode) {
		struct fixture test;
		prepare(&test);
		ipm_clock_page_t clock_page = {
			.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
			.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
		ipm_time_limit_t limit = {.clock = {.page = &clock_page}, .deadline = {2, 12, 20}};
		test.check_reference = true;
		test.permit_reference = mode != Deny;
		test.stop_at_disclosure = mode == Stop;
		test.short_reply = mode == ShortReply;
		ipm_clock_page_t next = clock_page;
		next.sequence++;
		test.limit = mode >= Expire ? &limit : NULL;
		test.replacement_page = mode == ReplacePage ? &next : NULL;
		test.expire_at_disclosure = mode == Expire || mode == Extend ? &clock_page : NULL;
		test.extend_at_disclosure = mode == Extend;
		Assert(bind_directory(&test, 20, 1));
		Assert(!submit(&test, 1, 8, 1, "x", 1, 1));
		Assert(test.entries[0].linked && test.directory.version == 1);
		Assert(test.directory.closed == test.stop_at_disclosure);
		const unsigned disclosures = mode != ShortReply && mode != ReplacePage;
		Assert(test.disclosures == disclosures);
		if (mode == Extend || mode == ReplacePage) Assert(limit.clock.sampled == 1 && !limit.closed);

		test.short_reply = false;
		test.permit_reference = true;
		Assert(!submit(&test, 1, 8, 1, "x", 1, 1));
		Assert(test.issued == 1 && test.disclosures == disclosures);
	}
}

static void uncertain_creation_stays_quarantined(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 2));
	test.status = IpmDirectoryUnknown;
	Assert(submit(&test, 1, 8, 1, "a", 1, 1) == IpmEa01ReasonResultUnavailable);
	Assert(!test.directory.count && !test.directory.version && test.issued == 1);

	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	Assert(control_request(&test, IpmEa01ControlStop, 3, 1, source) == 12);
	Assert(test.control.phase == IpmEa01ControlQuarantined);
	Assert(control_request(&test, IpmEa01ControlStatus, 12, 1, source) == 12);
	Assert(test.control.closed && test.control.phase == IpmEa01ControlQuarantined);
	Assert(submit(&test, 1, 8, 1, "a", 1, 1) == IpmEa01ReasonResultUnavailable);
	Assert(test.issued == 1 && !test.directory.count);
}

static void reserved_layout_binds_every_field(void) {
	ipm_data_metadata_t rows[DirectoryFields + 1] = {{.offset = 0, .size = 1}};
	fault = NoFault;
	memcpy(rows + 1, directory_layout, sizeof(directory_layout));
	Assert(open_with_layout(7, rows, DirectoryFields + 1));

	for (size_t i = 0; i < DirectoryFields; ++i) {
		memcpy(rows, directory_layout, sizeof(directory_layout));
		rows[i].digest[31] ^= 1;
		Assert(!open_with_layout(7, rows, DirectoryFields));
		Assert(!disk.issued && !directory_devices.data_owner);

		rows[i] = directory_layout[i];
		rows[i].size--;
		Assert(!open_with_layout(7, rows, DirectoryFields));

		memmove(rows + i, rows + i + 1, (DirectoryFields - i - 1) * sizeof(*rows));
		Assert(!open_with_layout(7, rows, DirectoryFields - 1));
	}
}

/* filesystem.service と同じ要求と応答で、起動世代の上位ビットまで照合する。 */
static void system_port_full_epoch(void) {
	const uint8_t request[] = {
		0x45, 0x41, 0x30, 0x31, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x4a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x8a, 0x82, 0x0b, 0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0x01, 0x00, 0x77, 0x3a, 0x3a, 0x65, 0x61, 0x3a, 0x3a, 0x63, 0x6f, 0x72,
		0x65, 0x3a, 0x3a, 0x66, 0x69, 0x6c, 0x65, 0x5f, 0x63, 0x72, 0x65, 0x61,
		0x74, 0x65, 0x01, 0x82, 0x01, 0x01, 0x82, 0x08, 0x1b, 0xfe, 0xdc, 0xba,
		0x98, 0x76, 0x54, 0x32, 0x10, 0xf6, 0x82, 0x11, 0x01, 0x83, 0x82, 0x03,
		0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x61, 0x61, 0x82,
		0x01, 0x01,
	};
	const uint8_t receipt[] = {
		0x45, 0x41, 0x30, 0x31, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
		0x14, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x83, 0x00, 0x01, 0x86, 0x82, 0x0b, 0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76,
		0x54, 0x32, 0x10, 0x01, 0x02, 0x01, 0x00, 0xf6,
	};

	ipm_directory_port_t port = {0};
	fault = NoFault;
	open_directory_disk_for_epoch(UINT64_C(0xfedcba9876543210));
	Assert(ipm_directory_open(&port, &disk));
	Assert(ipm_data_verify_metadata(&disk));

	memcpy(page + 4, request, sizeof(request));
	Assert(ipm_directory_submit(&port, page + 4, sizeof(request)) == sizeof(receipt));
	Assert(!memcmp(page + 4, receipt, sizeof(receipt)));
	Assert(port.media.entry.linked && disk.issued == DirectoryFields + 4);
}

static void system_port_keeps_the_request_across_io(void) {
	struct fixture test;
	prepare(&test);
	ipm_directory_port_t port = {0};
	test.port = &port;
	test.scope_generation = test.authority_generation = 7;
	fault = NoFault;
	open_directory_disk();
	Assert(ipm_directory_open(&port, &disk));
	Assert(!ipm_directory_open(&port, &disk));
	Assert(submit(&test, 1, 8, 7, "a", 1, 1) == InvalidFrame);
	Assert(ipm_data_verify_metadata(&disk));
	Assert(!ipm_directory_submit(&port, page + 4, IpmDirectoryFrame + 1));
	Assert(submit(&test, 1, 8, 6, "a", 1, 1) == IpmEa01ReasonDenied);
	Assert(!submit(&test, 2, 8, 7, "a", 1, 1));
	Assert(port.media.entry.linked && disk.issued == DirectoryFields + 4);
	Assert(!submit(&test, 2, 8, 7, "a", 1, 1));
	Assert(disk.issued == DirectoryFields + 4);
	Assert(!submit(&test, 3, 9, 7, "a", 1, 0));
	Assert(!port.media.entry.linked && disk.issued == DirectoryFields + 8);
}

static void stop_before_extent_publication(void) {
	struct fixture test;
	prepare(&test);
	ipm_directory_port_t port = {0};
	test.port = &port;
	test.scope_generation = test.authority_generation = 7;
	test.expected = (ipm_ea01_ref_t){20, 7};
	ipm_data_metadata_t rows[DirectoryFields];
	memcpy(rows, directory_layout, sizeof(rows));
	rows[0] = extent_blocks;
	fault = StopOnExtentRead;
	Assert(open_with_layout(7, rows, DirectoryFields));
	Assert(ipm_directory_open(&port, &disk) && ipm_data_verify_metadata(&disk));
	Assert(!submit(&test, 1, 8, 7, "a", 1, 1));

	const char operation[] = "::ea::core::file_bind_extent";
	const uint8_t head[] = {0x8a, 0x82, 13, 7, 1, 0, 0x78, sizeof(operation) - 1};
	const uint8_t tail[] = {1, 0x82, 1, 1, 0x82, 10, 1, 0xf6, 0x82, 17, 1,
				0x84, 0x82, 20, 7, 0x82, 10, 2, 0, 8};
	const size_t length = sizeof(head) + sizeof(operation) - 1 + sizeof(tail);
	ipm_write_frame_header(page, '0', IpmEa01Submit, length, 2);
	uint8_t *body = page + IpmFrameHeaderSize;
	memcpy(body, head, sizeof(head));
	memcpy(body + sizeof(head), operation, sizeof(operation) - 1);
	memcpy(body + length - sizeof(tail), tail, sizeof(tail));
	Assert(!ipm_directory_submit(&port, page, IpmFrameHeaderSize + length));
	Assert(disk.issued == DirectoryFields + 7 && disk.stopped && !port.media.entry.bound);
	Assert(port.body.file.closed && !port.body.file.version && port.body.file.phase == IpmStorageQuarantined);
	fault = NoFault;
}

static void signed_directory_updates_the_reserved_page(void) {
	struct fixture test;
	prepare(&test);
	test.scope_generation = test.authority_generation = 7;
	ipm_ea01_scope_config_t receiver = receiver_for(&test);
	ipm_directory_media_t parent = {0};
	fault = NoFault;
	open_directory_disk();
	Assert(!ipm_directory_bind_media(test.table, &parent, &disk, &receiver));
	receiver.reference_epoch = 7;
	Assert(ipm_directory_bind_media(test.table, &parent, &disk, &receiver));
	Assert(ipm_data_verify_metadata(&disk));
	Assert(submit(&test, 1, 8, 7, "b", 1, 1) == IpmEa01ReasonDenied);
	Assert(submit(&test, 2, 9, 7, "a", 1, 1) == IpmEa01ReasonDenied);
	Assert(disk.issued == DirectoryFields && !parent.entry.linked);

	Assert(!submit(&test, 3, 8, 7, "a", 1, 1));
	uint8_t expected[4096] = {0x86, 1, 1, 0x82, 3, 1, 0x82, 20, 1, 0x82, 1, 1, 0x61, 'a'};
	Assert(parent.entry.linked && disk.issued == DirectoryFields + 4 && !memcmp(media, expected, sizeof(media)));
	Assert(!submit(&test, 3, 8, 7, "a", 1, 1));
	Assert(disk.issued == DirectoryFields + 4);

	Assert(!submit(&test, 4, 9, 7, "a", 1, 0));
	expected[2] = 2;
	Assert(!parent.entry.linked && disk.issued == DirectoryFields + 8 && !memcmp(media, expected, sizeof(media)));
	Assert(submit(&test, 5, 8, 7, "a", 1, 1) != IpmEa01ReasonNone);
	Assert(parent.directory.version == 2 && disk.issued == DirectoryFields + 8);
}

/* 作成と削除のどちらでも、停止後の再送と遅延通知では確定させない。 */
static void interrupted_change(enum directory_fault failure, bool unlink) {
	struct fixture test;
	prepare(&test);
	ipm_directory_port_t port = {0};
	test.port = &port;
	test.scope_generation = test.authority_generation = 7;
	fault = NoFault;
	open_directory_disk();
	Assert(ipm_directory_open(&port, &disk));
	Assert(ipm_data_verify_metadata(&disk));
	if (unlink) Assert(!submit(&test, 1, 8, 7, "a", 1, 1));

	const uint8_t serial = unlink ? 2 : 1;
	const uint8_t authority = unlink ? 9 : 8;
	fault = failure;
	Assert(submit(&test, serial, authority, 7, "a", 1, !unlink) == IpmEa01ReasonResultUnavailable);
	Assert(disk.stopped && !disk.busy && port.media.directory.closed);
	Assert(port.media.entry.linked == unlink && port.media.directory.version == (unsigned)unlink);
	Assert(disk.reported_failure == (failure == FailedWrite || failure == FailedFlush));
	Assert(rejections == (failure == TornWrite || failure == WrongReadback));

	const uint64_t issued = disk.issued;
	const ipm_data_request_t pending = disk.pending;
	if (pending.serial) Assert(!ipm_data_complete(&disk, disk.policy.adapter, pending, true, 0));
	Assert(submit(&test, serial, authority, 7, "a", 1, !unlink) == InvalidFrame);
	Assert(submit(&test, serial + 1, authority, 7, "a", 1, !unlink) == InvalidFrame);
	Assert(disk.issued == issued && disk.pending.serial == pending.serial && disk.stopped);
	Assert(port.media.entry.linked == unlink && port.media.directory.version == (unsigned)unlink);
}

static void interrupted_changes_stay_quarantined(void) {
	const enum directory_fault failures[] = {
		LostWriteReport, FailedWrite, MissingFlush, FailedFlush, WrongReadback, WrongExtent, TornWrite,
	};
	for (size_t i = 0; i < sizeof(failures) / sizeof(*failures); ++i) {
		interrupted_change(failures[i], false);
		interrupted_change(failures[i], true);
	}
	fault = NoFault;
}

static void missing_sync_does_not_publish_the_name(void) {
	struct fixture test;
	prepare(&test);
	test.scope_generation = test.authority_generation = 7;
	ipm_ea01_scope_config_t receiver = receiver_for(&test);
	receiver.reference_epoch = 7;
	ipm_directory_media_t parent = {0};
	fault = MissingFlush;
	open_directory_disk();
	Assert(ipm_directory_bind_media(test.table, &parent, &disk, &receiver));
	Assert(ipm_data_verify_metadata(&disk));

	Assert(submit(&test, 1, 8, 7, "a", 1, 1) == IpmEa01ReasonResultUnavailable);
	Assert(parent.directory.closed && !parent.entry.linked && !parent.directory.version);
	Assert(disk.stopped && disk.last_write == DirectoryFields + 2 && !disk.flushed_write);
	Assert(submit(&test, 1, 8, 7, "a", 1, 1) == IpmEa01ReasonResultUnavailable);
	Assert(disk.issued == DirectoryFields + 3);
}

static void boot_generation_binds_directory_requests(void) {
	struct fixture test;
	prepare(&test);
	ipm_ea01_scope_config_t receiver = receiver_for(&test);
	receiver.reference_epoch = 7;
	Assert(bind_with(&test, 20, 2, test.entries, receiver));

	/* 受付・権限・親のどれも過去の起動から引き継がない。 */
	Assert(submit(&test, 1, 8, 7, "x", 1, 1) == InvalidFrame);
	test.scope_generation = 7;
	Assert(submit(&test, 1, 8, 7, "x", 1, 1) == NoRecord);
	test.authority_generation = 7;
	Assert(submit(&test, 1, 8, 1, "x", 1, 1) == IpmEa01ReasonDenied);
	Assert(!test.calls && !test.directory.count);
	Assert(!submit(&test, 2, 8, 7, "x", 1, 1));
	Assert(test.entries[0].owner.generation == 1);
	Assert(submit(&test, 3, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[0].linked && !submit(&test, 4, 9, 7, "x", 1, 0));

	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	Assert(control_request(&test, IpmEa01ControlStop, 3, 1, source) == InvalidFrame);
	Assert(!test.control.closed);
	Assert(control_request(&test, IpmEa01ControlStop, 3, 7, source) == 12);
	Assert(control_request(&test, IpmEa01ControlStatus, 12, 1, source) == InvalidFrame);
	Assert(control_request(&test, IpmEa01ControlStatus, 12, 7, source) == 12);
}

static void control_routes_by_kind_and_generation(void) {
	struct fixture a, b;
	prepare(&a);
	prepare_neighbor(&a, &b);
	/* a の受付番号と b の停止確認番号を同じ値にする。 */
	b.control.id.id = a.scope;
	Assert(bind_directory(&a, 20, 2));
	Assert(bind_directory(&b, 22, 2));
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	const ipm_ea01_source_t stale = {{1, 2}, {17, 1}};
	Assert(control_request(&a, IpmEa01ControlStop, 4, 2, source) == InvalidFrame);
	Assert(control_request(&a, IpmEa01ControlStop, 4, 1, stale) == NoRecord);
	Assert(!a.control.closed && !b.control.closed);
	Assert(control_request(&a, IpmEa01ControlStop, 4, 1, source) == 11);
	Assert(!a.control.closed && b.control.closed);
	Assert(control_request(&a, IpmEa01ControlStatus, 11, 1, stale) == NoRecord);
	Assert(control_request(&a, IpmEa01ControlStatus, 11, 1, source) == 11);
	Assert(!submit(&a, 1, 8, 1, "x", 1, 1));
	Assert(submit(&b, 1, 8, 1, "x", 1, 1) == IpmEa01ReasonDenied);
}

static void reserved_numbers_survive_stop(void) {
	struct fixture a, b;
	prepare(&a);
	prepare_neighbor(&a, &b);
	Assert(bind_directory(&a, UINT64_MAX - 2, 3));
	a.stop = true;
	Assert(submit(&a, 1, 8, 1, "x", 1, 1) == IpmEa01ReasonDenied);
	Assert(!bind_directory(&b, UINT64_MAX, 1));
	Assert(!bind_directory(&b, UINT64_MAX - 3, 2));
	Assert(!bind_directory(&b, UINT64_MAX - 4, 5));
	Assert(a.catalog.count == 1 && !b.directory.slot);
	Assert(bind_directory(&b, UINT64_MAX - 4, 2));
	Assert(!submit(&b, 1, 8, 1, "x", 1, 1));
}

static void routing_ids_must_be_distinct(void) {
	struct fixture a, b;
	prepare(&a);
	Assert(bind_directory(&a, 20, 2));
	prepare_neighbor(&a, &b);
	b.control.target = (ipm_ea01_ref_t){3, 2};
	Assert(!bind_directory(&b, 22, 2));
	prepare_neighbor(&a, &b);
	b.scope = a.scope;
	Assert(!bind_directory(&b, 22, 2));
	prepare_neighbor(&a, &b);
	b.control.id = a.control.id;
	Assert(!bind_directory(&b, 22, 2));
	Assert(a.catalog.count == 1 && !b.directory.slot);
}

static void overlapping_tables_preserve_receipts(void) {
	struct fixture a, b;
	prepare(&a);
	prepare_neighbor(&a, &b);
	Assert(bind_directory(&a, 20, 2));
	Assert(!submit(&a, 1, 8, 1, "x", 1, 1));
	Assert(!submit(&a, 2, 8, 1, "y", 1, 1));

	ipm_ea01_scope_config_t config = receiver_for(&b);
	config.records = &a.records[1];
	config.count = 1;
	Assert(!bind_with(&b, 22, 2, b.entries, config));
	config = receiver_for(&b);
	config.envelopes = a.envelopes + sizeof(a.envelopes) - 1;
	config.envelope_capacity = 1;
	config.count = 1;
	Assert(!bind_with(&b, 22, 2, b.entries, config));
	config = receiver_for(&b);
	Assert(!bind_with(&b, 22, 2, &a.entries[1], config));
	config.envelopes = (uint8_t *)b.entries;
	config.envelope_capacity = sizeof(b.entries);
	Assert(!bind_with(&b, 22, 2, b.entries, config));
	Assert(a.catalog.count == 1 && !b.directory.slot);
	Assert(!submit(&a, 2, 8, 1, "y", 1, 1));
	Assert(a.calls == 2 && a.directory.version == 2);
	Assert(bind_directory(&b, 22, 2));
}

static void clock_history_is_private(void) {
	struct fixture a, b;
	prepare(&a);
	prepare_neighbor(&a, &b);
	ipm_clock_page_t clock_page = {
		.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1,
		.guarantees = 1, .earliest = 17, .latest = 18, .boundary_delay = 1};
	ipm_time_limit_t first = {.clock = {.page = &clock_page}, .deadline = {2, 12, 20}};
	ipm_time_limit_t second = first;
	a.limit = b.limit = &first;
	Assert(bind_directory(&a, 20, 2));
	Assert(!bind_directory(&b, 22, 2));
	b.limit = &second;
	Assert(bind_directory(&b, 22, 2));
	Assert(!submit(&a, 1, 8, 1, "x", 1, 1));
	Assert(!submit(&b, 1, 8, 1, "x", 1, 1));
	Assert(!first.closed && !second.closed);
}

static void invalid_count_refuses_new_records(void) {
	struct fixture test;
	prepare(&test);
	Assert(bind_directory(&test, 20, 1));
	test.directory.count = 2;
	Assert(submit(&test, 1, 8, 1, "x", 1, 1) == InvalidFrame);
	Assert(!test.calls && !test.records[0].serial && !test.directory.version);
}

static void moved_reservation_is_rejected(void) {
	struct fixture a, b;
	prepare(&a);
	prepare_neighbor(&a, &b);
	Assert(bind_directory(&a, 20, 2));
	Assert(bind_directory(&b, 22, 2));
	a.directory.slot = b.directory.slot;
	Assert(submit(&a, 1, 8, 1, "x", 1, 1) == InvalidFrame);
	Assert(!a.calls && !a.directory.count);
	a.directory.slot = &a.slots[0];
	a.directory.scope.config.records = b.records;
	Assert(submit(&a, 1, 8, 1, "x", 1, 1) == InvalidFrame);
	Assert(!a.calls && !b.records[0].serial);
	Assert(!submit(&b, 1, 8, 1, "x", 1, 1));
	Assert(b.entries[0].file.id == 22);
}

#ifdef IPM_TEST_CONCURRENCY
#include "directory_stop.h"
#endif

int main(void) {
#ifdef IPM_TEST_CONCURRENCY
	RunTest(stop_during_name_change);
#endif
	RunTest(directory_rule_has_no_implicit_rights);
	RunTest(content_rights_are_separate);
	RunTest(reservation_matches_the_entire_rule);
	RunTest(only_the_named_generation_reaches_storage);
	RunTest(storage_confirms_name_changes);
	RunTest(created_reference_is_not_replayed);
	RunTest(denied_disclosure_preserves_creation);
	RunTest(uncertain_creation_stays_quarantined);
	RunTest(parents_have_separate_names_and_receipts);
	RunTest(control_routes_by_kind_and_generation);
	RunTest(boot_generation_binds_directory_requests);
	RunTest(signed_directory_updates_the_reserved_page);
	RunTest(reserved_layout_binds_every_field);
	RunTest(system_port_full_epoch);
	RunTest(system_port_keeps_the_request_across_io);
	RunTest(stop_before_extent_publication);
	RunTest(missing_sync_does_not_publish_the_name);
	RunTest(interrupted_changes_stay_quarantined);
	RunTest(reserved_numbers_survive_stop);
	RunTest(routing_ids_must_be_distinct);
	RunTest(overlapping_tables_preserve_receipts);
	RunTest(clock_history_is_private);
	RunTest(invalid_count_refuses_new_records);
	RunTest(moved_reservation_is_rejected);
	RunTest(names_are_exact_bytes);
	RunTest(invalid_names_never_reach_policy);
	RunTest(unlink_preserves_the_file);
	RunTest(permission_and_closure);
	RunTest(changed_target_keeps_the_name);
	RunTest(last_version_cannot_wrap);
	RunTest(expired_unlink_keeps_the_name);
	RunTest(changing_deadline_prevents_handoff);
	return ipm_test_end();
}
