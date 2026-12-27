/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/directory.h"
#include "../src/clock_page.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

struct fixture {
	ipm_directory_t directory;
	ipm_directory_entry_t entries[8];
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[16];
	uint8_t envelopes[16 * 320];
	uint64_t sequence, generation;
	bool dependent, stop, replace;
	unsigned calls;
};

static bool authorize(void *context, const ipm_ea01_submit_t *request, ipm_directory_action_t action,
		      ipm_ea01_ref_t parent, const ipm_directory_entry_t *entry) {
	struct fixture *test = context;
	test->calls++;
	if (test->stop) {
		const uint8_t stop[] = {0x81, 0x82, 3, 1};
		uint8_t frame[IpmFrameHeaderSize + sizeof(stop)], reply[IpmEa01ReplyCapacity];
		const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
		ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(stop), ++test->sequence);
		memcpy(frame + IpmFrameHeaderSize, stop, sizeof(stop));
		Assert(ipm_ea01_receive(&test->directory.scope, source, frame, sizeof(frame), reply, sizeof(reply)));
		Assert(test->control.closed && test->control.phase == IpmEa01ControlStopped);
	}
	if (parent.id != 3 || parent.generation != 1 || request->authority.generation != 1) return false;
	if (entry->owner.id != request->principal.id || entry->owner.generation != request->principal.generation)
		return false;
	if (action == IpmFileCreate) return request->authority.id == 8;
	return request->authority.id == 9 && entry->file.generation == test->generation;
}

static bool can_unlink(void *context, ipm_ea01_ref_t file) {
	struct fixture *test = context;
	if (test->replace) test->entries[0].file.generation++;
	return !test->dependent && file.generation == test->generation;
}

static bool bind_directory(struct fixture *test, uint64_t first, size_t count) {
	const ipm_directory_policy_t policy = {.directory = {3, 1}, .first_file = first,
		.authorize = authorize, .can_unlink = can_unlink, .context = test};
	const ipm_ea01_scope_config_t receiver = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {17, 1},
		.records = test->records, .count = 16, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .controls = {.records = &test->control, .count = 1}};
	return ipm_directory_bind(&test->directory, &policy, test->entries, count, &receiver);
}

static void prepare(struct fixture *test) {
	*test = (struct fixture){.control = {
		.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}}, .generation = 1};
}

enum { InvalidFrame = 254, NoRecord = 255 };

static unsigned submit(struct fixture *test, uint8_t serial, uint8_t authority, uint8_t parent_generation,
		       const char *name, size_t length, uint8_t owner) {
	const char *operation = owner ? "::ea::core::file_create" : "::ea::core::file_unlink";
	uint8_t frame[IpmFrameHeaderSize + 320], reply[IpmEa01ReplyCapacity];
	uint8_t *body = frame + IpmFrameHeaderSize;
	const uint8_t head[] = {0x8a, 0x82, 11, 1, serial, 0, (uint8_t)(0x60 + strlen(operation))};
	const uint8_t args[] = {1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 17, 1,
				owner ? 0x83 : 0x82, 0x82, 3, parent_generation};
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
	const size_t size = ipm_ea01_receive(&test->directory.scope, source, frame, IpmFrameHeaderSize + at,
					     reply, sizeof(reply));
	if (!size) return InvalidFrame;
	const uint8_t *result = reply + IpmFrameHeaderSize;
	if (size == IpmFrameHeaderSize + 4) {
		Assert(!memcmp(result, (uint8_t[]){0x83, 1, 0, 0xf6}, 4));
		return NoRecord;
	}
	Assert(size == IpmFrameHeaderSize + 12 && result[7] == serial);
	Assert(result[8] == (result[10] ? IpmEa01NotIssued : IpmEa01Completed));
	Assert(result[9] == (result[10] ? IpmEa01OutcomeFailure : IpmEa01OutcomeSuccess));
	return result[10];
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
	Assert(bind_directory(&test, 20, 1));
	Assert(!submit(&test, 1, 8, 1, "x", 1, 1));
	ipm_time_limit_t limit = {.closed = true};
	test.directory.policy.limit = &limit;
	Assert(submit(&test, 2, 9, 1, "x", 1, 0) == IpmEa01ReasonDenied);
	Assert(test.entries[0].linked && test.directory.version == 1);
}

int main(void) {
	RunTest(names_are_exact_bytes);
	RunTest(invalid_names_never_reach_policy);
	RunTest(unlink_preserves_the_file);
	RunTest(permission_and_closure);
	RunTest(changed_target_keeps_the_name);
	RunTest(last_version_cannot_wrap);
	RunTest(expired_unlink_keeps_the_name);
	return ipm_test_end();
}
