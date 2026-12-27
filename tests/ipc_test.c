/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/ipc.h"
#include "../src/wire_write.h"
#include "../src/clock_page.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

struct side {
	ipm_ea01_record_t records[12];
	ipm_ea01_control_record_t control;
	uint8_t envelopes[12 * 96];
};

struct fixture {
	ipm_ipc_t ipc;
	struct side sides[2];
	uint8_t input[5], output[4];
	uint64_t sequence;
	unsigned copies;
	uint32_t denied, stop_at;
};

static size_t dispatch(struct fixture *test, bool receiver, uint16_t kind, const uint8_t *body,
		       size_t size, uint8_t *reply) {
	ipm_ea01_scope_t *side = receiver ? &test->ipc.target : &test->ipc.source;
	const ipm_ea01_source_t source = {side->config.owner, side->config.recipient};
	uint8_t frame[IpmFrameHeaderSize + 96];
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, body, size);
	return ipm_ea01_receive(side, source, frame, IpmFrameHeaderSize + size, reply, IpmEa01ReplyCapacity);
}

static void stop(struct fixture *test, bool receiver) {
	const uint8_t body[] = {0x81, 0x82, 3, 7};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(dispatch(test, receiver, IpmEa01ControlStop, body, sizeof(body), reply));
}

static bool check(void *context, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		  ipm_ea01_ref_t object, uint64_t offset, uint64_t length) {
	struct fixture *test = context;
	if (right == test->stop_at) stop(test, true);
	if (test->denied & right || authority.generation != 1 || object.generation != 1) return false;
	if (right == IpmIpcReceive) return holder.id == 2 && authority.id == 9 && object.id == 3;
	if (holder.id != 1 || authority.id != 8) return false;
	if (right == IpmIpcLink) return object.id == 17 || object.id == 18;
	if (right == IpmIpcRead) return object.id == 4 && offset == 1 && length == 3;
	return object.id == 3 && (right == IpmIpcSend || right == IpmIpcUnlink);
}

static void deliver(void *context, const ipm_ipc_message_t *message, const uint8_t *data) {
	struct fixture *test = context;
	Assert(message->length == 3 && message->source.id == 17 && message->target.id == 18);
	Assert(message->serial && message->version == 2 && data != test->input + 1);
	memcpy(test->output, data, 3);
	test->copies++;
}

static ipm_ea01_scope_config_t side_config(struct side *side, uint64_t index) {
	const ipm_ea01_ref_t owner = {1 + index, 1};
	side->control = (ipm_ea01_control_record_t){
		.target = {3, 1}, .id = {13 + index, 1}, .stopper = owner, .observer = owner};
	return (ipm_ea01_scope_config_t){
		.scope = {11 + index, 1}, .owner = owner, .recipient = {17 + index, 1},
		.records = side->records, .count = 12, .envelopes = side->envelopes,
		.envelope_capacity = sizeof(side->envelopes), .reference_epoch = 7,
		.controls = {.records = &side->control, .count = 1}};
}

static void setup(struct fixture *test, uint64_t messages, uint64_t bytes) {
	*test = (struct fixture){.input = "_abc_"};
	const ipm_ipc_policy_t policy = {
		.channel = {3, 1}, .buffer = {4, 1}, .max_length = 4, .messages = messages, .bytes = bytes,
		.check = check, .deliver = deliver, .context = test};
	const ipm_ea01_scope_config_t source = side_config(&test->sides[0], 0);
	const ipm_ea01_scope_config_t target = side_config(&test->sides[1], 1);
	Assert(ipm_ipc_bind(&test->ipc, &policy, &source, &target));
	Assert(!ipm_ipc_bind(&test->ipc, &policy, &source, &target));
	test->ipc.input = (ipm_cbor_span_t){test->input, sizeof(test->input)};
	test->ipc.version = 2;
}

static bool submit(struct fixture *test, bool receiver, uint8_t serial, const char *name,
		   const uint8_t *args, size_t size) {
	uint8_t body[96] = {0x8a, 0x82, 11 + receiver, 7, serial, 0};
	size_t pos = 6;
	const size_t length = strlen(name);
	if (length < 24) body[pos++] = (uint8_t)(0x60 + length);
	else {
		body[pos++] = 0x78;
		body[pos++] = (uint8_t)length;
	}
	memcpy(body + pos, name, length);
	pos += length;
	const uint8_t refs[] = {1, 0x82, 1 + receiver, 1, 0x82, 8 + receiver, 7, 0xf6, 0x82, 17 + receiver, 1};
	memcpy(body + pos, refs, sizeof(refs));
	pos += sizeof(refs);
	memcpy(body + pos, args, size);
	uint8_t reply[IpmEa01ReplyCapacity];
	const size_t n = dispatch(test, receiver, IpmEa01Submit, body, pos + size, reply);
	return n == 36 && reply[32] == IpmEa01Completed && reply[33] == IpmEa01OutcomeSuccess;
}

static const uint8_t endpoints[] = {0x82, 0x82, 17, 7, 0x82, 18, 7};
static const uint8_t range[] = {0x84, 0x82, 3, 7, 0x82, 4, 7, 1, 3};
static const uint8_t channel[] = {0x81, 0x82, 3, 7};

static bool connect_channel(struct fixture *test) {
	return submit(test, false, 1, "::ea::core::ipc_connect", endpoints, sizeof(endpoints));
}

static bool enqueue(struct fixture *test, uint8_t serial) {
	return submit(test, false, serial, "::ea::core::ipc_send", range, sizeof(range));
}

static bool receive(struct fixture *test, uint8_t serial) {
	return submit(test, true, serial, "::ea::core::ipc_receive", channel, sizeof(channel));
}

static void fixed_bytes_and_duplicates(void) {
	struct fixture test;
	setup(&test, 2, 6);
	Assert(connect_channel(&test) && enqueue(&test, 2));
	memcpy(test.input + 1, "xyz", 3);
	Assert(!test.copies && !enqueue(&test, 3));
	Assert(receive(&test, 1) && !memcmp(test.output, "abc", 3));
	Assert(enqueue(&test, 2) && !receive(&test, 2));
	Assert(enqueue(&test, 4) && receive(&test, 1) && test.copies == 1);
	Assert(receive(&test, 3) && !memcmp(test.output, "xyz", 3));
	Assert(test.ipc.sent == 2 && test.ipc.bytes == 6 && test.ipc.received == 2);
	Assert(test.copies == 2 && test.ipc.last_delivery.serial == 4);
}

static void separate_budgets_and_access(void) {
	for (unsigned i = 0; i < 2; i++) {
		struct fixture test;
		setup(&test, i ? 1 : 2, i ? 6 : 5);
		Assert(connect_channel(&test));
		test.denied = IpmIpcRead;
		Assert(!enqueue(&test, 2));
		test.denied = IpmIpcSend;
		Assert(!enqueue(&test, 3));
		test.denied = IpmIpcReceive;
		Assert(enqueue(&test, 4) && !receive(&test, 1));
		test.denied = 0;
		Assert(receive(&test, 2) && !enqueue(&test, 5));
		Assert(test.copies == 1 && test.ipc.sent == 1 && test.ipc.bytes == 3);
	}
}

static void cancellation_before_disclosure(void) {
	for (unsigned i = 0; i < 4; i++) {
		struct fixture test;
		setup(&test, 2, 6);
		Assert(connect_channel(&test) && enqueue(&test, 2));
		if (i == 0) test.denied = IpmIpcRead;
		if (i == 1) test.stop_at = IpmIpcReceive;
		if (i == 2) stop(&test, false);
		if (i == 3) Assert(submit(&test, false, 3, "::ea::core::ipc_disconnect", channel, sizeof(channel)));
		Assert(!receive(&test, 1));
		test.denied = 0;
		Assert(!receive(&test, 2) && !test.copies && !test.ipc.pending.serial);
		Assert(test.ipc.sent == 1 && test.ipc.bytes == 3);
		if (i) Assert(test.ipc.closed && !enqueue(&test, 4));
	}
}

static void generations_and_ranges(void) {
	struct fixture test;
	setup(&test, 2, 6);
	uint8_t old[sizeof(endpoints)];
	memcpy(old, endpoints, sizeof(old));
	old[6]--;
	Assert(!submit(&test, false, 1, "::ea::core::ipc_connect", old, sizeof(old)));
	Assert(submit(&test, false, 2, "::ea::core::ipc_connect", endpoints, sizeof(endpoints)));
	Assert(!submit(&test, true, 1, "::ea::core::ipc_send", range, sizeof(range)));

	uint8_t args[sizeof(range)];
	memcpy(args, range, sizeof(args));
	args[3]--;
	Assert(!submit(&test, false, 3, "::ea::core::ipc_send", args, sizeof(args)));
	args[3]++;
	args[6]--;
	Assert(!submit(&test, false, 4, "::ea::core::ipc_send", args, sizeof(args)));
	args[6]++;
	args[7] = 4;
	Assert(!submit(&test, false, 5, "::ea::core::ipc_send", args, sizeof(args)));

	test.ipc.input.data = test.ipc.snapshot;
	Assert(!enqueue(&test, 6));
	test.ipc.input.data = test.sides[1].envelopes;
	Assert(!enqueue(&test, 7));
	Assert(!test.ipc.sent && !test.ipc.bytes && !test.copies);
}

static void stop_with_full_ledgers(void) {
	struct fixture test;
	setup(&test, 2, 6);
	Assert(connect_channel(&test));
	for (uint8_t i = 1; i <= 12; i++) Assert(!receive(&test, i));
	Assert(enqueue(&test, 2));
	for (uint8_t i = 3; i <= 12; i++) Assert(!enqueue(&test, i));
	stop(&test, true);
	Assert(test.ipc.closed && !test.ipc.pending.serial && !test.copies);
	Assert(test.sides[1].control.phase == IpmEa01ControlStopped);
	Assert(test.ipc.sent == 1 && test.ipc.bytes == 3);
}

static void expiry_before_receive(void) {
	struct fixture test;
	setup(&test, 2, 6);
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 7, .epoch = 1, .sequence = 1, .guarantees = 1,
		.earliest = 10, .latest = 11, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {1, 10, 20}};
	test.ipc.policy.limit = &limit;
	Assert(connect_channel(&test));
	page.sequence++;
	Assert(enqueue(&test, 2));
	page.sequence++;
	page.latest = 20;
	Assert(!receive(&test, 1));
	Assert(test.ipc.closed && !test.ipc.pending.serial && !test.copies && limit.closed);
	Assert(test.ipc.sent == 1 && test.ipc.bytes == 3);
}

int main(void) {
	RunTest(generations_and_ranges);
	RunTest(stop_with_full_ledgers);
	RunTest(expiry_before_receive);
	RunTest(fixed_bytes_and_duplicates);
	RunTest(separate_budgets_and_access);
	RunTest(cancellation_before_disclosure);
	return ipm_test_end();
}
