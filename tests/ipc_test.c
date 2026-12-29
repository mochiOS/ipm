/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/ipc.h"
#include "../src/ea01_gate.h"
#include "../src/service.h"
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
	unsigned copies, polls;
	ipm_ipc_transfer_t receipt;
	ipm_ipc_receipt_t result;
	bool cancelled, disclosed, remove_limit;
	ipm_clock_page_t *disclosure_clock;
	uint32_t denied, stop_at;
};

static size_t dispatch(struct fixture *test, bool receiver, uint16_t kind, const uint8_t *body,
		       size_t size, uint8_t *reply) {
	ipm_ea01_scope_t *side = receiver ? &test->ipc.target : &test->ipc.source;
	const ipm_ea01_source_t source = {side->config.owner, side->config.recipient};
	uint8_t frame[IpmFrameHeaderSize + 96];
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, body, size);
	return ipm_ipc_receive(&test->ipc, side, source, frame, IpmFrameHeaderSize + size, reply, IpmEa01ReferenceReplyCapacity);
}

static void stop(struct fixture *test, bool receiver) {
	const uint8_t body[] = {0x81, 0x82, 3, 7};
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	Assert(dispatch(test, receiver, IpmEa01ControlStop, body, sizeof(body), reply));
}

static bool check(void *context, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		  ipm_ea01_ref_t object, uint64_t offset, uint64_t length) {
	struct fixture *test = context;
	if (right == test->stop_at) stop(test, true);
	if (right == IpmIpcReceive && test->remove_limit) test->ipc.policy.limit = NULL;
	if (right == IpmIpcSend && test->disclosure_clock) {
		test->disclosure_clock->sequence++;
		test->disclosure_clock = NULL;
	}
	if (test->denied & right || authority.generation != 1 || object.generation != 1) return false;
	if (right == IpmIpcReceive) return holder.id == 2 && authority.id == 9 && object.id == 3;
	if (holder.id != 1 || authority.id != 8) return false;
	if (right == IpmIpcLink) return object.id == 17 || object.id == 18;
	if (right == IpmIpcWrite) return object.id == 4 && !offset && length == sizeof(test->input);
	if (right == IpmIpcRead) return object.id == 4 && offset == 1 && length == 3;
	return object.id == 3 && (right == IpmIpcSend || right == IpmIpcUnlink);
}

static void deliver(void *context, const ipm_ipc_message_t *message, const uint8_t *data) {
	struct fixture *test = context;
	Assert(message->length == 3 && message->source.id == 17 && message->target.id == 18);
	Assert(message->serial && data != test->input + 1);
	Assert((message->version == 1 && !memcmp(data, "abc", 3)) ||
	       (message->version == 2 && !memcmp(data, "xyz", 3)));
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

static void handoff(void *context, const ipm_ipc_transfer_t *unit, const uint8_t *data) {
	struct fixture *test = context;
	Assert(test->ipc.awaiting && !ipm_ipc_poll(&test->ipc));
	test->receipt = *unit;
	deliver(context, &unit->message, data);
}

static ipm_ipc_receipt_t poll_transfer(void *context, bool cancel, ipm_ipc_transfer_t *receipt) {
	struct fixture *test = context;
	test->polls++;
	test->cancelled = cancel;
	*receipt = test->receipt;
	return test->result;
}

static void configure(struct fixture *test, uint64_t messages, uint64_t bytes, bool async, ipm_time_limit_t *limit) {
	*test = (struct fixture){0};
	const ipm_ipc_policy_t policy = {
		.channel = {3, 1}, .buffer = {4, 1}, .max_length = 4, .messages = messages, .bytes = bytes,
		.storage = test->input, .capacity = sizeof(test->input),
		.check = check, .deliver = async ? NULL : deliver, .context = test,
		.limit = limit, .timed_handoff = limit ? handoff : NULL,
		.handoff = async && !limit ? handoff : NULL, .poll = async ? poll_transfer : NULL};
	const ipm_ea01_scope_config_t source = side_config(&test->sides[0], 0);
	const ipm_ea01_scope_config_t target = side_config(&test->sides[1], 1);
	if (limit) {
		ipm_ipc_policy_t plain = policy;
		plain.timed_handoff = NULL;
		plain.handoff = handoff;
		Assert(!ipm_ipc_bind(&test->ipc, &plain, &source, &target));
	}
	Assert(ipm_ipc_bind(&test->ipc, &policy, &source, &target));
	Assert(!ipm_ipc_bind(&test->ipc, &policy, &source, &target));
}

static void setup(struct fixture *test, uint64_t messages, uint64_t bytes) {
	configure(test, messages, bytes, false, NULL);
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
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const size_t n = dispatch(test, receiver, IpmEa01Submit, body, pos + size, reply);
	test->disclosed = n == 38 && !memcmp(reply + 35, (const uint8_t[]){0x82, 3, 7}, 3);
	return (test->disclosed || (n == 36 && reply[35] == 0xf6)) &&
	       reply[32] == IpmEa01Completed && reply[33] == IpmEa01OutcomeSuccess;
}

static const uint8_t endpoints[] = {0x82, 0x82, 17, 7, 0x82, 18, 7};
static const uint8_t range[] = {0x84, 0x82, 3, 7, 0x82, 4, 7, 1, 3};
static const uint8_t channel[] = {0x81, 0x82, 3, 7};

static const ipm_ea01_source_t publisher = {{1, 1}, {17, 1}};

static ipm_ipc_update_t update(const char *bytes, uint64_t previous) {
	return (ipm_ipc_update_t){
		.buffer = {4, 1}, .authority = {8, 1}, .epoch = 7, .previous = previous,
		.bytes = {(const uint8_t *)bytes, 5}};
}

static bool connect_channel(struct fixture *test) {
	if (!submit(test, false, 1, "::ea::core::ipc_connect", endpoints, sizeof(endpoints))) return false;
	return test->ipc.policy.limit || ipm_ipc_replace(&test->ipc, publisher, update("_abc_", 0));
}

static void channel_disclosure(void) {
	for (unsigned i = 0; i < 3; i++) {
		struct fixture test;
		setup(&test, 1, 3);
		if (i == 1) test.denied = IpmIpcSend;
		if (i == 2) test.stop_at = IpmIpcSend;

		Assert(submit(&test, false, 1, "::ea::core::ipc_connect", endpoints, sizeof(endpoints)));
		Assert(test.disclosed == (i == 0) && test.ipc.closed == (i == 2));
		test.denied = test.stop_at = 0;
		Assert(submit(&test, false, 1, "::ea::core::ipc_connect", endpoints, sizeof(endpoints)));
		Assert(!test.disclosed && !test.ipc.sent && !test.ipc.bytes);
	}
}

static bool enqueue(struct fixture *test, uint8_t serial) {
	return submit(test, false, serial, "::ea::core::ipc_send", range, sizeof(range));
}

static bool receive(struct fixture *test, uint8_t serial) {
	return submit(test, true, serial, "::ea::core::ipc_receive", channel, sizeof(channel));
}

static void retired_endpoint(void) {
	for (unsigned i = 0; i < 10; ++i) {
		struct fixture test;
		setup(&test, 2, 6);
		Assert(connect_channel(&test) && enqueue(&test, 2));

		ipm_ipc_t *ipc = &test.ipc;
		ipm_ea01_scope_config_t *side = i < 4 ? &ipc->source.config : &ipc->target.config;
		uint64_t *fields[] = {&side->owner.generation, &side->recipient.generation,
				      &side->scope.generation, &side->reference_epoch,
				      &ipc->policy.channel.generation, &ipc->policy.buffer.generation};
		uint64_t *field = fields[i < 4 ? i : i - 4];
		++*field;
		if (i < 4) Assert(!enqueue(&test, 2));
		else Assert(!receive(&test, 1));
		Assert(ipc->closed && !ipc->pending.serial && !test.copies);

		--*field;
		Assert(!receive(&test, 2) && !ipm_ipc_replace(ipc, publisher, update("_xyz_", 1)));
		Assert(ipc->sent == 1 && ipc->bytes == 3 && !ipc->received);
	}
}

static void retired_control(void) {
	for (unsigned i = 0; i < 8; ++i) {
		struct fixture test;
		setup(&test, 2, 6);
		Assert(connect_channel(&test) && enqueue(&test, 2));

		ipm_ea01_scope_config_t *side = &test.ipc.target.config;
		ipm_ea01_control_record_t *control = side->controls.records;
		ipm_ea01_control_record_t replacement = *control;
		switch (i) {
		case 0: control->target.generation++; break;
		case 1: control->id.generation++; break;
		case 2: control->stopper.generation++; break;
		case 3: control->observer.generation++; break;
		case 4: side->controls.records = &replacement; break;
		case 5: side->controls.count = 0; break;
		case 6: side->count--; break;
		case 7: side->envelope_capacity--; break;
		}

		Assert(!receive(&test, 1) && test.ipc.closed && !test.ipc.pending.serial);
		Assert(!test.copies && !control->closed && !replacement.closed);
		Assert(test.ipc.sent == 1 && test.ipc.bytes == 3);
	}
}

static void fixed_bytes_and_duplicates(void) {
	struct fixture test;
	setup(&test, 2, 6);
	Assert(connect_channel(&test) && enqueue(&test, 2));
	Assert(ipm_ipc_replace(&test.ipc, publisher, update("_xyz_", 1)));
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
		Assert(!test.ipc.pending.length && !test.ipc.pending.version);
		Assert(!memcmp(test.ipc.snapshot, (uint8_t[IpmIpcMaxBytes]){0}, IpmIpcMaxBytes));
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

	Assert(ipm_ipc_replace(&test.ipc, publisher, update("_abc_", 0)));
	test.ipc.policy.storage = test.ipc.snapshot;
	Assert(!enqueue(&test, 6));
	test.ipc.policy.storage = test.sides[1].envelopes;
	Assert(!enqueue(&test, 7));
	Assert(!test.ipc.sent && !test.ipc.bytes && !test.copies);
}

static void protected_updates(void) {
	struct fixture test;
	setup(&test, 2, 6);
	ipm_ipc_update_t next = update("_xyz_", 1);
	Assert(!ipm_ipc_replace(&test.ipc, publisher, update("_abc_", 0)));
	Assert(connect_channel(&test));

	uint64_t *fields[] = {&next.epoch, &next.previous, &next.authority.id, &next.authority.generation,
			      &next.buffer.id, &next.buffer.generation};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		(*fields[i])++;
		Assert(!ipm_ipc_replace(&test.ipc, publisher, next));
		(*fields[i])--;
	}
	ipm_ea01_source_t wrong = publisher;
	wrong.principal.generation++;
	Assert(!ipm_ipc_replace(&test.ipc, wrong, next));
	wrong = publisher;
	wrong.reply_endpoint.id++;
	Assert(!ipm_ipc_replace(&test.ipc, wrong, next));
	next.bytes.len--;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, next));
	next.bytes.len++;
	next.bytes.data = test.ipc.snapshot;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, next));
	next.bytes.data = test.input;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, next));

	next = update("_xyz_", 1);
	test.denied = IpmIpcWrite;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, next));
	test.denied = 0;
	test.stop_at = IpmIpcWrite;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, next));
	Assert(test.ipc.closed && test.ipc.version == 1 && !memcmp(test.input, "_abc_", 5));
	Assert(!ipm_ipc_replace(&test.ipc, publisher, next));
}

static void update_version_exhaustion(void) {
	struct fixture test;
	setup(&test, 2, 6);
	Assert(connect_channel(&test));
	test.ipc.version = UINT64_MAX - 1;
	Assert(ipm_ipc_replace(&test.ipc, publisher, update("_end_", UINT64_MAX - 1)));
	Assert(!ipm_ipc_replace(&test.ipc, publisher, update("_old_", UINT64_MAX)));
	Assert(test.ipc.version == UINT64_MAX && !memcmp(test.input, "_end_", 5));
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

/* 接続の確定と参照の開示には、それぞれ新しい時計の標本が必要。 */
static void connect_timed(struct fixture *test, ipm_clock_page_t *page) {
	test->disclosure_clock = page;
	Assert(connect_channel(test));
	Assert(test->disclosed && !test->disclosure_clock && !test->ipc.closed);
}

static void stopped_clock_hides_channel(void) {
	struct fixture test;
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 7, .epoch = 1, .sequence = 1, .guarantees = 1,
		.earliest = 10, .latest = 11, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {1, 10, 20}};
	configure(&test, 2, 6, true, &limit);
	Assert(connect_channel(&test));
	Assert(!test.disclosed && test.ipc.closed && limit.closed);
	page.sequence++;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, update("_abc_", 0)));
}

static void expiry_before_receive(void) {
	struct fixture test;
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 7, .epoch = 1, .sequence = 1, .guarantees = 1,
		.earliest = 10, .latest = 11, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {1, 10, 20}};
	configure(&test, 2, 6, true, &limit);
	connect_timed(&test, &page);
	page.sequence++;
	Assert(ipm_ipc_replace(&test.ipc, publisher, update("_abc_", 0)));
	page.sequence++;
	Assert(enqueue(&test, 2));
	page.sequence++;
	page.latest = 20;
	Assert(!receive(&test, 1));
	Assert(test.ipc.closed && !test.ipc.pending.serial && !test.copies && limit.closed);
	Assert(test.ipc.sent == 1 && test.ipc.bytes == 3);
}

static void outstanding(struct fixture *test) {
	configure(test, 2, 6, true, NULL);
	Assert(connect_channel(test) && enqueue(test, 2));
	Assert(!receive(test, 1) && test->ipc.awaiting);
	Assert(test->sides[1].records[0].result.phase == IpmEa01IssuedUnknown);
	Assert(!receive(test, 1) && test->copies == 1 && !test->ipc.received);
	const uint8_t ack[] = {0x82, 0x82, 12, 7, 1};
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	Assert(dispatch(test, true, IpmEa01Ack, ack, sizeof(ack), reply) == 28 && reply[27] == 1);
	Assert(test->sides[1].records[0].serial == 1);
}

static bool acknowledge_all(struct fixture *test, bool receiver) {
	uint8_t ack[13] = {0x82, 0x82, 11 + receiver, 7};
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const size_t size = 4 + ipm_write_cbor_uint(ack + 4, UINT64_MAX);
	return dispatch(test, receiver, IpmEa01Ack, ack, size, reply) == 28 && reply[26] == 3 && !reply[27];
}

static void service_retirement(void) {
	struct fixture test = {0};
	ipm_service_t service = {0};
	const ipm_ea01_ref_t first = {20, 1}, second = {20, 2};
	const ipm_ea01_scope_config_t source = side_config(&test.sides[0], 0);
	const ipm_ea01_scope_config_t target = side_config(&test.sides[1], 1);
	const ipm_ipc_policy_t policy = {
		.channel = {3, 1}, .buffer = {4, 1}, .max_length = 4, .messages = 2, .bytes = 6,
		.storage = test.input, .capacity = sizeof(test.input), .check = check,
		.handoff = handoff, .poll = poll_transfer, .context = &test};

	Assert(!ipm_service_register(&service, 0, first));
	Assert(!ipm_service_register(&service, 7, second));
	Assert(ipm_service_register(&service, 7, first));
	Assert(ipm_service_bind(&service, first, &test.ipc, &policy, &source, &target,
				(ipm_ea01_ref_t){8, 1}, (ipm_ea01_ref_t){9, 1}));
	Assert(connect_channel(&test) && enqueue(&test, 2));
	Assert(!receive(&test, 1) && test.ipc.awaiting);

	Assert(!ipm_service_unregister(&service, first) && test.cancelled && test.ipc.closed);
	Assert(!acknowledge_all(&test, true) && !test.ipc.target.retired_through);
	Assert(acknowledge_all(&test, false) && test.ipc.storage == test.input);
	Assert(!ipm_service_register(&service, 7, second) && service.channel == &test.ipc);
	test.result = IpmIpcWithdrawn;
	Assert(ipm_service_unregister(&service, first) && !test.ipc.awaiting);
	Assert(test.ipc.storage == test.input && test.ipc.source.retired_through == UINT64_MAX);
	Assert(acknowledge_all(&test, true) && !test.ipc.storage && !test.input[1]);
	Assert(!test.ipc.source.config.count && !test.ipc.target.config.count);
	test.input[1] = 11;
	Assert(acknowledge_all(&test, true) && test.input[1] == 11);
	Assert(!receive(&test, 1) && !enqueue(&test, 2) && test.copies == 1);
	Assert(!ipm_service_register(&service, 8, second));
	Assert(!ipm_service_register(&service, 7, (ipm_ea01_ref_t){21, 2}));
	Assert(ipm_service_register(&service, 7, second) && !service.channel);
	Assert(!ipm_service_unregister(&service, first) && service.active);
	Assert(ipm_service_unregister(&service, second));

	service.ref.generation = UINT64_MAX;
	Assert(!ipm_service_register(&service, 7, first));
}

static void service_reservations(void) {
	struct fixture test = {0};
	ipm_service_t service = {0};
	const ipm_ea01_ref_t ref = {20, 1}, send = {8, 1}, receive = {9, 1};
	const ipm_ea01_scope_config_t from = side_config(&test.sides[0], 0);
	ipm_ea01_scope_config_t to = side_config(&test.sides[1], 1);
	ipm_ipc_policy_t policy = {
		.channel = {3, 1}, .buffer = {4, 1}, .max_length = 4, .messages = 2, .bytes = 6,
		.storage = test.input, .capacity = sizeof(test.input), .check = check,
		.handoff = handoff, .poll = poll_transfer, .context = &test};

	Assert(ipm_service_register(&service, 7, ref));
	from.records[0].serial = 42;
	to.records = from.records;
	Assert(!ipm_service_bind(&service, ref, &test.ipc, &policy, &from, &to, send, receive));
	to.records = test.sides[1].records;
	policy.storage = (uint8_t *)&service;
	Assert(!ipm_service_bind(&service, ref, &test.ipc, &policy, &from, &to, send, receive));
	Assert(from.records[0].serial == 42 && !test.ipc.bound && !service.channel);

	policy.storage = test.input;
	Assert(ipm_service_bind(&service, ref, &test.ipc, &policy, &from, &to, send, receive));
	Assert(connect_channel(&test));
	uint8_t other[sizeof(test.input)] = {0};
	test.ipc.policy.storage = other;
	Assert(!ipm_ipc_replace(&test.ipc, publisher, update("_xyz_", 1)));
	Assert(test.ipc.closed && !other[0] && !memcmp(test.input, "_abc_", 5));
	Assert(!ipm_service_unregister(&service, ref) && service.active);
	test.ipc.policy.storage = test.input;
	Assert(ipm_service_unregister(&service, ref) && service.retired == &test.ipc);
}

static void delayed_receipts(void) {
	struct fixture test;
	outstanding(&test);
	const ipm_ipc_transfer_t first = test.receipt;
	Assert(ipm_ipc_replace(&test.ipc, publisher, update("_xyz_", 1)));
	Assert(enqueue(&test, 3) && !receive(&test, 2));
	Assert(!memcmp(test.output, "abc", 3) && test.copies == 1);

	test.result = IpmIpcDelivered;
	ipm_ipc_message_t *m = &test.receipt.message;
	uint64_t *fields[] = {&test.receipt.deadline.clock_epoch, &test.receipt.deadline.not_before,
		&test.receipt.deadline.expires_at, &test.receipt.epoch, &test.receipt.receive_serial,
		&test.receipt.recipient_authority.id, &test.receipt.recipient_authority.generation,
		&m->channel.id, &m->channel.generation, &m->source.id, &m->source.generation,
		&m->target.id, &m->target.generation, &m->authority.id, &m->authority.generation,
		&m->buffer.id, &m->buffer.generation, &m->serial, &m->version, &m->offset, &m->length};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		(*fields[i])++;
		Assert(!ipm_ipc_poll(&test.ipc) && test.ipc.awaiting && !test.ipc.received);
		(*fields[i])--;
	}

	Assert(ipm_ipc_poll(&test.ipc) && !ipm_ipc_poll(&test.ipc));
	Assert(receive(&test, 1) && test.copies == 1);
	Assert(!receive(&test, 3) && test.copies == 2 && !memcmp(test.output, "xyz", 3));
	const ipm_ipc_transfer_t second = test.receipt;
	test.receipt = first;
	Assert(!ipm_ipc_poll(&test.ipc) && test.ipc.received == 1);
	test.receipt = second;
	Assert(ipm_ipc_poll(&test.ipc) && test.ipc.received == 2 && test.ipc.bytes == 6);
}

static void timed_transfer(unsigned scenario) {
	struct fixture test;
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 7, .epoch = 1, .sequence = 1, .guarantees = 1,
		.earliest = 10, .latest = 11, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {1, 10, 20}};
	configure(&test, 2, 6, true, &limit);
	connect_timed(&test, &page);
	page.sequence++;
	Assert(ipm_ipc_replace(&test.ipc, publisher, update("_abc_", 0)));
	page.sequence++;
	Assert(enqueue(&test, 2));
	page.sequence++;
	Assert(!receive(&test, 1) && test.ipc.awaiting);
	Assert(test.receipt.deadline.clock_epoch == 1 && test.receipt.deadline.not_before == 10 &&
	       test.receipt.deadline.expires_at == 20);

	/* 期限内の受領、未読の期限切れ、期限後の受領票回収、時計の停止。 */
	if (scenario != 3) page.sequence++;
	if (scenario == 1 || scenario == 2) page.latest = 20;
	const bool delivered = scenario == 0 || scenario == 2;
	test.result = delivered ? IpmIpcDelivered : IpmIpcWithdrawn;
	Assert(ipm_ipc_poll(&test.ipc) && !test.ipc.awaiting);
	Assert(test.cancelled == (scenario != 0) && test.ipc.closed == (scenario != 0));
	Assert(test.ipc.received == (uint64_t)delivered && receive(&test, 1) == delivered);
	Assert(test.copies == 1 && test.ipc.bytes == 3 && test.ipc.sent == 1);
}

static void timed_receipts(void) {
	for (unsigned i = 0; i < 4; i++) timed_transfer(i);
}

static void changed_clock_stops_delivery(void) {
	for (unsigned change = 0; change < 5; ++change) {
		struct fixture test;
		ipm_clock_page_t page = {
			.version = IpmClockVersion, .boot_epoch = 7, .epoch = 1, .sequence = 1, .guarantees = 1,
			.earliest = 10, .latest = 11, .boundary_delay = 1};
		ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {1, 10, 20}};
		configure(&test, 2, 6, true, &limit);
		connect_timed(&test, &page);
		page.sequence++;
		Assert(ipm_ipc_replace(&test.ipc, publisher, update("_abc_", 0)));
		page.sequence++;
		Assert(enqueue(&test, 2));
		page.sequence++;
		Assert(!receive(&test, 1) && test.ipc.awaiting);

		/* 同じ値の別ページや別の読取状態も、登録した時計とは区別する。 */
		const ipm_time_limit_t original = limit;
		page.sequence++;
		ipm_clock_page_t other = page;
		ipm_time_limit_t replacement = limit;
		if (change == 0) test.ipc.policy.limit = NULL;
		if (change == 1) limit.deadline.expires_at++;
		if (change == 2) limit.clock.page = &other;
		if (change == 3) test.ipc.policy.limit = &replacement;
		test.remove_limit = change == 4;
		Assert(!ipm_ipc_poll(&test.ipc));
		Assert(test.ipc.closed && test.cancelled && test.ipc.awaiting && test.polls == 1);
		Assert(limit.clock.sampled == (change == 4 ? page.sequence : original.clock.sampled));
		Assert(replacement.clock.sampled == original.clock.sampled);

		test.remove_limit = false;
		limit = original;
		test.ipc.policy.limit = &limit;
		test.cancelled = false;
		const bool delivered = change % 2 == 0;
		test.result = delivered ? IpmIpcDelivered : IpmIpcWithdrawn;
		Assert(ipm_ipc_poll(&test.ipc) && test.cancelled && !test.ipc.awaiting);
		Assert(receive(&test, 1) == delivered && !enqueue(&test, 3));
		Assert(test.copies == 1 && test.ipc.bytes == 3 && test.ipc.sent == 1);
	}
}

static void process_stop_waits_for_receipt(void) {
	struct fixture test;
	outstanding(&test);
	Assert(enqueue(&test, 3));
	const ipm_ipc_transfer_t queued = test.ipc.transfer;
	Assert(!ipm_ipc_draining(&test.ipc, &queued));

	Assert(!ipm_ipc_stop(&test.ipc));
	Assert(ipm_ipc_draining(&test.ipc, &queued));
	ipm_ipc_transfer_t other = queued;
	other.epoch++;
	Assert(!ipm_ipc_draining(&test.ipc, &other));
	other = queued;
	other.receive_serial++;
	Assert(!ipm_ipc_draining(&test.ipc, &other));
	Assert(test.cancelled && test.ipc.awaiting && !test.ipc.pending.serial && test.polls == 1);
	Assert(!enqueue(&test, 4));

	test.result = IpmIpcWithdrawn;
	Assert(ipm_ipc_stop(&test.ipc));
	Assert(ipm_ipc_stop(&test.ipc));
	Assert(!ipm_ipc_draining(&test.ipc, &queued));
	Assert(test.ipc.sent == 2 && test.ipc.bytes == 6 && !test.ipc.received);
	Assert(!test.ipc.awaiting && !receive(&test, 1));
}

static void release_after_receipt(void) {
	struct fixture test;
	const ipm_ipc_peer_t child = {{17, 1}, 12}, parent = {{18, 1}, 11};
	configure(&test, 1, 3, true, NULL);
	Assert(ipm_ipc_attach(&test.ipc, child, parent));
	Assert(connect_channel(&test) && enqueue(&test, 2));
	Assert(!ipm_ipc_release_sender(&test.ipc, 7, child));

	Assert(!receive(&test, 1) && test.ipc.awaiting);
	Assert(!ipm_ipc_stop(&test.ipc));
	Assert(!ipm_ipc_release_sender(&test.ipc, 7, child));
	Assert(!memcmp(test.input, "_abc_", 5) && !memcmp(test.ipc.snapshot, "abc", 3));

	test.result = IpmIpcDelivered;
	Assert(ipm_ipc_stop(&test.ipc));
	Assert(!ipm_ipc_release_sender(&test.ipc, 7, parent));
	Assert(!ipm_ipc_release_sender(&test.ipc, 8, child));
	Assert(ipm_ipc_release_sender(&test.ipc, 7, child));
	Assert(!ipm_ipc_resolve(&test.ipc, 7, child));
	Assert(ipm_ipc_resolve(&test.ipc, 7, parent) == &test.ipc.receiver);
	Assert(!memcmp(test.input, (uint8_t[5]){0}, 5));
	Assert(!memcmp(test.ipc.snapshot, (uint8_t[IpmIpcMaxBytes]){0}, IpmIpcMaxBytes));

	Assert(test.ipc.received == 1 && test.ipc.last_delivery.serial == 2);
	Assert(receive(&test, 1) && test.copies == 1);
	Assert(acknowledge_all(&test, true));
}

static void retired_delivery(void) {
	for (unsigned delivered = 0; delivered < 2; ++delivered) {
		struct fixture test;
		struct side successor = {0};
		outstanding(&test);
		Assert(enqueue(&test, 3));

		ipm_ea01_record_t *original = test.sides[1].records;
		successor.records[0] = *original;
		test.ipc.target.config.recipient.generation++;
		test.ipc.target.config.records = successor.records;
		test.ipc.target.config.envelopes = successor.envelopes;

		Assert(!ipm_ipc_poll(&test.ipc) && test.cancelled && test.ipc.closed);
		Assert(!ipm_ipc_stop(&test.ipc) && test.ipc.awaiting);
		test.result = delivered ? IpmIpcDelivered : IpmIpcWithdrawn;
		test.receipt.receive_serial++;
		Assert(!ipm_ipc_poll(&test.ipc) && original->result.phase == IpmEa01IssuedUnknown);
		test.receipt.receive_serial--;

		Assert(ipm_ipc_stop(&test.ipc) && !ipm_ipc_poll(&test.ipc));
		Assert(original->result.phase == IpmEa01Completed && test.ipc.received == delivered);
		Assert(original->result.outcome == (delivered ? IpmEa01OutcomeSuccess : IpmEa01OutcomeFailure));
		Assert(successor.records[0].result.phase == IpmEa01IssuedUnknown);
		Assert(!test.ipc.delivery_record && !test.ipc.pending.serial && test.copies == 1);
		Assert(test.ipc.sent == 2 && test.ipc.bytes == 6);
	}
}

static void check_stop_status(struct fixture *test, unsigned side, ipm_ea01_control_phase_t expected) {
	const uint8_t body[] = {0x81, 0x82, (uint8_t)(13 + side), 7};
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const size_t length = dispatch(test, side != 0, IpmEa01ControlStatus, body, sizeof(body), reply);
	Assert(length == IpmFrameHeaderSize + 8 && reply[length - 1] == expected);
}

static void stop_awaits_evidence(void) {
	for (unsigned i = 0; i < 2; i++) {
		struct fixture test;
		outstanding(&test);
		Assert(enqueue(&test, 3));
		stop(&test, i);
		Assert(test.cancelled && test.ipc.closed && !test.ipc.pending.serial);
		Assert(test.sides[i].control.phase == IpmEa01ControlDraining);
		Assert(test.polls == 1);
		check_stop_status(&test, i, IpmEa01ControlDraining);
		test.result = i ? IpmIpcDelivered : IpmIpcWithdrawn;

		/* 反対側が受付中なら台帳を変更せず、次の照会で回収する。 */
		ipm_ea01_scope_t *peer = i ? &test.ipc.source : &test.ipc.target;
		Assert(ipm_ea01_begin_observation(peer));
		check_stop_status(&test, i, IpmEa01ControlDraining);
		Assert(test.polls == 2 && test.ipc.awaiting);
		ipm_ea01_finish_receive(peer);

		test.receipt.receive_serial++;
		check_stop_status(&test, i, IpmEa01ControlDraining);
		Assert(test.polls == 3 && test.ipc.awaiting && !test.ipc.received);
		test.receipt.receive_serial--;

		check_stop_status(&test, i, IpmEa01ControlStopped);
		check_stop_status(&test, i, IpmEa01ControlStopped);
		Assert(test.polls == 4 && !test.ipc.awaiting && test.ipc.received == i);
		Assert(test.sides[i].control.phase == IpmEa01ControlStopped);
		Assert(test.ipc.sent == 2 && test.ipc.bytes == 6 && test.copies == 1);
		Assert(receive(&test, 1) == (i != 0));
	}
}

static void withdrawal_survives_reauthorization(void) {
	struct fixture test;
	outstanding(&test);
	test.denied = IpmIpcReceive;
	Assert(!ipm_ipc_poll(&test.ipc) && test.cancelled);
	test.denied = 0;
	test.cancelled = false;
	test.result = IpmIpcWithdrawn;
	Assert(ipm_ipc_poll(&test.ipc) && test.cancelled && !test.ipc.received);
	Assert(!receive(&test, 1) && !receive(&test, 2) && test.copies == 1);
	Assert(test.ipc.sent == 1 && test.ipc.bytes == 3);
}

int main(void) {
	RunTest(channel_disclosure);
	RunTest(protected_updates);
	RunTest(update_version_exhaustion);
	RunTest(service_retirement);
	RunTest(service_reservations);
	RunTest(delayed_receipts);
	RunTest(timed_receipts);
	RunTest(changed_clock_stops_delivery);
	RunTest(retired_delivery);
	RunTest(stop_awaits_evidence);
	RunTest(process_stop_waits_for_receipt);
	RunTest(release_after_receipt);
	RunTest(withdrawal_survives_reauthorization);
	RunTest(generations_and_ranges);
	RunTest(stop_with_full_ledgers);
	RunTest(stopped_clock_hides_channel);
	RunTest(expiry_before_receive);
	RunTest(retired_endpoint);
	RunTest(retired_control);
	RunTest(fixed_bytes_and_duplicates);
	RunTest(separate_budgets_and_access);
	RunTest(cancellation_before_disclosure);
	return ipm_test_end();
}
