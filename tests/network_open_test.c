/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/network_receive.h"
#include "../src/wire_write.h"
#include "../src/clock_page.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

struct fixture {
	ipm_network_t sender;
	ipm_ea01_scope_t sending, *scope;
	ipm_network_receiver_t receiver;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[16];
	uint8_t envelopes[16 * 96], reply[IpmEa01ReferenceReplyCapacity];
	uint64_t sequence;
	unsigned checks[3], sent;
	bool configure, disclose, move, stop_open, stop_disclosure;
	ipm_time_limit_t limit;
};

static void stop(struct fixture *test) {
	const uint8_t target[] = {0x81, 0x82, 3, 7};
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	uint8_t frame[IpmFrameHeaderSize + sizeof(target)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(target), ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, target, sizeof(target));
	Assert(ipm_ea01_receive(test->scope, source, frame, sizeof(frame), reply, sizeof(reply)) >= 28);
}

static bool authorize(void *context, ipm_network_boundary_t boundary, ipm_ea01_ref_t root,
		      const ipm_ea01_submit_t *request, const ipm_network_route_t *route) {
	struct fixture *test = context;
	test->checks[boundary]++;
	if (test->stop_open && boundary == IpmNetworkConfigure) stop(test);
	if (test->stop_disclosure && boundary == IpmNetworkDisclose) stop(test);
	Assert(root.id == 20 && root.generation == 1 && route->endpoint.id == 3 && route->adapter.id == 2);
	Assert(route->packets == 1 && route->bytes == 3 && route->reference_epoch == 7);
	Assert(route->direction == (test->scope == &test->sending ? IpmOutbound : IpmInbound));
	if (boundary == IpmNetworkConfigure && test->move) test->sender.port++;
	if (boundary == IpmNetworkConfigure && !test->configure) return false;
	if (boundary == IpmNetworkDisclose && !test->disclose) return false;
	return request->authority.id == 10 && request->authority.generation == 1;
}

static bool allow_send(void *context, const ipm_ea01_submit_t *request, const ipm_send_ticket_t *ticket) {
	(void)context;
	return request->authority.id == 8 && ticket->endpoint.generation == 1 && ticket->buffer.generation == 1;
}

static ipm_network_result_t send_packet(void *context, const ipm_send_ticket_t *ticket, const uint8_t *payload) {
	struct fixture *test = context;
	Assert(ipm_network_address_equal(&ticket->address, &test->sender.registration.route.address));
	Assert(ticket->length == 3 && !memcmp(payload, "abc", 3));
	test->sent++;
	return IpmNetworkAccepted;
}

static bool allow_read(void *context, ipm_receive_boundary_t boundary, const ipm_receive_grant_t *grant) {
	(void)context;
	(void)boundary;
	return grant->authority.id == 9;
}

static void deliver(void *context, const ipm_receive_grant_t *grant, ipm_cbor_span_t bytes) {
	struct fixture *test = context;
	Assert(grant->length == 3 && bytes.len == 3 && !memcmp(bytes.data, "abc", 3));
	test->sent++;
}

static void setup_address(struct fixture *test, bool sending, bool expired, ipm_network_address_t address) {
	*test = (struct fixture){
		.control = {.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}},
		.configure = true, .disclose = true, .limit = {.closed = expired}};
	ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {17, 1}, .reference_epoch = 7,
		.records = test->records, .count = 16, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .controls = {.records = &test->control, .count = 1}};
	const ipm_network_open_policy_t opening = {
		.root = {20, 1}, .authorize = authorize, .context = test, .limit = expired ? &test->limit : NULL};
	if (sending) {
		test->scope = &test->sending;
		test->sender = (ipm_network_t){
			.scope = test->scope, .endpoint = {3, 1}, .adapter = {2, 1}, .buffer = {4, 1},
			.address = address, .port = 2048, .version = 1, .bytes = 3, .packets = 1,
			.input = {(const uint8_t *)"abc", 3}, .authorize = allow_send, .handoff = send_packet, .context = test};
		config.issue = ipm_network_issue;
		config.context = &test->sender;
		config.controls = (ipm_ea01_controls_t){&test->control, 1, ipm_network_close,
						      ipm_network_stop_status, &test->sender};
		Assert(!ipm_network_reserve(test->scope, &config, NULL));
		Assert(ipm_network_reserve(test->scope, &config, &opening));
		return;
	}

	test->scope = &test->receiver.scope;
	const ipm_receive_policy_t policy = {
		.endpoint = {3, 1}, .adapter = {2, 1}, .buffer = {4, 1}, .address = address,
		.port = 2048, .packets = 1, .bytes = 3, .authorize = allow_read, .deliver = deliver, .context = test};
	Assert(!ipm_network_reserve_receiver(&test->receiver, &policy, &config, NULL));
	Assert(ipm_network_reserve_receiver(&test->receiver, &policy, &config, &opening));
}

static void setup(struct fixture *test, bool sending, bool expired) {
	setup_address(test, sending, expired, (ipm_network_address_t){IpmIPv4, {192, 0, 2, 1}});
}

static size_t submit(struct fixture *test, uint8_t serial, uint8_t authority,
		     const char *operation, const uint8_t *arguments, size_t length) {
	uint8_t frame[IpmFrameHeaderSize + 96];
	uint8_t *body = frame + IpmFrameHeaderSize;
	const uint8_t head[] = {0x8a, 0x82, 11, 7, serial, 0, 0x78, (uint8_t)strlen(operation)};
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, authority, 7, 0xf6, 0x82, 17, 1};
	memcpy(body, head, sizeof(head));
	size_t at = sizeof(head);
	memcpy(body + at, operation, strlen(operation));
	at += strlen(operation);
	memcpy(body + at, refs, sizeof(refs));
	at += sizeof(refs);
	memcpy(body + at, arguments, length);
	ipm_write_frame_header(frame, '0', IpmEa01Submit, (uint32_t)(at + length), ++test->sequence);
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	memset(test->reply, 0, sizeof(test->reply));
	return ipm_ea01_receive(test->scope, source, frame, IpmFrameHeaderSize + at + length,
				test->reply, sizeof(test->reply));
}

static const uint8_t descriptor[] = {0x81, 0x85, 4, 0x44, 192, 0, 2, 1, 0x19, 8, 0, 17, 2};
static const char open_name[] = "::ea::core::network_open";

static void open_sender_once(void) {
	struct fixture test;
	setup(&test, true, false);
	const uint8_t args[] = {0x84, 0x82, 3, 7, 0x82, 4, 7, 0, 3};
	const char *send = "::ea::core::network_send";
	Assert(submit(&test, 1, 8, send, args, sizeof(args)) == 36 && !test.sent);
	Assert(submit(&test, 2, 8, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
	test.configure = false;
	Assert(submit(&test, 3, 10, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
	test.configure = true;
	Assert(submit(&test, 4, 10, open_name, descriptor, sizeof(descriptor)) == 38);
	Assert(test.reply[32] == IpmEa01Completed && !memcmp(test.reply + 35, (uint8_t[]){0x82, 3, 7}, 3));
	Assert(submit(&test, 4, 10, open_name, descriptor, sizeof(descriptor)) == 36 && test.reply[35] == 0xf6);
	Assert(submit(&test, 5, 10, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
	Assert(test.checks[0] == 3 && test.checks[1] == 2 && test.checks[2] == 1);
	Assert(submit(&test, 6, 10, send, args, sizeof(args)) == 36 && !test.sent);
	Assert(submit(&test, 7, 8, send, args, sizeof(args)) == 36 && test.sent == 1);
	Assert(!test.sender.packets && !test.sender.bytes);
}

static void descriptor_is_exact(void) {
	struct fixture test;
	setup(&test, true, false);
	const uint8_t offsets[] = {2, 4, 7, 9, 10, 11, 12};
	for (size_t i = 0; i < sizeof(offsets); ++i) {
		uint8_t bytes[sizeof(descriptor)];
		memcpy(bytes, descriptor, sizeof(bytes));
		bytes[offsets[i]]++;
		Assert(submit(&test, (uint8_t)(i + 1), 10, open_name, bytes, sizeof(bytes)) == 36);
		Assert(test.reply[32] == IpmEa01NotIssued && !test.sender.registration.active);
	}
	Assert(!test.checks[0]);
	test.move = true;
	Assert(submit(&test, 8, 10, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
	Assert(!test.sender.registration.active);
	setup(&test, true, true);
	Assert(submit(&test, 1, 10, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
	Assert(!test.sender.registration.active);
}

static void inbound_has_separate_rights(void) {
	struct fixture test;
	setup(&test, false, false);
	const ipm_datagram_t packet = {
		.endpoint = {3, 1}, .epoch = 7, .version = 1, .protocol = IpmUdp,
		.address = {IpmIPv4, {192, 0, 2, 1}}, .port = 2048, .bytes = {(const uint8_t *)"abc", 3}};
	const ipm_ea01_ref_t adapter = {2, 1};
	Assert(!ipm_network_arrive(&test.receiver, adapter, &packet));
	Assert(submit(&test, 1, 10, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
	uint8_t inbound[sizeof(descriptor)];
	memcpy(inbound, descriptor, sizeof(inbound));
	inbound[sizeof(inbound) - 1] = 1;
	test.disclose = false;
	Assert(submit(&test, 2, 10, open_name, inbound, sizeof(inbound)) == 36 && test.reply[32] == IpmEa01Completed);
	Assert(test.reply[35] == 0xf6 && test.receiver.registration.active);
	test.disclose = true;
	Assert(submit(&test, 2, 10, open_name, inbound, sizeof(inbound)) == 36 && test.reply[35] == 0xf6);
	Assert(ipm_network_arrive(&test.receiver, adapter, &packet));
	const uint8_t args[] = {0x81, 0x82, 3, 7};
	Assert(submit(&test, 3, 10, "::ea::core::network_receive", args, sizeof(args)) == 36 && !test.sent);
	Assert(submit(&test, 4, 9, "::ea::core::network_receive", args, sizeof(args)) == 36 && test.sent == 1);
}

static void stop_separates_creation_and_disclosure(void) {
	for (unsigned i = 0; i < 2; ++i) {
		struct fixture test;
		setup(&test, true, false);
		test.stop_open = i == 0;
		test.stop_disclosure = i == 1;
		const uint8_t phase = test.stop_open ? IpmEa01NotIssued : IpmEa01Completed;
		Assert(submit(&test, 1, 10, open_name, descriptor, sizeof(descriptor)) == 36);
		Assert(test.reply[32] == phase && test.reply[35] == 0xf6);
		Assert(test.control.closed && test.sender.closed && test.sender.registration.active == (bool)i);
		Assert(submit(&test, 1, 10, open_name, descriptor, sizeof(descriptor)) == 36 && test.reply[32] == phase);
		Assert(submit(&test, 2, 10, open_name, descriptor, sizeof(descriptor)) == 36 && !test.reply[32]);
		Assert(test.checks[IpmNetworkDisclose] == i && test.sender.packets == 1 && test.sender.bytes == 3);
	}
}

static void canonical_addresses(void) {
	const ipm_network_address_t invalid[] = {
		{0, {192, 0, 2, 1}}, {IpmIPv4, {192, 0, 2, 1, [15] = 1}},
		{IpmIPv6, {0}}, {IpmIPv6, {0xff, 2, [15] = 1}}, {IpmIPv6, {0xfe, 0x80, [15] = 1}},
		{IpmIPv6, {[10] = 0xff, 0xff, 192, 0, 2, 1}}, {IpmIPv6, {[12] = 192, 0, 2, 1}},
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
		Assert(!ipm_network_address_valid(&invalid[i]));
	const ipm_network_address_t loopback = {IpmIPv6, {[15] = 1}};
	Assert(ipm_network_address_valid(&loopback));
}

static void ipv6_uses_the_entire_address(void) {
	struct fixture test;
	const ipm_network_address_t peer = {IpmIPv6, {0x20, 1, 0x0d, 0xb8, [15] = 9}};
	uint8_t open[] = {0x81, 0x85, 6, 0x50, 0x20, 1, 0x0d, 0xb8, [19] = 9, 0x19, 8, 0, 17, 2};
	setup_address(&test, true, false, peer);
	open[19]++;
	Assert(submit(&test, 1, 10, open_name, open, sizeof(open)) == 36 && !test.reply[32]);
	open[19]--;
	open[2] = 4;
	Assert(submit(&test, 2, 10, open_name, open, sizeof(open)) == 36 && !test.reply[32]);
	open[2] = 6;
	Assert(!test.checks[0]);
	Assert(submit(&test, 3, 10, open_name, open, sizeof(open)) == 38);
	const uint8_t send[] = {0x84, 0x82, 3, 7, 0x82, 4, 7, 0, 3};
	Assert(submit(&test, 4, 8, "::ea::core::network_send", send, sizeof(send)) == 36 && test.sent == 1);

	setup_address(&test, false, false, peer);
	open[sizeof(open) - 1] = 1;
	Assert(submit(&test, 1, 10, open_name, open, sizeof(open)) == 38);
	ipm_datagram_t packet = {
		.endpoint = {3, 1}, .epoch = 7, .version = 1, .protocol = IpmUdp,
		.address = peer, .port = 2048, .bytes = {(const uint8_t *)"abc", 3}};
	const ipm_ea01_ref_t adapter = {2, 1};
	packet.address.bytes[15]++;
	Assert(!ipm_network_arrive(&test.receiver, adapter, &packet));
	packet.address = peer;
	packet.address.family = IpmIPv4;
	Assert(!ipm_network_arrive(&test.receiver, adapter, &packet));
	packet.address = peer;
	Assert(ipm_network_arrive(&test.receiver, adapter, &packet));
	const uint8_t receive[] = {0x81, 0x82, 3, 7};
	Assert(submit(&test, 2, 9, "::ea::core::network_receive", receive, sizeof(receive)) == 36 && test.sent == 1);
}

int main(void) {
	RunTest(canonical_addresses);
	RunTest(ipv6_uses_the_entire_address);
	RunTest(stop_separates_creation_and_disclosure);
	RunTest(open_sender_once);
	RunTest(descriptor_is_exact);
	RunTest(inbound_has_separate_rights);
	return ipm_test_end();
}
