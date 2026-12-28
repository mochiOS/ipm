/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/network.h"
#include "../src/clock_page.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>
#endif

#ifdef IPM_TEST_POSIX
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

struct fixture {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t records[8];
	ipm_ea01_control_record_t control;
	uint8_t envelopes[8 * 96];
	uint8_t input[5];
	ipm_network_t network;
	ipm_network_result_t result;
	ipm_send_ticket_t ticket;
	uint64_t sequence;
	unsigned packets, attempts;
	bool revoke;
#ifdef IPM_TEST_CONCURRENCY
	pthread_barrier_t pause;
#endif
};

static bool authorize(void *context, const ipm_ea01_submit_t *submit, const ipm_send_ticket_t *ticket) {
	struct fixture *test = context;
	const uint8_t address[] = {192, 0, 2, 1};
	if (test->revoke) ipm_network_close(&test->network, ticket->endpoint);
	return submit->authority.id == 8 && submit->authority.generation == 1 &&
	       ticket->version == 3 && ticket->port == 2048 && ticket->protocol == IpmUdp &&
	       ticket->address.family == IpmIPv4 && !memcmp(ticket->address.bytes, address, sizeof(address));
}

static ipm_network_result_t handoff(void *context, const ipm_send_ticket_t *ticket, const uint8_t *payload) {
	struct fixture *test = context;
	Assert(test->network.uncertain);
	Assert(ticket->length == 3 && ticket->offset == 1);
	Assert(payload != test->input + 1 && !memcmp(payload, "abc", 3));
	test->packets++;
	test->ticket = *ticket;
	return test->result;
}

static void initialize(struct fixture *test) {
	*test = (struct fixture){
		.control = {.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}},
		.input = "_abc_",
		.network = {
			.scope = &test->scope, .endpoint = {3, 1}, .adapter = {2, 1}, .buffer = {4, 1},
			.address = {IpmIPv4, {192, 0, 2, 1}}, .port = 2048, .version = 3, .packets = 2, .bytes = 6,
			.input = {test->input, sizeof(test->input)}, .authorize = authorize,
			.handoff = handoff, .context = test}};
}

static bool try_bind_sender(struct fixture *test) {
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {17, 1},
		.records = test->records, .count = 8, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .issue = ipm_network_issue,
		.context = &test->network,
		.controls = {&test->control, 1, ipm_network_close, ipm_network_stop_status, &test->network}};
	return ipm_network_bind(&test->scope, &config);
}

static void bind_sender(struct fixture *test) {
	Assert(try_bind_sender(test));
}

static void sender_reserves_private_input(void) {
	struct fixture test;
	initialize(&test);
	ipm_clock_page_t page = {0};
	ipm_time_limit_t limit = {.clock = {.page = &page}};
	test.network.limit = &limit;
	test.network.close_limit = &limit;
	test.records[0].serial = 17;

	const void *aliases[] = {
		&test.scope, test.records, &test.control, test.envelopes + sizeof(test.envelopes) - 1,
		test.network.snapshot, &limit, &page,
	};
	for (size_t i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i) {
		test.network.input.data = aliases[i];
		Assert(!try_bind_sender(&test));
		Assert(test.records[0].serial == 17 && !test.network.registration.active);
	}
	test.network.input.data = test.input;
	bind_sender(&test);
	Assert(!test.records[0].serial && test.network.registration.active);
}

static void setup(struct fixture *test) {
	initialize(test);
	bind_sender(test);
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

static size_t submit(struct fixture *test, uint8_t serial, uint8_t offset, uint8_t size, uint8_t *reply) {
	const uint8_t payload[] = {
		0x8a, 0x82, 11, 1, serial, 0, 0x78, 24,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'n', 'e', 't', 'w', 'o', 'r', 'k', '_', 's', 'e', 'n', 'd',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 17, 1, 0x84, 0x82, 3, 1, 0x82, 4, 1, offset, size};
	return exchange(test, IpmEa01Submit, payload, sizeof(payload), reply);
}

static bool allow_close(void *context, const ipm_ea01_submit_t *submit, ipm_ea01_ref_t endpoint) {
	const struct fixture *test = context;
	return submit->authority.id == 9 && submit->authority.generation == 1 &&
	       endpoint.id == 3 && endpoint.generation == test->network.endpoint.generation;
}

static size_t request_close(struct fixture *test, uint8_t serial, uint8_t authority,
			    uint8_t generation, uint8_t *reply) {
	const uint8_t payload[] = {
		0x8a, 0x82, 11, 1, serial, 0, 0x78, 25,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'n', 'e', 't', 'w', 'o', 'r', 'k', '_', 'c', 'l', 'o', 's', 'e',
		1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 17, 1, 0x81, 0x82, 3, generation};
	return exchange(test, IpmEa01Submit, payload, sizeof(payload), reply);
}

static void closing_retains_unconfirmed_send(void) {
	struct fixture test;
	setup(&test);
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(request_close(&test, 1, 9, 1, reply) == 36 && reply[32] == IpmEa01NotIssued);
	test.network.authorize_close = allow_close;
	Assert(request_close(&test, 2, 8, 1, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(request_close(&test, 3, 9, 2, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(!test.network.closed && !test.control.closed);
	Assert(submit(&test, 4, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	Assert(request_close(&test, 5, 9, 1, reply) == 36 && reply[33] == IpmEa01OutcomeSuccess);
	Assert(test.network.closed && test.control.closed && test.control.phase == IpmEa01ControlDraining);
	Assert(submit(&test, 6, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(submit(&test, 4, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	Assert(test.network.uncertain && test.packets == 1 && test.network.bytes == 3);
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 5};
	Assert(exchange(&test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 1);

	Assert(ipm_network_observe(&test.network, test.network.adapter, &test.ticket, IpmNetworkAccepted));
	const uint8_t status[] = {0x81, 0x82, 12, 1};
	Assert(exchange(&test, IpmEa01ControlStatus, status, sizeof(status), reply));
	Assert(test.control.phase == IpmEa01ControlStopped);
	Assert(submit(&test, 4, 1, 3, reply) == 36 && reply[33] == IpmEa01OutcomeSuccess);
	Assert(exchange(&test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 0);
}

static bool replace_close_limit(void *context, const ipm_ea01_submit_t *submit, ipm_ea01_ref_t endpoint) {
	struct fixture *test = context;
	test->network.close_limit = NULL;
	return allow_close(context, submit, endpoint);
}

static void closing_keeps_the_original_limit(void) {
	struct fixture test;
	setup(&test);
	uint8_t reply[IpmEa01ReplyCapacity];
	ipm_time_limit_t expired = {.closed = true};
	test.network.close_limit = &expired;
	test.network.authorize_close = replace_close_limit;
	Assert(request_close(&test, 1, 9, 1, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(!test.network.closed && !test.control.closed);
}

static void full_ledger_and_expiry_preserve_stop(void) {
	struct fixture test;
	setup(&test);
	uint8_t reply[IpmEa01ReplyCapacity];
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .epoch = 3, .sequence = 1,
		.guarantees = 1, .earliest = 17, .latest = 19, .boundary_delay = 1};
	ipm_time_limit_t send_limit = {.clock = {.page = &page}, .deadline = {3, 12, 20}};
	ipm_time_limit_t close_limit = send_limit;
	test.network.limit = &send_limit;
	test.network.close_limit = &close_limit;
	test.network.authorize_close = allow_close;

	/* 引き渡しの最遅時刻が期限と一致すれば送信せず、予算も消費しない。 */
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(!test.packets && test.network.bytes == 6 && test.network.packets == 2);
	page.sequence++;
	page.boundary_delay = 0;
	Assert(submit(&test, 2, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	page.sequence++;
	page.latest = 20;
	for (uint8_t serial = 3; serial <= 8; serial++)
		Assert(request_close(&test, serial, 9, 1, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(close_limit.closed && !test.control.closed);
	Assert(request_close(&test, 9, 9, 1, reply) == 28 && reply[25] == 1);

	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test.control.closed && test.control.phase == IpmEa01ControlDraining);
	Assert(ipm_network_observe(&test.network, test.network.adapter, &test.ticket, IpmNetworkRefused));
	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test.control.phase == IpmEa01ControlStopped && test.packets == 1);
	Assert(test.network.packets == 1 && test.network.bytes == 3);
}

static void loss_keeps_a_single_handoff(void) {
	struct fixture test;
	setup(&test);
	uint8_t reply[IpmEa01ReplyCapacity];
	ipm_network_t *net = &test.network;
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	test.input[1] = 0;
	Assert(!memcmp(net->snapshot, "abc", 3));
	for (unsigned i = 0; i < 16; i++)
		Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	Assert(submit(&test, 1, 2, 3, reply) == 28 && reply[25] == 1);
	Assert(submit(&test, 2, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 1};
	Assert(exchange(&test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 1);
	Assert(test.packets == 1 && net->packets == 1 && net->bytes == 3);
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlDraining);

	Assert(ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkAccepted));
	Assert(!ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkRefused));
	Assert(exchange(&test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test.control.phase == IpmEa01ControlStopped);
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[33] == IpmEa01OutcomeSuccess);
	Assert(submit(&test, 3, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(exchange(&test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 0);
	Assert(submit(&test, 1, 1, 3, reply) == 28 && test.packets == 1);
}

static void evidence_is_bound_to_peer_and_range(void) {
	struct fixture test;
	setup(&test);
	uint8_t reply[IpmEa01ReplyCapacity];
	ipm_network_t *net = &test.network;
	Assert(submit(&test, 1, 1, 3, reply) == 36 && net->uncertain);
	Assert(!ipm_network_observe(net, (ipm_ea01_ref_t){2, 2}, &test.ticket, IpmNetworkAccepted));
	for (unsigned i = 0; i < 16; i++) {
		ipm_send_ticket_t changed = test.ticket;
		switch (i) {
		case 0: changed.endpoint.generation++; break;
		case 1: changed.port++; break;
		case 2: changed.address.bytes[3]++; break;
		case 3: changed.protocol++; break;
		case 4: changed.serial++; break;
		case 5: changed.scope.id++; break;
		case 6: changed.offset++; break;
		case 7: changed.length++; break;
		case 8: changed.version++; break;
		case 9: changed.buffer.generation++; break;
		case 10: changed.adapter.generation++; break;
		case 11: changed.address.family = IpmIPv6; break;
		case 12: changed.reference_epoch++; break;
		case 13: changed.recipient.generation++; break;
		case 14: changed.authority.generation++; break;
		case 15: changed.principal.generation++; break;
		}
		Assert(!ipm_network_observe(net, net->adapter, &changed, IpmNetworkAccepted));
	}
	test.scope.config.reference_epoch++;
	Assert(!ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkAccepted));
	test.scope.config.reference_epoch--;
	test.scope.config.recipient.generation++;
	Assert(!ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkAccepted));
	test.scope.config.recipient.generation--;
	Assert(net->uncertain && test.packets == 1);
	Assert(ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkRefused));
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[33] == IpmEa01OutcomeFailure);
	Assert(net->packets == 1 && net->bytes == 3 && test.packets == 1);
}

static bool count_authorizations(void *context, const ipm_ea01_submit_t *submit,
				 const ipm_send_ticket_t *ticket) {
	struct fixture *test = context;
	test->attempts++;
	return submit->authority.id == 8 && ticket->protocol == IpmUdp;
}

static void registration_fixes_the_route(void) {
	uint8_t reply[IpmEa01ReplyCapacity];
	for (unsigned change = 0; change < 4; ++change) {
		struct fixture test;
		setup(&test);
		ipm_network_t *net = &test.network;
		net->authorize = count_authorizations;
		test.result = IpmNetworkAccepted;
		Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01Completed);
		Assert(!ipm_network_bind(net->scope, &net->scope->config));

		if (change == 0) net->adapter.generation++;
		if (change == 1) net->adapter.id++;
		if (change == 2) net->port++;
		if (change == 3) net->address.bytes[3]++;
		Assert(submit(&test, 2, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
		Assert(test.attempts == 1 && test.packets == 1 && net->packets == 1 && net->bytes == 3);
		Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01Completed);
		Assert(test.packets == 1);
	}
}

static void consumed_limits_cannot_be_reissued(void) {
	for (unsigned change = 0; change < 2; ++change) {
		struct fixture test;
		setup(&test);
		test.result = IpmNetworkAccepted;
		ipm_network_t *net = &test.network;
		uint8_t reply[IpmEa01ReplyCapacity];
		Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01Completed);
		if (change) net->bytes++;
		else net->packets++;

		Assert(submit(&test, 2, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
		Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01Completed);
		Assert(test.packets == 1 && net->registration.charged_packets == 1 && net->registration.charged_bytes == 3);
	}
}

static void replaced_adapter_cannot_confirm_old_packet(void) {
	struct fixture test;
	setup(&test);
	uint8_t reply[IpmEa01ReplyCapacity];
	ipm_network_t *net = &test.network;
	Assert(submit(&test, 1, 1, 3, reply) == 36 && net->uncertain);
	net->adapter.generation++;
	Assert(!ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkAccepted));
	Assert(net->uncertain && ipm_network_observe(net, test.ticket.adapter, &test.ticket, IpmNetworkAccepted));
	Assert(!net->uncertain && net->closed);
	Assert(submit(&test, 2, 1, 3, reply) == 36 && test.packets == 1);
}

static bool replace_input(void *context, const ipm_ea01_submit_t *submit, const ipm_send_ticket_t *ticket) {
	if (!authorize(context, submit, ticket)) return false;
	struct fixture *test = context;
	if (submit->serial == 1) test->network.buffer.generation++;
	if (submit->serial == 2) test->network.version++;
	if (submit->serial == 3) test->network.limit = NULL;
	if (submit->serial == 4) test->network.input.data = (const uint8_t *)"_abc_";
	if (submit->serial == 5) test->network.input.len--;
	return true;
}

static void input_identity_at_handoff(void) {
	uint8_t reply[IpmEa01ReplyCapacity];
	for (uint8_t serial = 1; serial <= 5; serial++) {
		struct fixture test;
		setup(&test);
		ipm_network_t *net = &test.network;
		ipm_time_limit_t expired = {.closed = true};
		if (serial == 3) net->limit = &expired;
		net->authorize = replace_input;
		Assert(submit(&test, serial, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
		Assert(!memcmp(net->snapshot, "\0\0\0", 3));
		Assert(!test.packets && !net->uncertain && net->packets == 2 && net->bytes == 6);
	}

	/* 発行後の通知は保存した送信記録に対応する。次の入力に対して再送しない。 */
	struct fixture test;
	setup(&test);
	ipm_network_t *net = &test.network;
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	net->buffer.generation++;
	net->version++;
	memset(test.input, 0, sizeof(test.input));
	Assert(ipm_network_observe(net, net->adapter, &test.ticket, IpmNetworkAccepted));
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[33] == IpmEa01OutcomeSuccess);
	Assert(test.packets == 1 && net->packets == 1 && net->bytes == 3);
}

static void applies_both_limits_and_revocation(void) {
	for (unsigned i = 0; i < 3; i++) {
		struct fixture test;
		setup(&test);
		test.result = IpmNetworkAccepted;
		test.revoke = i == 2;
		if (!i) test.network.bytes = 5;
		if (i == 1) test.network.packets = 1;
		uint8_t reply[IpmEa01ReplyCapacity];
		Assert(submit(&test, 1, 3, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
		Assert(submit(&test, 2, 1, 0, reply) == 36 && reply[32] == IpmEa01NotIssued);
		Assert(submit(&test, 3, 1, 3, reply) == 36);
		Assert(reply[32] == (test.revoke ? IpmEa01NotIssued : IpmEa01Completed));
		Assert(submit(&test, 4, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
		Assert(test.packets == (test.revoke ? 0u : 1u));
	}
}

#ifdef IPM_TEST_POSIX
struct loopback {
	int sender;
	struct sockaddr_in receiver;
	unsigned packets, attempts;
	ipm_send_ticket_t ticket;
};

static bool local_only(void *context, const ipm_ea01_submit_t *request, const ipm_send_ticket_t *ticket) {
	const struct loopback *local = context;
	return request->authority.id == 8 && request->authority.generation == 1 &&
	       ticket->version == 3 && ticket->protocol == IpmUdp && ticket->length == 3 &&
	       ticket->offset == 1 && htons(ticket->port) == local->receiver.sin_port &&
	       ticket->address.family == IpmIPv4 &&
	       !memcmp(ticket->address.bytes, &local->receiver.sin_addr, sizeof(local->receiver.sin_addr));
}

static ipm_network_result_t send_local(void *context, const ipm_send_ticket_t *ticket, const uint8_t *bytes) {
	struct loopback *local = context;
	struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(ticket->port)};
	memcpy(&address.sin_addr, ticket->address.bytes, sizeof(address.sin_addr));
	if (address.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || address.sin_port != local->receiver.sin_port)
		return IpmNetworkRefused;

	local->ticket = *ticket;
	const ssize_t sent = sendto(local->sender, bytes, (size_t)ticket->length, 0,
				    (const struct sockaddr *)&address, sizeof(address));
	if (sent != (ssize_t)ticket->length) return IpmNetworkRefused;
	local->packets++;
	return IpmNetworkUnknown;
}

/* 送信元を別プロセスにし、UDP の発行後に完了通知を残さず終了させる。 */
static ipm_network_result_t send_without_receipt(void *context, const ipm_send_ticket_t *ticket,
						 const uint8_t *bytes) {
	struct loopback *local = context;
	local->attempts++;
	local->ticket = *ticket;
	const pid_t worker = fork();
	if (worker == 0) {
		send_local(local, ticket, bytes);
		_exit(local->packets == 1 ? 0 : 1);
	}

	/* 終了状態は試験の検査用。IPM には引き渡しの成否として返さない。 */
	int status;
	Assert(worker > 0 && waitpid(worker, &status, 0) == worker && WIFEXITED(status) && !WEXITSTATUS(status));
	return IpmNetworkUnknown;
}

static void missing_receipt(struct fixture *test, const struct loopback *local) {
	ipm_network_t *net = &test->network;
	uint8_t reply[IpmEa01ReplyCapacity];
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 1};
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 1, 0xf4};

	/* 受信済みでも、送信担当の交代や停止だけで結果を確定しない。 */
	net->adapter.generation++;
	Assert(!ipm_network_observe(net, net->adapter, &local->ticket, IpmNetworkAccepted));
	Assert(exchange(test, IpmEa01Ack, ack, sizeof(ack), reply) && reply[27] == 1);
	Assert(exchange(test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test->control.closed && test->control.phase == IpmEa01ControlDraining);
	Assert(exchange(test, IpmEa01Status, status, sizeof(status), reply) == 36);
	Assert(reply[32] == IpmEa01IssuedUnknown && reply[34] == IpmEa01ReasonNone);
	Assert(submit(test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	Assert(reply[34] == IpmEa01ReasonResultUnavailable);
	Assert(submit(test, 2, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(local->attempts == 1 && net->uncertain && net->packets == 1 && net->bytes == 3);
}

static void exercise_loopback(struct loopback *local, int receiver, bool lost) {
	struct fixture test;
	initialize(&test);
	ipm_network_t *net = &test.network;
	memcpy(net->address.bytes, &local->receiver.sin_addr, sizeof(local->receiver.sin_addr));
	net->port = ntohs(local->receiver.sin_port);
	net->authorize = local_only;
	net->handoff = lost ? send_without_receipt : send_local;
	net->context = local;
	bind_sender(&test);

	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);
	memset(test.input, 0, sizeof(test.input));
	for (unsigned i = 0; i < 16; i++)
		Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[32] == IpmEa01IssuedUnknown);

	struct pollfd pending = {.fd = receiver, .events = POLLIN};
	Assert(poll(&pending, 1, 1000) == 1);
	uint8_t packet[16];
	Assert(recv(receiver, packet, sizeof(packet), MSG_DONTWAIT) == 3 && !memcmp(packet, "abc", 3));
	Assert(net->uncertain && net->packets == 1 && net->bytes == 3);

	if (lost) {
		missing_receipt(&test, local);
		Assert(poll(&pending, 1, 20) == 0);
		return;
	}

	/* 受信側の観測とは独立に、アダプターの遅延通知で発行結果を確定する。 */
	Assert(ipm_network_observe(net, net->adapter, &local->ticket, IpmNetworkAccepted));
	Assert(submit(&test, 1, 1, 3, reply) == 36 && reply[33] == IpmEa01OutcomeSuccess);
	Assert(local->packets == 1 && poll(&pending, 1, 20) == 0);
}

static void run_loopback(bool lost) {
	struct loopback local = {
		.sender = socket(AF_INET, SOCK_DGRAM, 0),
		.receiver = {.sin_family = AF_INET, .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}}};
	const int receiver = socket(AF_INET, SOCK_DGRAM, 0);
	socklen_t length = sizeof(local.receiver);
	const bool ready = local.sender >= 0 && receiver >= 0 &&
		bind(receiver, (const struct sockaddr *)&local.receiver, length) == 0 &&
		getsockname(receiver, (struct sockaddr *)&local.receiver, &length) == 0 &&
		length == sizeof(local.receiver) && local.receiver.sin_port != 0;
	Assert(ready);
	if (ready) exercise_loopback(&local, receiver, lost);
	if (receiver >= 0) Assert(close(receiver) == 0);
	if (local.sender >= 0) Assert(close(local.sender) == 0);
}

static void loopback_receives_one_datagram(void) {
	run_loopback(false);
}

static void loopback_loses_adapter(void) {
	run_loopback(true);
}
#endif

#ifdef IPM_TEST_CONCURRENCY
#include "network_stop.h"
#endif

int main(void) {
#ifdef IPM_TEST_CONCURRENCY
	RunTest(stop_at_packet_handoff);
#endif
#ifdef IPM_TEST_POSIX
	RunTest(loopback_receives_one_datagram);
	RunTest(loopback_loses_adapter);
#endif
	RunTest(closing_retains_unconfirmed_send);
	RunTest(closing_keeps_the_original_limit);
	RunTest(full_ledger_and_expiry_preserve_stop);
	RunTest(loss_keeps_a_single_handoff);
	RunTest(evidence_is_bound_to_peer_and_range);
	RunTest(registration_fixes_the_route);
	RunTest(consumed_limits_cannot_be_reissued);
	RunTest(replaced_adapter_cannot_confirm_old_packet);
	RunTest(sender_reserves_private_input);
	RunTest(input_identity_at_handoff);
	RunTest(applies_both_limits_and_revocation);
	return ipm_test_end();
}
