/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/network_receive.h"
#include "../src/ea01_gate.h"
#include "../src/clock_page.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>
#endif

enum pause_at { NoPause, BeforeDisclosure, DuringDisclosure };

struct fixture {
	ipm_network_receiver_t receiver;
	ipm_ea01_record_t records[8];
	ipm_ea01_control_record_t control;
	uint8_t envelopes[8 * 96];
	ipm_datagram_t packet;
	uint8_t input[4], output[4];
	unsigned requests, checks, deliveries, sequence;
	bool revoke, stop;
	ipm_receive_grant_t queued;
	ipm_receive_receipt_t receipt;
	bool cancelled;
#ifdef IPM_TEST_CONCURRENCY
	enum pause_at pause_at;
	pthread_barrier_t barrier;
	uint8_t result;
#endif
};

static void synchronize(struct fixture *test, enum pause_at where) {
#ifdef IPM_TEST_CONCURRENCY
	if (test->pause_at != where) return;
	pthread_barrier_wait(&test->barrier);
	pthread_barrier_wait(&test->barrier);
#else
	(void)test;
	(void)where;
#endif
}

static const ipm_ea01_ref_t adapter = {2, 1};

static size_t exchange(struct fixture *test, uint16_t kind, const uint8_t *payload, size_t size, uint8_t *reply) {
	uint8_t frame[IpmFrameHeaderSize + 96];
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	return ipm_ea01_receive(&test->receiver.scope, source, frame, IpmFrameHeaderSize + size,
				reply, IpmEa01ReplyCapacity);
}

static void stop(struct fixture *test) {
	const uint8_t target[] = {0x81, 0x82, 3, 7};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(exchange(test, IpmEa01ControlStop, target, sizeof(target), reply) >= 28);
}

static uint8_t request(struct fixture *test, uint8_t serial, uint8_t authority, uint8_t generation) {
	const uint8_t bytes[] = {
		0x8a, 0x82, 11, 7, serial, 0, 0x78, 27,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'n', 'e', 't', 'w', 'o', 'r', 'k', '_', 'r', 'e', 'c', 'e', 'i', 'v', 'e',
		1, 0x82, 1, 1, 0x82, authority, 7, 0xf6, 0x82, 17, 1, 0x81, 0x82, 3, generation};
	uint8_t reply[IpmEa01ReplyCapacity] = {0};
	Assert(exchange(test, IpmEa01Submit, bytes, sizeof(bytes), reply) == 36);
	return reply[32];
}

static bool authorize(void *context, ipm_receive_boundary_t boundary, const ipm_receive_grant_t *grant) {
	struct fixture *test = context;
	Assert(grant->principal.id == 1 && grant->recipient.id == 17 && grant->scope.id == 11);
	Assert(grant->endpoint.id == 3 && grant->buffer.id == 4 && grant->length == 3);
	Assert(grant->version == test->receiver.version && grant->serial);
	if (boundary == IpmReceiveRequest) test->requests++;
	else {
		test->checks++;
		synchronize(test, BeforeDisclosure);
		if (test->stop) stop(test);
		if (test->revoke) return false;
	}
	return grant->authority.id == 9 && grant->authority.generation == 1;
}

static void deliver(void *context, const ipm_receive_grant_t *grant, ipm_cbor_span_t bytes) {
	struct fixture *test = context;
	synchronize(test, DuringDisclosure);
	Assert(bytes.data == test->receiver.snapshot && bytes.len == 3 && grant->length == bytes.len);
	Assert(!ipm_network_arrive(&test->receiver, adapter, &test->packet));
	memcpy(test->output, bytes.data, bytes.len);
	test->deliveries++;
}

static bool allow_close(void *context, const ipm_ea01_submit_t *request, ipm_ea01_ref_t endpoint) {
	const struct fixture *test = context;
	return request->authority.id == 10 && request->authority.generation == 1 &&
	       endpoint.id == test->packet.endpoint.id && endpoint.generation == test->packet.endpoint.generation;
}

static void track(void *context, const ipm_receive_grant_t *grant, ipm_cbor_span_t bytes) {
	struct fixture *test = context;
	Assert(!test->queued.serial && bytes.len == 3 && !memcmp(bytes.data, "abc", 3));
	test->queued = *grant;
}

static ipm_receive_receipt_t poll_receipt(void *context, bool cancel, ipm_receive_grant_t *receipt) {
	struct fixture *test = context;
	test->cancelled = cancel;
	*receipt = test->queued;
	return test->receipt;
}

static void bind_peer(struct fixture *test, ipm_network_address_t address, uint16_t port, bool tracked) {
	*test = (struct fixture){
		.control = {.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}},
		.input = "abc",
		.packet = {.endpoint = {3, 1}, .epoch = 7, .version = 1, .protocol = IpmUdp,
			   .address = address, .port = port, .bytes = {test->input, 3}}};
	ipm_receive_policy_t policy = {
		.endpoint = {3, 1}, .adapter = adapter, .buffer = {4, 1}, .address = address, .port = port,
		.packets = 2, .bytes = 6, .authorize = authorize, .deliver = deliver, .context = test,
		.authorize_close = allow_close};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {17, 1}, .reference_epoch = 7,
		.records = test->records, .count = 8, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .controls = {.records = &test->control, .count = 1}};
	if (tracked) {
		policy.track = track;
		Assert(!ipm_network_bind_receiver(&test->receiver, &policy, &config));
		policy.deliver = NULL;
		Assert(!ipm_network_bind_receiver(&test->receiver, &policy, &config));
		policy.poll = poll_receipt;
	}
	Assert(ipm_network_bind_receiver(&test->receiver, &policy, &config));
	Assert(!ipm_network_bind_receiver(&test->receiver, &policy, &config));
}

static void setup_peer(struct fixture *test, ipm_network_address_t address, uint16_t port) {
	bind_peer(test, address, port, false);
}

static void close_with_receipt(ipm_receive_receipt_t receipt, ipm_ea01_outcome_t outcome) {
	struct fixture test;
	bind_peer(&test, (ipm_network_address_t){IpmIPv4, {192, 0, 2, 1}}, 2048, true);
	ipm_network_receiver_t *receiver = &test.receiver;
	Assert(ipm_network_arrive(receiver, adapter, &test.packet));
	Assert(request(&test, 1, 9, 7) == IpmEa01IssuedUnknown);
	test.packet.version++;
	Assert(!ipm_network_arrive(receiver, adapter, &test.packet));

	stop(&test);
	Assert(test.cancelled && test.control.phase == IpmEa01ControlDraining);
	Assert(test.records[0].result.phase == IpmEa01IssuedUnknown);
	test.receipt = receipt;
	test.queued.recipient.generation++;
	Assert(!ipm_network_poll_receive(receiver));
	Assert(!ipm_ea01_disconnect(&receiver->scope));

	test.queued.recipient.generation--;
	Assert(ipm_ea01_disconnect(&receiver->scope));
	Assert(!ipm_network_poll_receive(receiver));
	Assert(test.control.phase == IpmEa01ControlStopped);
	Assert(test.records[0].result.phase == IpmEa01Completed && test.records[0].result.outcome == outcome);
	Assert(receiver->policy.packets == 1 && receiver->policy.bytes == 3);
}

static void pending_receipt_keeps_its_clock(void) {
	struct fixture test;
	bind_peer(&test, (ipm_network_address_t){IpmIPv4, {192, 0, 2, 1}}, 2048, true);
	ipm_network_receiver_t *receiver = &test.receiver;
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 7, .epoch = 3, .sequence = 1,
		.guarantees = 1, .earliest = 17, .latest = 19, .boundary_delay = 1};
	ipm_time_limit_t original = {.clock = {.page = &page}, .deadline = {3, 12, 24}};
	ipm_time_limit_t replacement = original;
	receiver->policy.limit = &original;
	Assert(ipm_network_arrive(receiver, adapter, &test.packet));
	page.sequence++;
	Assert(request(&test, 1, 9, 7) == IpmEa01IssuedUnknown);
	Assert(receiver->pending_limit == &original);

	/* 同じページと期限でも、標本の履歴を持たない読取状態には移さない。 */
	page.sequence++;
	receiver->policy.limit = &replacement;
	Assert(!ipm_network_poll_receive(receiver));
	Assert(test.cancelled && !replacement.clock.sampled && !replacement.closed);

	receiver->policy.limit = &original;
	test.cancelled = false;
	test.receipt = IpmReceiveWithdrawn;
	Assert(ipm_network_poll_receive(receiver));
	Assert(test.cancelled && !receiver->pending_limit && !receiver->record);
	Assert(test.records[0].result.outcome == IpmEa01OutcomeFailure);
	Assert(receiver->policy.packets == 1 && receiver->policy.bytes == 3);
}

static void stopping_preserves_delivery_evidence(void) {
	close_with_receipt(IpmReceiveDelivered, IpmEa01OutcomeSuccess);
	close_with_receipt(IpmReceiveWithdrawn, IpmEa01OutcomeFailure);
}

static void setup(struct fixture *test) {
	setup_peer(test, (ipm_network_address_t){IpmIPv4, {192, 0, 2, 1}}, 2048);
}

static void closing_requires_control(void) {
	struct fixture test;
	setup(&test);
	ipm_network_receiver_t *receiver = &test.receiver;
	Assert(ipm_network_arrive(receiver, adapter, &test.packet));
	uint8_t bytes[] = {
		0x8a, 0x82, 11, 7, 1, 0, 0x78, 25,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'n', 'e', 't', 'w', 'o', 'r', 'k', '_', 'c', 'l', 'o', 's', 'e',
		1, 0x82, 1, 1, 0x82, 9, 7, 0xf6, 0x82, 17, 1, 0x81, 0x82, 3, 7};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(exchange(&test, IpmEa01Submit, bytes, sizeof(bytes), reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(!receiver->closed && receiver->length == 3);
	bytes[4] = 2;
	bytes[38] = 10;
	Assert(exchange(&test, IpmEa01Submit, bytes, sizeof(bytes), reply) == 36 && reply[32] == IpmEa01Completed);
	Assert(receiver->closed && test.control.closed && test.control.phase == IpmEa01ControlStopped);
	Assert(!receiver->length && !memcmp(receiver->snapshot, (uint8_t[3]){0}, 3));
	Assert(request(&test, 3, 9, 7) == IpmEa01NotIssued && !test.deliveries);
	test.packet.version++;
	Assert(!ipm_network_arrive(receiver, adapter, &test.packet));
}

static void receipt_never_discloses_twice(void) {
	struct fixture test;
	setup(&test);
	ipm_network_receiver_t *receiver = &test.receiver;
	Assert(ipm_network_arrive(receiver, adapter, &test.packet));
	memcpy(test.input, "xyz", 3);
	test.packet.version++;
	Assert(!ipm_network_arrive(receiver, adapter, &test.packet));
	Assert(request(&test, 1, 8, 7) == IpmEa01NotIssued);
	Assert(request(&test, 2, 9, 6) == IpmEa01NotIssued);
	Assert(!test.deliveries && !test.checks && receiver->length == 3);
	Assert(request(&test, 3, 9, 7) == IpmEa01Completed);
	Assert(!memcmp(test.output, "abc", 3) && test.deliveries == 1);
	Assert(!receiver->length && !memcmp(receiver->snapshot, (uint8_t[3]){0}, 3));
	Assert(ipm_network_arrive(receiver, adapter, &test.packet));
	Assert(request(&test, 3, 9, 7) == IpmEa01Completed);
	Assert(test.deliveries == 1 && receiver->length == 3 && test.checks == 1);
	Assert(request(&test, 4, 9, 7) == IpmEa01Completed);
	Assert(!memcmp(test.output, "xyz", 3) && test.deliveries == 2 && test.checks == 2);
	test.packet.version++;
	Assert(!ipm_network_arrive(receiver, adapter, &test.packet));
	Assert(!receiver->policy.packets && !receiver->policy.bytes);
}

static void registration_survives_first_disclosure(void) {
	for (unsigned change = 0; change < 8; ++change) {
		struct fixture test;
		setup(&test);
		ipm_network_receiver_t *receiver = &test.receiver;
		Assert(ipm_network_arrive(receiver, adapter, &test.packet));
		Assert(request(&test, 1, 9, 7) == IpmEa01Completed);

		ipm_ea01_scope_config_t *config = &receiver->scope.config;
		switch (change) {
		case 0: config->scope.generation++; break;
		case 1: config->owner.generation++; break;
		case 2: config->recipient.generation++; break;
		case 3: config->reference_epoch++; test.packet.epoch++; break;
		case 4: receiver->policy.packets++; break;
		case 5: receiver->policy.bytes++; break;
		case 6: receiver->policy.buffer.generation++; break;
		case 7: receiver->policy.buffer.id++; break;
		}

		test.packet.version++;
		Assert(!ipm_network_arrive(receiver, adapter, &test.packet));
		Assert(!receiver->length && test.deliveries == 1);
		Assert(receiver->registration.charged_packets == 1 && receiver->registration.charged_bytes == 3);
	}
}

static void staged_bytes_keep_the_registered_buffer(void) {
	struct fixture test;
	setup(&test);
	ipm_network_receiver_t *receiver = &test.receiver;
	Assert(ipm_network_arrive(receiver, adapter, &test.packet));

	receiver->policy.buffer.generation++;
	Assert(request(&test, 1, 9, 7) == IpmEa01NotIssued);
	receiver->policy.buffer.generation--;
	Assert(request(&test, 1, 9, 7) == IpmEa01NotIssued);
	Assert(!test.requests && !test.deliveries && !test.checks);
	Assert(!receiver->registration.charged_packets && !receiver->registration.charged_bytes);
	Assert(receiver->length == 3 && !memcmp(receiver->snapshot, "abc", 3));

	Assert(request(&test, 2, 9, 7) == IpmEa01Completed);
	Assert(test.deliveries == 1 && !memcmp(test.output, "abc", 3));
}

static void fixed_peer_and_private_buffer(void) {
	struct fixture test;
	setup(&test);
	ipm_network_receiver_t *receiver = &test.receiver;
	Assert(!ipm_network_arrive(receiver, (ipm_ea01_ref_t){2, 2}, &test.packet));
	for (unsigned i = 0; i < 10; ++i) {
		ipm_datagram_t packet = test.packet;
		switch (i) {
		case 0: packet.address.bytes[3]++; break;
		case 1: packet.port++; break;
		case 2: packet.protocol++; break;
		case 3: packet.epoch++; break;
		case 4: packet.endpoint.generation++; break;
		case 5: packet.version = 0; break;
		case 6: packet.bytes.data = receiver->snapshot; break;
		case 7: packet.bytes.data = test.envelopes; break;
		case 8: packet.bytes.len = 0; break;
		case 9: packet.bytes.len = IpmDatagramLimit + 1; break;
		}
		Assert(!ipm_network_arrive(receiver, adapter, &packet));
	}
	Assert(!receiver->length && !receiver->version && !test.deliveries);
}

static void revocation_discards_pending_data(void) {
	for (unsigned i = 0; i < 3; ++i) {
		struct fixture test;
		setup(&test);
		ipm_network_receiver_t *receiver = &test.receiver;
		Assert(ipm_network_arrive(receiver, adapter, &test.packet));
		test.revoke = i == 0;
		test.stop = i == 1;
		ipm_time_limit_t expired = {.closed = true};
		if (i == 2) receiver->policy.limit = &expired;
		Assert(request(&test, 1, 9, 7) == IpmEa01NotIssued);
		Assert(!test.deliveries && !receiver->length && !memcmp(receiver->snapshot, (uint8_t[3]){0}, 3));
		Assert(receiver->policy.packets == 2 && receiver->policy.bytes == 6);
		receiver->policy.limit = NULL;
		test.revoke = false;
		Assert(!ipm_network_arrive(receiver, adapter, &test.packet));
		Assert(request(&test, 2, 9, 7) == IpmEa01NotIssued);
		Assert(!test.deliveries && receiver->closed == test.stop);
	}
}

#ifdef IPM_TEST_POSIX
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

/* 実際に受信した送信元ポートで照合する。第三者のパケットは受付枠を消費しない。 */
union local_address {
	struct sockaddr socket;
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};

static socklen_t address_size(int family) {
	return family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
}

static uint16_t local_port(const union local_address *address) {
	return ntohs(address->socket.sa_family == AF_INET ? address->v4.sin_port : address->v6.sin6_port);
}

static ipm_network_address_t local_peer(const union local_address *address) {
	ipm_network_address_t peer = {0};
	if (address->socket.sa_family == AF_INET) {
		peer.family = IpmIPv4;
		memcpy(peer.bytes, &address->v4.sin_addr, sizeof(address->v4.sin_addr));
	} else {
		peer.family = IpmIPv6;
		memcpy(peer.bytes, &address->v6.sin6_addr, sizeof(address->v6.sin6_addr));
	}
	return peer;
}

static bool loopback(int fd, int family, union local_address *address) {
	if (family == AF_INET)
		address->v4 = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	else
		address->v6 = (struct sockaddr_in6){.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};

	socklen_t length = address_size(family);
	return fd >= 0 && !bind(fd, &address->socket, length) &&
	       !getsockname(fd, &address->socket, &length) && length == address_size(family) &&
	       address->socket.sa_family == family && local_port(address) != 0;
}

static bool receive_local(struct fixture *test, int fd, uint64_t version, const union local_address *expected) {
	struct pollfd pending = {.fd = fd, .events = POLLIN};
	const int events = poll(&pending, 1, 1000);
	Assert(events == 1);
	if (events != 1) return false;

	union local_address source;
	socklen_t length = sizeof(source);
	uint8_t bytes[IpmDatagramLimit + 1];
	const ssize_t count = recvfrom(fd, bytes, sizeof(bytes), MSG_DONTWAIT, &source.socket, &length);
	const int family = expected->socket.sa_family;
	const bool valid = count == 3 && length == address_size(family) && source.socket.sa_family == family;
	Assert(valid);
	if (!valid) return false;
	Assert(local_port(&source) == local_port(expected));

	ipm_datagram_t packet = test->packet;
	packet.version = version;
	packet.port = local_port(&source);
	packet.address = local_peer(&source);
	packet.bytes = (ipm_cbor_span_t){bytes, (size_t)count};
	return ipm_network_arrive(&test->receiver, adapter, &packet);
}

static void check_loopback(int family) {
	const int sender = socket(family, SOCK_DGRAM, 0);
	const int other = socket(family, SOCK_DGRAM, 0);
	const int receiver = socket(family, SOCK_DGRAM, 0);
	union local_address allowed, rejected, target;
	const bool ready = loopback(sender, family, &allowed) && loopback(other, family, &rejected) &&
			   loopback(receiver, family, &target);
	Assert(ready);
	if (ready) {
		struct fixture test;
		setup_peer(&test, local_peer(&allowed), local_port(&allowed));
		const struct sockaddr *to = &target.socket;
		const socklen_t length = address_size(family);
		Assert(sendto(other, "xyz", 3, 0, to, length) == 3);
		Assert(!receive_local(&test, receiver, 1, &rejected));
		Assert(!test.receiver.length && !test.receiver.version && !test.deliveries);
		Assert(sendto(sender, "abc", 3, 0, to, length) == 3);
		Assert(receive_local(&test, receiver, 2, &allowed));
		Assert(!test.deliveries && request(&test, 1, 9, 7) == IpmEa01Completed);
		Assert(request(&test, 1, 9, 7) == IpmEa01Completed);
		Assert(test.deliveries == 1 && !memcmp(test.output, "abc", 3));
	}
	if (sender >= 0) Assert(close(sender) == 0);
	if (other >= 0) Assert(close(other) == 0);
	if (receiver >= 0) Assert(close(receiver) == 0);
}

static void loopback_filters_before_disclosure(void) {
	check_loopback(AF_INET);
	check_loopback(AF_INET6);
}
#endif

#ifdef IPM_TEST_CONCURRENCY
static void *request_in_thread(void *context) {
	struct fixture *test = context;
	test->result = request(test, 1, 9, 7);
	return NULL;
}

/* 開示の前後に停止を挟み、同じ要求の結果と残量を照合する。 */
static void race_stop(enum pause_at where, bool concurrent) {
	struct fixture test;
	setup(&test);
	test.pause_at = where;
	Assert(ipm_network_arrive(&test.receiver, adapter, &test.packet));
	pthread_t worker;
	Assert(!pthread_barrier_init(&test.barrier, NULL, 2));
	Assert(!pthread_create(&worker, NULL, request_in_thread, &test));

	pthread_barrier_wait(&test.barrier);
	if (concurrent) pthread_barrier_wait(&test.barrier);
	stop(&test);
	if (!concurrent) pthread_barrier_wait(&test.barrier);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&test.barrier));

	const unsigned delivered = test.deliveries;
	if (!concurrent) Assert(delivered == (unsigned)(where == DuringDisclosure));
	Assert(delivered <= 1 && test.receiver.closed && test.control.closed);
	Assert(!test.receiver.length && !memcmp(test.receiver.snapshot, (uint8_t[3]){0}, 3));
	Assert(test.receiver.policy.bytes == 6 - 3 * delivered && test.receiver.policy.packets == 2 - delivered);
	Assert(test.result == (delivered ? IpmEa01Completed : IpmEa01NotIssued));
	test.pause_at = NoPause;
	Assert(request(&test, 1, 9, 7) == test.result);
	Assert(request(&test, 2, 9, 7) == IpmEa01NotIssued);
	Assert(test.deliveries == delivered);
}

static void stop_at_disclosure(void) {
	race_stop(BeforeDisclosure, false);
	race_stop(DuringDisclosure, false);
	for (unsigned i = 0; i < 128; ++i) race_stop(BeforeDisclosure, true);
}
#endif

int main(void) {
#ifdef IPM_TEST_CONCURRENCY
	RunTest(stop_at_disclosure);
#endif
#ifdef IPM_TEST_POSIX
	RunTest(loopback_filters_before_disclosure);
#endif
	RunTest(pending_receipt_keeps_its_clock);
	RunTest(stopping_preserves_delivery_evidence);
	RunTest(closing_requires_control);
	RunTest(receipt_never_discloses_twice);
	RunTest(registration_survives_first_disclosure);
	RunTest(staged_bytes_keep_the_registered_buffer);
	RunTest(fixed_peer_and_private_buffer);
	RunTest(revocation_discards_pending_data);
	return ipm_test_end();
}
