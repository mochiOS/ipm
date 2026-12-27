/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_NETWORK_STOP_H
#define IPM_TEST_NETWORK_STOP_H

enum stop_order { BeforePacket, AfterPacket, ConcurrentPacket, LostPacketReceipt, StaleRecipient };

static void pause_sender(struct fixture *test) {
	pthread_barrier_wait(&test->pause);
	pthread_barrier_wait(&test->pause);
}

static bool pause_authorization(void *context, const ipm_ea01_submit_t *request,
				const ipm_send_ticket_t *ticket) {
	const bool allowed = authorize(context, request, ticket);
	pause_sender(context);
	return allowed;
}

static ipm_network_result_t pause_handoff(void *context, const ipm_send_ticket_t *ticket,
					  const uint8_t *payload) {
	const ipm_network_result_t result = handoff(context, ticket, payload);
	pause_sender(context);
	return result;
}

static void *send_packet(void *context) {
	struct fixture *test = context;
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(submit(test, 1, 1, 3, reply) == 36);
	return NULL;
}

/* 制御側の通番と応答領域は送信側と共有しない。 */
static size_t stop_request(struct fixture *test, uint64_t generation) {
	const uint8_t target[] = {0x81, 0x82, 3, 1};
	const ipm_ea01_source_t source = {{1, 1}, {17, generation}};
	uint8_t frame[IpmFrameHeaderSize + sizeof(target)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(target), 19);
	memcpy(frame + IpmFrameHeaderSize, target, sizeof(target));
	return ipm_ea01_receive(&test->scope, source, frame, sizeof(frame), reply, sizeof(reply));
}

static size_t stop_sender(struct fixture *test) {
	return stop_request(test, 1);
}

static void cross_packet_stop(struct fixture *test, enum stop_order order) {
	pthread_barrier_wait(&test->pause);
	if (order == ConcurrentPacket) {
		pthread_barrier_wait(&test->pause);
		stop_sender(test);
		return;
	}

	const uint64_t recipient = order == StaleRecipient ? 2 : 1;
	Assert(stop_request(test, recipient) == 28);
	Assert(stop_request(test, recipient) == 28);
	if (order == LostPacketReceipt)
		Assert(!ipm_network_observe(&test->network, test->network.adapter, &test->ticket, IpmNetworkAccepted));
	Assert(!test->control.closed && !test->network.closed);
	pthread_barrier_wait(&test->pause);
}

static void race_packet(enum stop_order order) {
	struct fixture test;
	setup(&test);
	test.result = order == LostPacketReceipt ? IpmNetworkUnknown : IpmNetworkAccepted;
	if (order == AfterPacket || order == LostPacketReceipt) test.network.handoff = pause_handoff;
	else test.network.authorize = pause_authorization;

	pthread_t sender;
	Assert(!pthread_barrier_init(&test.pause, NULL, 2));
	Assert(!pthread_create(&sender, NULL, send_packet, &test));
	cross_packet_stop(&test, order);
	Assert(!pthread_join(sender, NULL));
	Assert(!pthread_barrier_destroy(&test.pause));

	const bool sent = test.packets != 0;
	if (order != ConcurrentPacket) Assert(sent == (order != BeforePacket));
	if (order == StaleRecipient) {
		Assert(!test.control.closed && !test.network.closed);
		Assert(stop_sender(&test) > 28);
	}
	Assert(test.control.closed && test.network.closed);
	Assert(test.packets == (unsigned)sent);
	Assert(test.network.packets == (sent ? 1u : 2u));
	Assert(test.network.bytes == (sent ? 3u : 6u));
	Assert(test.network.uncertain == (order == LostPacketReceipt));

	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(submit(&test, 1, 1, 3, reply) == 36);
	Assert(reply[32] == (sent ? (test.network.uncertain ? IpmEa01IssuedUnknown : IpmEa01Completed)
				  : IpmEa01NotIssued));
	Assert(submit(&test, 2, 1, 3, reply) == 36 && reply[32] == IpmEa01NotIssued);
	Assert(test.packets == (unsigned)sent);

	if (order == LostPacketReceipt) {
		Assert(stop_sender(&test) > 28 && test.control.phase == IpmEa01ControlDraining);
		Assert(ipm_network_observe(&test.network, test.network.adapter, &test.ticket, IpmNetworkAccepted));
	}
	Assert(stop_sender(&test) > 28 && test.control.phase == IpmEa01ControlStopped);
}

static void stop_at_packet_handoff(void) {
	race_packet(StaleRecipient);
	race_packet(BeforePacket);
	race_packet(AfterPacket);
	race_packet(LostPacketReceipt);
	for (unsigned i = 0; i < 128; i++) race_packet(ConcurrentPacket);
}

#endif
