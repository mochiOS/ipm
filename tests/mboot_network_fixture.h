/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

enum network_action {
	OpenWrongAddress, OpenWrongPort, OpenEndpoint, SendDatagram, CloseEndpoint,
	OpenWrongDirection, OpenWrongProtocol, OpenReceiver, ReceiveDatagram, CloseReceiver,
};

static bool receiver_action(enum network_action action) {
	return action == OpenWrongDirection || action == OpenWrongProtocol || action == OpenReceiver ||
	       action == ReceiveDatagram || action == CloseReceiver;
}

static size_t network_arguments(uint8_t *out, enum network_action action) {
	if (action != SendDatagram && action != ReceiveDatagram && action != CloseEndpoint && action != CloseReceiver) {
		const bool inbound = receiver_action(action) && action != OpenWrongDirection;
		const uint8_t descriptor[] = {
			0x81, 0x85, 4, 0x44, 192, 0, 2, action == OpenWrongAddress ? 2 : 1,
			0x19, 8, action == OpenWrongPort ? 1 : 0, action == OpenWrongProtocol ? 6 : 17, inbound ? 1 : 2};
		memcpy(out, descriptor, sizeof(descriptor));
		return sizeof(descriptor);
	}

	out[0] = action == SendDatagram ? 0x84 : 0x81;
	out[1] = 0x82;
	out[2] = receiver_action(action) ? 6 : 3;
	size_t at = 3 + ipm_write_cbor_uint(out + 3, system_generation(1));
	if (action != SendDatagram) return at;

	out[at++] = 0x82;
	out[at++] = 4;
	at += ipm_write_cbor_uint(out + at, system_generation(1));
	out[at++] = 1;
	out[at++] = 3;
	return at;
}

/* 本文の取り出しと IPM の受領確認は別の操作。 */
static void receive_udp(size_t length, const char *expected) {
	const uint64_t mask = UINT64_C(1) << 11;
	const uint64_t ready = call3(SendWait, 11, length, mask);
	if ((ready & MailboxPorts) != mask) finish(185);
	const uint64_t direct = ready >> MailboxSizeShift;
	const uint64_t size = direct ? direct : call(Receive, 11, 0);
	if (size != 3 || ipm_read_le64(mailbox) != 4 || ipm_read_le64(mailbox + 8) != 1 ||
	    memcmp(mailbox + MailboxPrefix, expected, 3)) finish(186);
}

#ifdef IPM_TEST_NETWORK_REPLAY
static void enqueue_udp_request(size_t size) {
	for (unsigned i = 0; i < 4096; ++i) {
		if (!call(Send, 11, size)) return;
		call(Yield, 0, 0);
	}
	finish(187);
}

/* キューが空くのを待ち、IPM が撤回を確認してから初めて受信する。 */
static void unread_udp(size_t length) {
	enqueue_udp_request(length);
	memcpy(mailbox, client_session, MailboxPrefix);
	mailbox[MailboxPrefix] = 0;
	enqueue_udp_request(MailboxPrefix + 1);

	const uint8_t status[] = {0x83, 0x82, 16, 1, 12, 0xf4};
	enqueue_udp_request(client_frame(IpmEa01Status, 33, status, sizeof(status)));
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, 16, 1, 12,
		IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	const size_t size = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	/* 単独の待機は IPM 専用。System は送信済みの要求を再送せず受信する。 */
	uint64_t received = 0;
	for (unsigned i = 0; i < 4096 && !received; ++i) {
		received = call(Receive, 11, 0);
		if (!received) call(Yield, 0, 0);
	}
	if (memcmp(checked_reply(received, 33, size), expected, size)) finish(187);
	report("EA network: unread UDP withdrawn before status\n");
}
#endif

static const char *network_operation(enum network_action action) {
	switch (action) {
	case SendDatagram: return "::ea::core::network_send";
	case ReceiveDatagram: return "::ea::core::network_receive";
	case CloseEndpoint:
	case CloseReceiver: return "::ea::core::network_close";
	default: return "::ea::core::network_open";
	}
}

static void network_submit(uint8_t serial, uint64_t sequence, enum network_action action,
			   uint8_t authority, uint8_t phase, bool disclose) {
	const char *name = network_operation(action);
	const uint8_t scope = receiver_action(action) ? 16 : 15;
	size_t length = 0;
	while (name[length]) length++;
	uint8_t body[MailboxLimit] = {0x8a, 0x82, scope, 1, serial, 0, 0x78, length};
	memcpy(body + 8, name, length);
	size_t at = 8 + length;
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 1, 1};
	memcpy(body + at, refs, sizeof(refs));
	at += sizeof(refs);
	at += network_arguments(body + at, action);

	const bool denied = phase == IpmEa01NotIssued;
	const bool pending = phase == IpmEa01IssuedUnknown;
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, scope, 1, serial, phase,
		denied ? IpmEa01OutcomeFailure : pending ? IpmEa01OutcomeNone : IpmEa01OutcomeSuccess,
		denied ? IpmEa01ReasonDenied : pending ? IpmEa01ReasonResultUnavailable : IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	size_t size = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	if (disclose && (action == OpenEndpoint || action == OpenReceiver)) {
		expected[size - 1] = 0x82;
		expected[size++] = receiver_action(action) ? 6 : 3;
		size += ipm_write_cbor_uint(expected + size, system_generation(1));
	}
	const size_t bytes = client_frame(IpmEa01Submit, sequence, body, at);
	if (disclose && action == ReceiveDatagram) {
#ifdef IPM_TEST_NETWORK_REPLAY
		if (serial == 12) {
			unread_udp(bytes);
			return;
		}
#endif
		receive_udp(bytes, serial == 7 ? "xyz" : "end");
		return;
	}
	const uint8_t *result = exchange_message(bytes, sequence, size);
	if (memcmp(result, expected, size)) finish(181);
}

static void test_network(void) {
	network_submit(1, 1, OpenWrongAddress, 10, IpmEa01NotIssued, false);
	network_submit(2, 2, OpenWrongPort, 10, IpmEa01NotIssued, false);
	network_submit(3, 3, OpenEndpoint, 10, IpmEa01Completed, true);
	network_submit(3, 4, OpenEndpoint, 10, IpmEa01Completed, false);
	report("EA network: fixed address and port, endpoint disclosed once\n");

	network_submit(4, 5, SendDatagram, 9, IpmEa01NotIssued, false);
	network_submit(10, 28, SendDatagram, 8, IpmEa01NotIssued, false);
	network_submit(11, 29, SendDatagram, 8, IpmEa01NotIssued, false);
	network_submit(5, 6, SendDatagram, 8, IpmEa01IssuedUnknown, false);
	network_submit(5, 7, SendDatagram, 8, IpmEa01IssuedUnknown, false);
	network_submit(6, 8, CloseEndpoint, 8, IpmEa01NotIssued, false);
	network_submit(7, 9, CloseEndpoint, 9, IpmEa01NotIssued, false);
	network_submit(8, 10, CloseEndpoint, 9, IpmEa01Completed, false);
	network_submit(5, 11, SendDatagram, 8, IpmEa01IssuedUnknown, false);
	network_submit(5, 12, SendDatagram, 8, IpmEa01Completed, false);
	network_submit(9, 13, SendDatagram, 8, IpmEa01NotIssued, false);
	report("EA network: send replay resolved after close\n");
}

static void test_network_receive(void) {
	network_submit(1, 14, OpenWrongDirection, 10, IpmEa01NotIssued, false);
	network_submit(2, 15, OpenWrongProtocol, 10, IpmEa01NotIssued, false);
	network_submit(3, 16, OpenReceiver, 10, IpmEa01Completed, true);
	network_submit(3, 17, OpenReceiver, 10, IpmEa01Completed, false);
	report("EA network: inbound UDP endpoint disclosed once\n");

	network_submit(4, 18, ReceiveDatagram, 9, IpmEa01NotIssued, false);
	network_submit(5, 19, ReceiveDatagram, 7, IpmEa01NotIssued, false);
	network_submit(6, 20, ReceiveDatagram, 7, IpmEa01NotIssued, false);
	network_submit(6, 21, ReceiveDatagram, 7, IpmEa01NotIssued, false);
	report("EA network: changed receive buffer generation and replay denied\n");

	network_submit(7, 22, ReceiveDatagram, 7, IpmEa01IssuedUnknown, true);
	network_submit(7, 30, ReceiveDatagram, 7, IpmEa01IssuedUnknown, false);
	const uint8_t ack[] = {0x82, 0x82, 16, 1, 7};
	const uint8_t refused[] = {0x83, 0, 3, 1};
	const size_t length = client_frame(IpmEa01Ack, 31, ack, sizeof(ack));
	if (memcmp(exchange_message(length, 31, sizeof(refused)), refused, sizeof(refused))) finish(187);
	network_submit(7, 23, ReceiveDatagram, 7, IpmEa01Completed, false);
	network_submit(8, 24, CloseReceiver, 7, IpmEa01NotIssued, false);
	network_submit(9, 25, CloseReceiver, 9, IpmEa01NotIssued, false);
	report("EA network: recipient change denied both close requests\n");
#ifdef IPM_TEST_NETWORK_STOP
	network_submit(12, 32, ReceiveDatagram, 7, IpmEa01IssuedUnknown, true);
	const uint8_t stop[] = {0x81, 0x82, 6, 1};
	const uint8_t control[] = {0x81, 0x82, 13, 1};
	uint8_t state[] = {0x83, 0, 2, 0x82, 0x82, 13, 1, IpmEa01ControlDraining};
	request(IpmEa01ControlStop, 33, stop, sizeof(stop), state, sizeof(state));
	const uint8_t retire[] = {0x82, 0x82, 16, 1, 12};
	request(IpmEa01Ack, 34, retire, sizeof(retire), refused, sizeof(refused));
	state[7] = IpmEa01ControlStopped;
	request(IpmEa01ControlStatus, 35, control, sizeof(control), state, sizeof(state));
	network_submit(12, 36, ReceiveDatagram, 7, IpmEa01Completed, false);
	report("EA network: UDP stop retained prior delivery\n");
	network_submit(10, 26, CloseReceiver, 9, IpmEa01NotIssued, false);
#else
#ifdef IPM_TEST_NETWORK_REPLAY
	network_submit(12, 32, ReceiveDatagram, 7, IpmEa01IssuedUnknown, true);
#endif
	network_submit(10, 26, CloseReceiver, 9, IpmEa01Completed, false);
#endif
	network_submit(11, 27, ReceiveDatagram, 7, IpmEa01NotIssued, false);
	report("EA network: original UDP bytes received once\n");
}
