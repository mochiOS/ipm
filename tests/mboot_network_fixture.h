/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

enum network_action { OpenWrongAddress, OpenWrongPort, OpenEndpoint, SendDatagram, CloseEndpoint };

static size_t network_arguments(uint8_t *out, enum network_action action) {
	if (action <= OpenEndpoint) {
		const uint8_t descriptor[] = {
			0x81, 0x85, 4, 0x44, 192, 0, 2, action == OpenWrongAddress ? 2 : 1,
			0x19, 8, action == OpenWrongPort ? 1 : 0, 17, 2};
		memcpy(out, descriptor, sizeof(descriptor));
		return sizeof(descriptor);
	}

	out[0] = action == CloseEndpoint ? 0x81 : 0x84;
	out[1] = 0x82;
	out[2] = 3;
	size_t at = 3 + ipm_write_cbor_uint(out + 3, system_generation(1));
	if (action == CloseEndpoint) return at;

	out[at++] = 0x82;
	out[at++] = 4;
	at += ipm_write_cbor_uint(out + at, system_generation(1));
	out[at++] = 1;
	out[at++] = 3;
	return at;
}

static void network_submit(uint8_t serial, uint64_t sequence, enum network_action action,
			   uint8_t authority, uint8_t phase, bool disclose) {
	static const char open[] = "::ea::core::network_open";
	static const char send[] = "::ea::core::network_send";
	static const char close[] = "::ea::core::network_close";
	const char *name = action == SendDatagram ? send : action == CloseEndpoint ? close : open;
	size_t length = 0;
	while (name[length]) length++;
	uint8_t body[MailboxLimit] = {0x8a, 0x82, 15, 1, serial, 0, 0x78, length};
	memcpy(body + 8, name, length);
	size_t at = 8 + length;
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 1, 1};
	memcpy(body + at, refs, sizeof(refs));
	at += sizeof(refs);
	at += network_arguments(body + at, action);

	const bool denied = phase == IpmEa01NotIssued;
	const bool pending = phase == IpmEa01IssuedUnknown;
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, 15, 1, serial, phase,
		denied ? IpmEa01OutcomeFailure : pending ? IpmEa01OutcomeNone : IpmEa01OutcomeSuccess,
		denied ? IpmEa01ReasonDenied : pending ? IpmEa01ReasonResultUnavailable : IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	size_t size = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	if (disclose) {
		expected[size - 1] = 0x82;
		expected[size++] = 3;
		size += ipm_write_cbor_uint(expected + size, system_generation(1));
	}
	const size_t bytes = client_frame(IpmEa01Submit, sequence, body, at);
	if (memcmp(exchange_message(bytes, sequence, size), expected, size)) finish(181);
}

static void test_network(void) {
	network_submit(1, 1, OpenWrongAddress, 10, IpmEa01NotIssued, false);
	network_submit(2, 2, OpenWrongPort, 10, IpmEa01NotIssued, false);
	network_submit(3, 3, OpenEndpoint, 10, IpmEa01Completed, true);
	network_submit(3, 4, OpenEndpoint, 10, IpmEa01Completed, false);
	report("EA network: fixed address and port, endpoint disclosed once\n");

	network_submit(4, 5, SendDatagram, 9, IpmEa01NotIssued, false);
	network_submit(5, 6, SendDatagram, 8, IpmEa01IssuedUnknown, false);
	network_submit(5, 7, SendDatagram, 8, IpmEa01IssuedUnknown, false);
	network_submit(6, 8, CloseEndpoint, 8, IpmEa01NotIssued, false);
	network_submit(7, 9, CloseEndpoint, 9, IpmEa01Completed, false);
	network_submit(5, 10, SendDatagram, 8, IpmEa01IssuedUnknown, false);
	network_submit(5, 11, SendDatagram, 8, IpmEa01Completed, false);
	network_submit(8, 12, SendDatagram, 8, IpmEa01NotIssued, false);
	report("EA network: send replay resolved after close\n");
}
