/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#if IPM_MBOOT_DOMAIN == 3
enum { IpcPort = 12, IpcAuthority = 8 };
#else
enum { IpcPort = 11, IpcAuthority = 9 };
#endif

static size_t ipc_ref(uint8_t *out, uint8_t id) {
	out[0] = 0x82;
	out[1] = id;
	return 2 + ipm_write_cbor_uint(out + 2, system_generation(1));
}

static uint64_t ipc_exchange(size_t length) {
	const uint64_t mask = UINT64_C(1) << IpcPort;
	const uint64_t ready = call3(SendWait, IpcPort, length, mask);
	if ((ready & MailboxPorts) != mask) finish(132);
	const uint64_t direct = ready >> MailboxSizeShift;
	const uint64_t size = direct ? direct : call(Receive, IpcPort, 0);
	if (size > MailboxLimit || ipm_read_le64(mailbox) != 4 || ipm_read_le64(mailbox + 8) != 1)
		finish(133);
	return size;
}

#if defined(IPM_TEST_IPC_STOP) && IPM_MBOOT_DOMAIN == 1
static void enqueue_ipc(size_t size) {
	for (unsigned i = 0; i < 4096; i++) {
		if (!call(Send, IpcPort, size)) return;
		call(Yield, 0, 0);
	}
	finish(143);
}

/* 一枠の送信キューを使い、IPM が同期用の一件を読むまで受信を始めない。 */
static uint64_t delayed_receive(size_t size) {
	enqueue_ipc(size);
	for (unsigned i = 0; i < 4096; i++) {
		const uint64_t received = call(Receive, IpcPort, 0);
		if (received > MailboxLimit) finish(144);
		if (received) return received;
		call(Yield, 0, 0);
	}
	finish(145);
}
#endif

static void ipc_submit(uint8_t serial, uint64_t sequence, const char *name, size_t length,
		       uint8_t fields, bool payload, bool denied) {
	const uint8_t domain = IPM_MBOOT_DOMAIN;
	const uint8_t scope = 10 + domain;
	uint8_t body[MailboxLimit] = {0x8a, 0x82, scope, 1, serial, 0};
	size_t pos = 6;
	if (length < 24) body[pos++] = 0x60 + length;
	else {
		body[pos++] = 0x78;
		body[pos++] = length;
	}
	memcpy(body + pos, name, length);
	pos += length;
	const uint8_t refs[] = {1, 0x82, domain, 1, 0x82, IpcAuthority, 1, 0xf6, 0x82, domain, 1};
	memcpy(body + pos, refs, sizeof(refs));
	pos += sizeof(refs);
	body[pos++] = 0x80 + fields;
	pos += ipc_ref(body + pos, fields == 2 ? 3 : 5);
	if (fields == 2) pos += ipc_ref(body + pos, 1);
	if (fields == 4) {
		pos += ipc_ref(body + pos, 6);
		body[pos++] = 1;
		body[pos++] = 3;
	}

	const size_t frame = client_frame(IpmEa01Submit, sequence, body, pos);
#if defined(IPM_TEST_IPC_STOP) && IPM_MBOOT_DOMAIN == 1
	if (payload) {
		enqueue_ipc(frame);
		memcpy(mailbox, client_session, MailboxPrefix);
		mailbox[MailboxPrefix] = 0;
		enqueue_ipc(MailboxPrefix + 1);
		return;
	}
	const uint64_t received = sequence == 2 ? delayed_receive(frame) : ipc_exchange(frame);
	const bool withdrawn = sequence == 2;
#else
	const bool withdrawn = false;
	uint64_t received = ipc_exchange(frame);
	if (payload) {
		if (received != 3 || memcmp(mailbox + MailboxPrefix, "abc", 3)) finish(134);
#ifdef IPM_TEST_IPC_ASYNC
		return;
#else
		for (unsigned i = 0; i < 4096; i++) {
			received = call(Receive, IpcPort, 0);
			if (received) break;
			call(Yield, 0, 0);
		}
#endif
	}

#endif
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, scope, 1, serial,
		denied ? IpmEa01NotIssued : IpmEa01Completed,
		denied || withdrawn ? IpmEa01OutcomeFailure : IpmEa01OutcomeSuccess,
		denied || withdrawn ? IpmEa01ReasonDenied : IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	const size_t size = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	if (memcmp(checked_reply(received, sequence, size), expected, size)) finish(135);
}

#if IPM_MBOOT_DOMAIN == 3
#ifdef IPM_TEST_IPC_RETIRE
/* 返信の到着だけを待ち、本文を取り出さずに初代を終了する。 */
static void leave_unread_reply(void) {
	memcpy(mailbox, client_session, MailboxPrefix);
	mailbox[MailboxPrefix] = 0x71;
	const uint64_t mask = UINT64_C(1) << IpcPort;
	if (call3(SendWait, IpcPort, MailboxPrefix + 1, mask) != mask) finish(150);
	report("EA IPC: application stopped before receiving reply\n");
}

#endif

static void ipc_buffer(uint64_t epoch, const char *bytes, uint8_t previous, uint8_t version) {
	memcpy(mailbox, client_session, MailboxPrefix);
	memcpy(mailbox + MailboxPrefix, &epoch, sizeof(epoch));
	mailbox[MailboxPrefix + 8] = previous;
	memcpy(mailbox + MailboxPrefix + 9, bytes, 5);
	if (ipc_exchange(MailboxPrefix + 14) != 1 || mailbox[MailboxPrefix] != version) finish(136);
}
#endif

static void test_ipc(void) {
#if IPM_MBOOT_DOMAIN == 3
	static const char connect[] = "::ea::core::ipc_connect", send[] = "::ea::core::ipc_send";
	static const char disconnect[] = "::ea::core::ipc_disconnect";
	ipc_submit(1, 1, connect, sizeof(connect) - 1, 2, false, false);
	const uint64_t epoch = ipm_read_le64(client_session + 8);
#ifdef IPM_TEST_IPC_PRIOR
	if (!IPM_TEST_IPC_PRIOR || IPM_TEST_IPC_PRIOR == epoch) finish(151);
	ipc_buffer(IPM_TEST_IPC_PRIOR, "_abc_", 0, 0);
	report("EA IPC: previous boot buffer update rejected\n");
#endif
	ipc_buffer(epoch, "_abc_", 0, 1);
	ipc_submit(2, 2, send, sizeof(send) - 1, 4, false, false);
	ipc_buffer(epoch, "_xyz_", 1, 2);
	ipc_buffer(epoch, "_old_", 1, 0);
	report("EA IPC: stale buffer version rejected\n");
	ipc_submit(2, 3, send, sizeof(send) - 1, 4, false, false);
	ipc_submit(3, 4, send, sizeof(send) - 1, 4, false, false);
	ipc_submit(4, 5, disconnect, sizeof(disconnect) - 1, 1, false, false);
	report("EA IPC: buffer replaced, send repeated, channel disconnected\n");
#else
	static const char receive[] = "::ea::core::ipc_receive";
	ipc_submit(1, 1, receive, sizeof(receive) - 1, 1, true, false);
	ipc_submit(1, 2, receive, sizeof(receive) - 1, 1, false, false);
	ipc_submit(2, 3, receive, sizeof(receive) - 1, 1, false, true);
#ifdef IPM_TEST_IPC_STOP
	report("EA IPC: withdrawal confirmed, no payload received\n");
#else
	report("EA IPC: original bytes once, no payload after disconnect\n");
#endif
#endif
}
