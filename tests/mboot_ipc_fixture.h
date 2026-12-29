/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#if IPM_MBOOT_DOMAIN == 3
enum { IpcPort = 12, IpcAuthority = 8 };
#else
enum { IpcPort = 11, IpcAuthority = 9 };
#endif

static size_t ipc_generation(uint8_t *out, uint8_t id, uint64_t generation) {
	out[0] = 0x82;
	out[1] = id;
	return 2 + ipm_write_cbor_uint(out + 2, generation);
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

static void ipc_summary(uint64_t received, uint64_t sequence, uint8_t serial, uint8_t local, bool denied, bool withdrawn, bool created) {
	const uint8_t scope = 10 + IPM_MBOOT_DOMAIN;
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, scope, local, serial,
		denied ? IpmEa01NotIssued : IpmEa01Completed,
		denied || withdrawn ? IpmEa01OutcomeFailure : IpmEa01OutcomeSuccess,
		denied || withdrawn ? IpmEa01ReasonDenied : IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	size_t size = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	if (created) size += ipc_generation(expected + size - 1, 5, system_generation(local)) - 1;
	if (memcmp(checked_reply(received, sequence, size), expected, size)) finish(135);
}

static size_t ipc_operation(uint8_t serial, uint64_t sequence, const char *name, size_t length,
			    uint8_t fields, uint8_t local, uint8_t grant) {
	const uint8_t domain = IPM_MBOOT_DOMAIN;
	const uint8_t scope = 10 + domain;
	uint8_t body[MailboxLimit] = {0x8a, 0x82, scope, local, serial, 0};
	size_t pos = 6;
	if (length < 24) body[pos++] = 0x60 + length;
	else {
		body[pos++] = 0x78;
		body[pos++] = length;
	}
	memcpy(body + pos, name, length);
	pos += length;
	const uint8_t refs[] = {1, 0x82, domain, local, 0x82, IpcAuthority, grant, 0xf6, 0x82, domain, local};
	memcpy(body + pos, refs, sizeof(refs));
	pos += sizeof(refs);
	body[pos++] = 0x80 + fields;
	pos += ipc_generation(body + pos, 5, system_generation(local));
	if (fields == 4) {
		pos += ipc_generation(body + pos, 6, system_generation(local));
		body[pos++] = 1;
		body[pos++] = 3;
	}

	return client_frame(IpmEa01Submit, sequence, body, pos);
}

static void ipc_submit(uint8_t serial, uint64_t sequence, const char *name, size_t length,
		       uint8_t fields, bool payload, bool denied) {
	const size_t frame = ipc_operation(serial, sequence, name, length, fields, 1, 1);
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
	ipc_summary(received, sequence, serial, 1, denied, withdrawn, false);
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

enum ipc_stale_ref { CurrentConnection, RepeatConnection, OldScope, OldAuthority, OldSource, OldTarget };

/* 通信路は今回の起動のものを使い、要求中の参照だけを一つずつ前回に戻す。 */
static void ipc_connect_for(enum ipc_stale_ref stale, uint64_t prior, uint8_t local,
			    uint8_t serial, uint64_t sequence) {
	static const char name[] = "::ea::core::ipc_connect";
	const size_t length = sizeof(name) - 1;
	_Static_assert(sizeof(name) - 1 < 24, "short CBOR text");
	const uint64_t epoch = system_generation(local);
	uint8_t *frame = mailbox + MailboxPrefix;
	uint8_t *body = frame + IpmFrameHeaderSize;
	size_t pos = 0;

	body[pos++] = 0x8a;
	pos += ipc_generation(body + pos, 13, stale == OldScope ? prior : epoch);
	body[pos++] = serial;
	body[pos++] = 0;
	body[pos++] = 0x60 + length;
	memcpy(body + pos, name, length);
	pos += length;

	const uint8_t principal[] = {1, 0x82, 3, local};
	memcpy(body + pos, principal, sizeof(principal));
	pos += sizeof(principal);
	pos += ipc_generation(body + pos, IpcAuthority, stale == OldAuthority ? prior : epoch);
	const uint8_t recipient[] = {0xf6, 0x82, 3, local, 0x82};
	memcpy(body + pos, recipient, sizeof(recipient));
	pos += sizeof(recipient);
	pos += ipc_generation(body + pos, 3, stale == OldSource ? prior : epoch);
	pos += ipc_generation(body + pos, 1, stale == OldTarget ? prior : epoch);

	memcpy(mailbox, client_session, MailboxPrefix);
	ipm_write_frame_header(frame, '0', IpmEa01Submit, (uint32_t)pos, sequence);
	const uint64_t received = ipc_exchange(MailboxPrefix + IpmFrameHeaderSize + pos);
	if (stale == OldScope || (local == 1 && stale == OldAuthority)) {
		const uint8_t absent[] = {0x83, 1, 0, 0xf6};
		if (memcmp(checked_reply(received, sequence, sizeof(absent)), absent, sizeof(absent))) finish(153);
		return;
	}

	bool disclose = local == 1;
#if defined(IPM_TEST_IPC_GENERATION) && defined(IPM_TEST_IPC_READ)
	disclose = true;
#endif
	ipc_summary(received, sequence, serial, local, stale >= OldAuthority, false,
		    disclose && stale == CurrentConnection);
}

static void ipc_connect(enum ipc_stale_ref stale, uint64_t prior) {
	ipc_connect_for(stale, prior, 1, stale < OldSource ? 1 : stale + 1,
			stale == CurrentConnection ? 1 : 10 + stale);
}

static void ipc_buffer(uint64_t epoch, const char *bytes, uint8_t previous, uint8_t version) {
	memcpy(mailbox, client_session, MailboxPrefix);
	memcpy(mailbox + MailboxPrefix, &epoch, sizeof(epoch));
	mailbox[MailboxPrefix + 8] = previous;
	memcpy(mailbox + MailboxPrefix + 9, bytes, 5);
	if (ipc_exchange(MailboxPrefix + 14) != 1 || mailbox[MailboxPrefix] != version) finish(136);
}

#ifdef IPM_TEST_IPC_GENERATION
static void successor_buffer(uint64_t grant, uint8_t expected) {
	const uint64_t refs[] = {system_generation(2), grant};
	memcpy(mailbox, client_session, MailboxPrefix);
	uint8_t *body = mailbox + MailboxPrefix;
	memcpy(body, refs, sizeof(refs));
	body[sizeof(refs)] = 0;
	memcpy(body + sizeof(refs) + 1, "_new_", 5);
	if (ipc_exchange(MailboxPrefix + sizeof(refs) + 6) != 1 || mailbox[MailboxPrefix] != expected)
		finish(156);
}

static void connect_again(uint64_t epoch) {
	ipc_connect_for(OldScope, epoch, 2, 1, 6);
	ipc_connect_for(OldAuthority, epoch, 2, 1, 7);
	ipc_connect_for(OldTarget, epoch, 2, 2, 8);
	ipc_connect_for(CurrentConnection, epoch, 2, 3, 9);

	ipc_buffer(epoch, "_old_", 0, 0);
	successor_buffer(epoch, 0);
	successor_buffer(system_generation(2), 1);
	report("EA IPC: application reconnected with fresh grants and buffer\n");
}
#endif
#endif

#ifdef IPM_TEST_IPC_GENERATION
#if IPM_MBOOT_DOMAIN == 1
static void renew_service(uint8_t serial, uint8_t sequence, uint8_t authority, uint8_t previous, uint8_t reason) {
	static const char name[] = "::ipm::Service::renew";
	uint8_t body[MailboxLimit] = {0x8a, 0x82, 21, 1, serial, 0, 0x60 + sizeof(name) - 1};
	size_t pos = 7;
	memcpy(body + pos, name, sizeof(name) - 1);
	pos += sizeof(name) - 1;
	const uint8_t refs[] = {1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 1, 1, 0x81};
	memcpy(body + pos, refs, sizeof(refs));
	pos += sizeof(refs);
	pos += ipc_generation(body + pos, 20, system_generation(previous));
	const uint64_t received = ipc_exchange(client_frame(IpmEa01Submit, sequence, body, pos));

	const bool ok = reason == IpmEa01ReasonNone;
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, serial,
		ok ? IpmEa01Completed : IpmEa01NotIssued, ok ? IpmEa01OutcomeSuccess : IpmEa01OutcomeFailure,
		reason, 0xf6};
	uint8_t expected[MailboxLimit];
	const size_t length = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	if (memcmp(checked_reply(received, sequence, length), expected, length)) finish(158);
}

/* 受付の停止後も元の結果を確認できる。受領確認後には再開示しない。 */
static void settle_renewal(void) {
	const uint8_t status[] = {0x83, 0x82, 21, 1, 3, 0xf4};
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 3,
		IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	const size_t length = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	uint64_t received = ipc_exchange(client_frame(IpmEa01Status, 14, status, sizeof(status)));
	if (memcmp(checked_reply(received, 14, length), expected, length)) finish(176);

	const uint8_t ack[] = {0x82, 0x82, 21, 1, 4};
	const uint8_t accepted[] = {0x83, 0, 3, 0};
	received = ipc_exchange(client_frame(IpmEa01Ack, 15, ack, sizeof(ack)));
	if (memcmp(checked_reply(received, 15, sizeof(accepted)), accepted, sizeof(accepted))) finish(177);

	const uint8_t absent[] = {0x83, 1, 0, 0xf6};
	received = ipc_exchange(client_frame(IpmEa01Status, 16, status, sizeof(status)));
	if (memcmp(checked_reply(received, 16, sizeof(absent)), absent, sizeof(absent))) finish(178);
	report("EA IPC: renewal result retained until System ACK\n");
}

static void test_renewal(void) {
#ifdef IPM_TEST_IPC_STOP
	renew_service(1, 4, IpcAuthority, 1, IpmEa01ReasonDenied);
	renew_service(2, 5, 22, 2, IpmEa01ReasonDenied);
#else
	/* 正しい権限と旧世代でも、署名した受付条件を満たさない。 */
	renew_service(1, 4, 22, 1, IpmEa01ReasonDenied);
	renew_service(2, 5, 22, 1, IpmEa01ReasonEvaluationLimit);
	report("EA IPC: signed constraint denied first renewal\n");
#endif
	renew_service(3, 6, 22, 1, IpmEa01ReasonNone);
	renew_service(3, 7, 22, 1, IpmEa01ReasonNone);
	renew_service(4, 8, 22, 1, IpmEa01ReasonDenied);
	settle_renewal();
	report("EA IPC: System renewed service once without borrowing receive authority\n");
}
#endif

/* 同じ通番を再提示し、確定結果だけが返ることを両端で確認する。 */
static void successor_delivery(void) {
#if IPM_MBOOT_DOMAIN == 3
	static const char send[] = "::ea::core::ipc_send";
#ifdef IPM_TEST_IPC_READ
	const bool denied = false;
#else
	const bool denied = true;
#endif
	for (unsigned sequence = 10; sequence <= 11; ++sequence) {
		const size_t frame = ipc_operation(4, sequence, send, sizeof(send) - 1, 4, 2, 2);
		ipc_summary(ipc_exchange(frame), sequence, 4, 2, denied, false, false);
	}
	if (denied) report("EA IPC: successor send denied without new send grant\n");
	else report("EA IPC: successor send confirmed twice\n");
#elif defined(IPM_TEST_IPC_READ)
	static const char receive[] = "::ea::core::ipc_receive";
	size_t frame = ipc_operation(1, 9, receive, sizeof(receive) - 1, 1, 2, 1);
	ipc_summary(ipc_exchange(frame), 9, 1, 2, true, false, false);

	frame = ipc_operation(2, 10, receive, sizeof(receive) - 1, 1, 2, 2);
	if (ipc_exchange(frame) != 3 || memcmp(mailbox + MailboxPrefix, "new", 3)) finish(157);
	frame = ipc_operation(2, 11, receive, sizeof(receive) - 1, 1, 2, 2);
	ipc_summary(ipc_exchange(frame), 11, 2, 2, false, false, false);
	report("EA IPC: successor rejected old receive grant and delivered new bytes once\n");
#endif
}

static void acknowledge_channel(uint64_t through, uint64_t sequence) {
	uint8_t body[13] = {0x82, 0x82, 10 + IPM_MBOOT_DOMAIN, 1};
	const size_t size = 4 + ipm_write_cbor_uint(body + 4, through);
	const size_t frame = client_frame(IpmEa01Ack, sequence, body, size);
	const uint64_t received = ipc_exchange(frame);
	const uint8_t expected[] = {0x83, 0, 3, 0};
	if (memcmp(checked_reply(received, sequence, sizeof(expected)), expected, sizeof(expected))) finish(175);
}
#endif

#if IPM_MBOOT_DOMAIN == 1 && defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
static void acknowledge_batch(uint64_t sequence, bool accepted) {
	const uint8_t body[] = {0x82, 0x82, 11, 1, 3};
	const uint8_t expected[] = {0x83, 0, 3, accepted ? 0 : 1};
	const uint64_t received = ipc_exchange(client_frame(IpmEa01Ack, sequence, body, sizeof(body)));
	if (memcmp(checked_reply(received, sequence, sizeof(expected)), expected, sizeof(expected))) finish(175);
}
#endif

#if IPM_MBOOT_DOMAIN == 3 && !defined(IPM_TEST_IPC_GENERATION) && (defined(IPM_TEST_IPC_STOP) || defined(IPM_TEST_IPC_READ))
static void check_ipc_stop(bool stop) {
	const uint8_t body[] = {0x81, 0x82, stop ? 5 : 17, 1};
	const uint8_t state[] = {0x83, 0, 2, 0x82, 0x82, 17, 1,
		stop ? IpmEa01ControlDraining : IpmEa01ControlStopped};
	uint8_t expected[MailboxLimit];
	const size_t size = system_body(IpmEa01Reply, state, sizeof(state), expected);
	const uint64_t sequence = stop ? 6 : 7;
	const uint16_t kind = stop ? IpmEa01ControlStop : IpmEa01ControlStatus;
	const uint64_t received = ipc_exchange(client_frame(kind, sequence, body, sizeof(body)));
	if (memcmp(checked_reply(received, sequence, size), expected, size)) finish(179);
}
#endif

static void test_ipc(void) {
#if IPM_MBOOT_DOMAIN == 3
	static const char send[] = "::ea::core::ipc_send";
	static const char disconnect[] = "::ea::core::ipc_disconnect";
	const uint64_t epoch = ipm_read_le64(client_session + 8);
#ifdef IPM_TEST_IPC_PRIOR
	if (!IPM_TEST_IPC_PRIOR || IPM_TEST_IPC_PRIOR == epoch) finish(151);
	for (enum ipc_stale_ref ref = OldScope; ref <= OldTarget; ref++)
		ipc_connect(ref, IPM_TEST_IPC_PRIOR);
	report("EA IPC: previous scope, authority and both endpoints rejected\n");
#endif
	ipc_connect(CurrentConnection, epoch);
	ipc_connect(RepeatConnection, epoch);
	report("EA IPC: channel reference disclosed once\n");
#ifdef IPM_TEST_IPC_PRIOR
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
#ifdef IPM_TEST_IPC_GENERATION
	ipc_submit(4, 5, disconnect, sizeof(disconnect) - 1, 1, false, true);
	connect_again(epoch);
#else
	ipc_submit(4, 5, disconnect, sizeof(disconnect) - 1, 1, false, false);
#if defined(IPM_TEST_IPC_STOP) || defined(IPM_TEST_IPC_READ)
	check_ipc_stop(true);
	check_ipc_stop(false);
	report("EA IPC: stop status confirmed receipt settlement\n");
#endif
#endif
	report("EA IPC: buffer replaced, send repeated, channel disconnected\n");
#else
	static const char receive[] = "::ea::core::ipc_receive";
#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
	/* 受信権限では切断できない。拒否の記録を実際の受信より先に台帳へ置く。 */
	static const char disconnect[] = "::ea::core::ipc_disconnect";
	ipc_submit(3, 4, disconnect, sizeof(disconnect) - 1, 1, false, true);
#endif
	ipc_submit(1, 1, receive, sizeof(receive) - 1, 1, true, false);
#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
	acknowledge_batch(5, false);
#endif
	ipc_submit(1, 2, receive, sizeof(receive) - 1, 1, false, false);
	ipc_submit(2, 3, receive, sizeof(receive) - 1, 1, false, true);
#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
	const uint8_t status[] = {0x83, 0x82, 11, 1, 3, 0xf4};
	const size_t frame = client_frame(IpmEa01Status, 6, status, sizeof(status));
	/* 状態照会は拒否の詳細を開示しない。 */
	const uint8_t summary[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 3,
		IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonNone, 0xf6};
	uint8_t expected[MailboxLimit];
	const size_t length = system_body(IpmEa01Reply, summary, sizeof(summary), expected);
	if (memcmp(checked_reply(ipc_exchange(frame), 6, length), expected, length)) finish(135);
	acknowledge_batch(7, true);
	report("EA IPC: mixed ACK refused until delivery settled\n");
#endif
#ifdef IPM_TEST_IPC_STOP
	report("EA IPC: withdrawal confirmed, no payload received\n");
#else
	report("EA IPC: original bytes once, no payload after disconnect\n");
#endif
#endif
#ifdef IPM_TEST_IPC_GENERATION
#if IPM_MBOOT_DOMAIN == 1
	test_renewal();
#endif
	successor_delivery();
	/* アプリは再送、System は最後の通番を残してから全件を確認する。 */
	acknowledge_channel(IPM_MBOOT_DOMAIN == 3 ? UINT64_MAX : UINT64_MAX - 1, 12);
	acknowledge_channel(UINT64_MAX, 13);
	report("EA IPC: final serial acknowledged\n");
#endif
}
