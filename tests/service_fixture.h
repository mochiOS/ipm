/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

static ipm_service_t service;
static const ipm_ea01_ref_t first_service = {20, 1}, next_service = {20, 2};

static ipm_ea01_scope_config_t next_endpoint(struct ipc_side *side, uint64_t domain, uint64_t epoch, uint64_t generation) {
	ipm_ea01_scope_config_t config = endpoint(side, domain, epoch);
	config.scope.generation = config.owner.generation = config.recipient.generation = generation;
	side->control.target.generation = side->control.id.generation = generation;
	side->control.stopper.generation = side->control.observer.generation = generation;
	return config;
}

/* 第2世代の配送試験に限り、新しい送信・読出し・受信権限を指定する。 */
static bool next_right(void *context, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		       ipm_ea01_ref_t object, uint64_t offset, uint64_t length) {
	(void)context;
	if (object.generation != 2) return false;
#ifdef IPM_TEST_IPC_READ
	if (right == IpmIpcReceive)
		return same_ref(holder, (ipm_ea01_ref_t){1, 2}) && same_ref(authority, (ipm_ea01_ref_t){9, 2}) &&
		       object.id == 5 && !offset && length == 1;
#endif
	if (!same_ref(holder, (ipm_ea01_ref_t){3, 2}) || !same_ref(authority, (ipm_ea01_ref_t){8, 2})) return false;
#ifdef IPM_TEST_IPC_READ
	if (right == IpmIpcRead) return object.id == 6 && offset == 1 && length == 3;
	if (right == IpmIpcSend) return object.id == 5 && !offset && length == 1;
#endif
	if (offset) return false;
	if (right == IpmIpcLink) return (object.id == 3 || object.id == 1) && length == 1;
	return right == IpmIpcWrite && object.id == 6 && length == sizeof(buffer);
}

static const ipm_ipc_peer_t app_vm = {{3, 1}, AppPort}, system_vm = {{1, 1}, SystemPort};

/* 最後に接続が成功した時の要求を、解除後にも同じバイト列で照合する。 */
static uint8_t connection_frame[MailboxLimit];
static size_t connection_size;

static bool detached(uint64_t epoch, ipm_ea01_ref_t ref) {
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	return connection_size && !ipm_service_receive(&service, ref, epoch, app_vm, connection_frame,
						       connection_size, reply, sizeof(reply));
}

static ipm_ipc_peer_t incoming_peer(unsigned port) {
	return (ipm_ipc_peer_t){{ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)}, port};
}

/* 実際に受信した要求の内容を変えず、認証済みの送信元と登録の組だけを変える。 */
static void check_route(uint64_t epoch, size_t size, uint8_t *reply, size_t capacity) {
	const ipm_ipc_peer_t other_vm = {{3, 2}, AppPort}, other_port = {{3, 1}, SystemPort};
	const uint8_t *frame = mailbox + MailboxPrefix;
	if (ipm_service_receive(&service, first_service, epoch, app_vm, frame, size, reply, capacity) ||
	    ipm_service_receive(&service, next_service, epoch ^ 1, app_vm, frame, size, reply, capacity) ||
	    ipm_service_receive(&service, next_service, epoch, other_vm, frame, size, reply, capacity) ||
	    ipm_service_receive(&service, next_service, epoch, other_port, frame, size, reply, capacity))
		finish(186);
}

static void successor_request(ipm_ipc_t *next, unsigned port) {
	const size_t size = ipc_input(port);
	const ipm_ipc_peer_t peer = incoming_peer(port);
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	if (port == AppPort && !next->connected) {
		check_route(service.epoch, size, reply, sizeof(reply));
		memcpy(connection_frame, mailbox + MailboxPrefix, size);
		connection_size = size;
	}

	const size_t length = ipm_service_receive(&service, next_service, service.epoch, peer,
						  mailbox + MailboxPrefix, size, reply, sizeof(reply));
	if (!length) finish(164);
	if (port == SystemPort && next->awaiting) return;
	memcpy(mailbox, reply, length);
	if (call(Send, port, length)) finish(130);
}

static void connect_successor(ipm_ipc_t *next, uint8_t serial) {
	successor_request(next, AppPort);
	if (!serial) {
		if (next->connected || next->source.config.records[0].serial) finish(165);
		return;
	}

	const ipm_ea01_record_t *record = &next->source.config.records[serial - 1];
	const bool allowed = serial == 3;
	if (record->serial != serial || next->connected != allowed ||
	    record->result.phase != (allowed ? IpmEa01Completed : IpmEa01NotIssued) ||
	    record->result.reason != (allowed ? IpmEa01ReasonNone : IpmEa01ReasonDenied)) finish(165);
}

/* 初代の短い更新要求では、新しい Buffer も権限も指定できない。 */
static void replace_successor(ipm_ipc_t *next, uint64_t epoch, bool expected) {
	const size_t size = ipc_input(AppPort);
	const ipm_ipc_peer_t peer = incoming_peer(AppPort);
	const uint8_t *body = mailbox + MailboxPrefix;
	bool changed = false;
	if (size == 17 + sizeof(buffer)) {
		const ipm_ipc_update_t update = {
			.buffer = local_ref((ipm_ea01_ref_t){6, ipm_read_le64(body)}, epoch),
			.authority = local_ref((ipm_ea01_ref_t){8, ipm_read_le64(body + 8)}, epoch),
			.epoch = epoch, .previous = body[16], .bytes = {body + 17, sizeof(buffer)}};
		if (ipm_service_replace(&service, next_service, system_vm, update) ||
		    ipm_service_replace(&service, first_service, peer, update)) finish(187);
		changed = ipm_service_replace(&service, next_service, peer, update);
	}
	if (changed != expected || next->version != (expected ? 1u : 0u)) finish(166);
	mailbox[0] = (uint8_t)next->version;
	if (call(Send, AppPort, 1)) finish(128);
}

static void deliver_successor(ipm_ipc_t *next) {
	successor_request(next, AppPort);
	successor_request(next, AppPort);
#ifdef IPM_TEST_IPC_READ
	if (next->sent != 1 || next->bytes != 3 || next->pending.serial != 4) finish(182);

	/* 旧受信権限で拒否されても、新しい本文は未配信のまま保持する。 */
	successor_request(next, SystemPort);
	if (next->awaiting || next->received || next->pending.serial != 4) finish(183);
	successor_request(next, SystemPort);
	if (!next->awaiting || next->received || next->transfer.receive_serial != 2) finish(184);
	successor_request(next, SystemPort);
	if (next->awaiting || next->pending.serial || next->received != 1 || next->last_delivery.serial != 4 ||
	    !same_ref(next->last_delivery.target, (ipm_ea01_ref_t){1, 2}) || ipm_ipc_poll(next)) finish(185);
#else
	if (next->sent || next->bytes || next->pending.serial || next->awaiting || next->received) finish(182);
#endif
}

static void exercise_successor(ipm_ipc_t *next, uint64_t epoch) {
	/* 旧台帳、旧送信権限、旧受信先、現世代の順にアプリから受ける。 */
	for (uint8_t serial = 0; serial <= 3; ++serial) connect_successor(next, serial);
	replace_successor(next, epoch, false);
	replace_successor(next, epoch, false);
	replace_successor(next, epoch, true);
	deliver_successor(next);
	if (memcmp(next->policy.storage, "_new_", 5) || memcmp(buffer, "_xyz_", 5)) finish(167);
}

/* 第3世代の登録で、直前と初代のどちらの領域も再利用しない。 */
static void check_service_storage(uint64_t epoch, const ipm_ipc_t *second) {
	static ipm_ipc_t third;
	static struct ipc_side client, server;
	static uint8_t storage[sizeof(buffer)];
	const ipm_ea01_ref_t ref = {20, 3}, send = {8, 3}, receive = {9, 3};
	const ipm_ea01_scope_config_t from = next_endpoint(&client, 3, epoch, 3);
	ipm_ea01_scope_config_t to = next_endpoint(&server, 1, epoch, 3);
	static ipm_ipc_mailbox_t transport_third = {.port = SystemPort, .target = {1, 3}};
	ipm_ipc_policy_t policy = {
		.channel = {5, 3}, .buffer = {6, 3}, .max_length = 3, .messages = 2, .bytes = 6,
		.storage = storage, .capacity = sizeof(storage), .check = next_right,
		.handoff = ipc_mailbox_handoff, .poll = ipc_mailbox_poll, .context = &transport_third};
	if (!ipm_service_register(&service, epoch, ref)) finish(168);

	/* 登録失敗で以前の世代の通番を消してはならない。 */
	const ipm_ipc_t *owners[] = {&channel, second};
	for (size_t i = 0; i < 2; ++i) {
		const ipm_ipc_t *old = owners[i];
		const uint64_t first = old->sender.records[0].serial;
		to.records = old->sender.records;
		if (!first || ipm_service_bind(&service, ref, &third, &policy, &from, &to, send, receive) ||
		    old->sender.records[0].serial != first) finish(174);
		to.records = server.records;
		policy.storage = old->storage + old->capacity - 1;
		if (ipm_service_bind(&service, ref, &third, &policy, &from, &to, send, receive)) finish(170);
		policy.storage = old->receiver.envelopes;
		if (ipm_service_bind(&service, ref, &third, &policy, &from, &to, send, receive)) finish(171);
		policy.storage = (uint8_t *)old->sender.control;
		if (ipm_service_bind(&service, ref, &third, &policy, &from, &to, send, receive)) finish(172);
		policy.storage = storage;
	}

	if (third.bound || service.channel || memcmp(buffer, "_xyz_", 5) ||
	    memcmp(second->storage, "_new_", 5) ||
	    !ipm_service_bind(&service, ref, &third, &policy, &from, &to, send, receive) ||
	    !detached(epoch, next_service) || !detached(epoch, ref) || third.connected || client.records[0].serial ||
	    !ipm_service_unregister(&service, ref)) finish(173);
	static const char separate[] = "IPM: third service generation preserved both earlier ledgers and buffers\n";
	call(Console, (uintptr_t)separate, sizeof(separate) - 1);
}

static bool cleared(const void *region, size_t length) {
	const uint8_t *bytes = region;
	for (size_t i = 0; i < length; ++i) {
		if (bytes[i]) return false;
	}
	return true;
}

/* 旧制御記録を残したまま、初代の通常受付と本文を第4世代に割り当てる。 */
static void reuse_service_storage(uint64_t epoch) {
	static ipm_ipc_t fourth;
	static struct ipc_side client, server;
	static ipm_ipc_mailbox_t fourth_transport = {.port = SystemPort, .target = {1, 4}};
	const ipm_ea01_ref_t ref = {20, 4}, send = {8, 4}, receive = {9, 4};
	ipm_ea01_scope_config_t from = next_endpoint(&client, 3, epoch, 4);
	ipm_ea01_scope_config_t to = next_endpoint(&server, 1, epoch, 4);
	const ipm_ipc_policy_t policy = {
		.channel = {5, 4}, .buffer = {6, 4}, .max_length = 3, .messages = 2, .bytes = 6,
		.storage = buffer, .capacity = sizeof(buffer), .check = next_right,
		.handoff = ipc_mailbox_handoff, .poll = ipc_mailbox_poll, .context = &fourth_transport};
	from.records = app_side.records;
	from.envelopes = app_side.envelopes;
	to.records = system_side.records;
	to.envelopes = system_side.envelopes;
	if (!ipm_service_register(&service, epoch, ref)) finish(176);

	ipc_request(AppPort);
	if (channel.source.retired_through != UINT64_MAX || !channel.storage || ipm_service_bind(&service, ref, &fourth, &policy, &from, &to, send, receive))
		finish(177);
	ipc_request(SystemPort);
	if (channel.target.retired_through != UINT64_MAX - 1 || !channel.storage || ipm_service_bind(&service, ref, &fourth, &policy, &from, &to, send, receive))
		finish(178);

	ipc_request(SystemPort);
	if (channel.storage || !cleared(buffer, sizeof(buffer)) || !cleared(channel.snapshot, sizeof(channel.snapshot)) ||
	    !cleared(from.records, sizeof(app_side.records)) || !cleared(to.records, sizeof(system_side.records)) ||
	    !cleared(from.envelopes, sizeof(app_side.envelopes)) || !cleared(to.envelopes, sizeof(system_side.envelopes)) ||
	    !ipm_service_bind(&service, ref, &fourth, &policy, &from, &to, send, receive)) finish(179);

	/* 旧世代の ACK を再送しても新しい本文は消えない。 */
	buffer[0] = 0x71;
	ipc_request(AppPort);
	if (buffer[0] != 0x71 || !ipm_service_unregister(&service, ref)) finish(180);
}

static ipm_service_rule_t renewal_rule(uint64_t epoch) {
	return (ipm_service_rule_t){
		.epoch = epoch, .previous = first_service, .requester = system_vm, .authority = {22, 1},
		.scope = {21, 1}, .control = {23, 1}, .supervisor = {4, 1}};
}

/* 同じ申請を別の経路から渡しても受付や保存済みの結果に触れない。 */
static void check_renewal_route(ipm_service_renewal_t *renewal, const uint8_t *frame, size_t size) {
	const uint64_t epoch = service.epoch;
	const ipm_ipc_peer_t stale = {{system_vm.vm.id, system_vm.vm.generation + 1}, SystemPort};
	const ipm_ipc_peer_t misplaced = {system_vm.vm, AppPort};
	uint8_t reply[IpmEa01ReplyCapacity];
	if (ipm_service_receive_renewal(renewal, epoch ^ 1, system_vm, frame, size, reply, sizeof(reply)) ||
	    ipm_service_receive_renewal(renewal, epoch, stale, frame, size, reply, sizeof(reply)) ||
	    ipm_service_receive_renewal(renewal, epoch, misplaced, frame, size, reply, sizeof(reply)) ||
	    ipm_service_receive_renewal(renewal, epoch, app_vm, frame, size, reply, sizeof(reply))) finish(194);
}

/* 再登録の申請は旧通信路の受信要求と異なる受付・権限で処理する。 */
static void request_renewal(const ipm_memory_policy_t *memory) {
	static ipm_service_renewal_t renewal;
	const ipm_service_rule_t rule = renewal_rule(service.epoch);
	if (ipm_service_bind_renewal(&renewal, &service, NULL, &rule)) finish(190);
	ipm_service_rule_t other = rule;
	other.requester.port = 0;
	if (ipm_service_bind_renewal(&renewal, &service, memory, &other)) finish(190);
	other = rule;
	other.epoch ^= 1;
	if (ipm_service_bind_renewal(&renewal, &service, memory, &other)) finish(190);
	other = rule;
	other.scope = channel.receiver.scope;
	if (ipm_service_bind_renewal(&renewal, &service, memory, &other)) finish(190);
	other = rule;
	other.authority = channel.receive_authority;
	if (ipm_service_bind_renewal(&renewal, &service, memory, &other) ||
	    !ipm_service_bind_renewal(&renewal, &service, memory, &rule)) finish(190);

	/* 申請と再送の後、受付を停止しても結果の照会と受領確認は許す。 */
	for (unsigned i = 0; i < 8; ++i) {
		if (i == 5 && (renewal.records[3].serial != 4 ||
		    renewal.records[3].result.phase != IpmEa01NotIssued ||
		    !ipm_ea01_disconnect(&renewal.scope))) finish(193);

		const size_t size = ipc_input(SystemPort);
		const ipm_ipc_peer_t peer = incoming_peer(SystemPort);
		const uint8_t *frame = mailbox + MailboxPrefix;
		check_renewal_route(&renewal, frame, size);
		if (i == 2 && (renewal.records[2].serial || renewal.consumed || service.active)) finish(195);
		if (i == 6 && (renewal.scope.retired_through || renewal.records[2].serial != 3)) finish(196);

		uint8_t reply[IpmEa01ReplyCapacity];
		const size_t length = ipm_service_receive_renewal(&renewal, service.epoch, peer, frame, size,
								 reply, sizeof(reply));
		const bool issued = i >= 2;
		if (!length || renewal.consumed != issued || service.active != issued || service.channel ||
		    !same_ref(service.ref, issued ? next_service : first_service)) finish(191);
		memcpy(mailbox, reply, length);
		if (call(Send, SystemPort, length)) finish(192);
	}

	if (renewal.scope.retired_through != 4 || !renewal.control.closed) finish(196);
	for (size_t i = 0; i < renewal.scope.config.count; i++)
		if (renewal.records[i].serial) finish(197);
}

/* 新しい世代の通信先には独立した受付を用意する。実機の端点は再割り当てしない。 */
static void register_successor(uint64_t epoch, const ipm_memory_policy_t *memory) {
	static ipm_ipc_t next;
	static struct ipc_side client, server;
	static uint8_t storage[sizeof(buffer)];
	static ipm_ipc_mailbox_t mailbox_next = {.port = SystemPort, .target = {1, 2}};
	const ipm_ea01_ref_t send = {8, 2}, receive = {9, 2};
	const ipm_ea01_scope_config_t from = next_endpoint(&client, 3, epoch, 2);
	ipm_ea01_scope_config_t to = next_endpoint(&server, 1, epoch, 2);
	const ipm_ipc_policy_t policy = {
		.channel = {5, 2}, .buffer = {6, 2}, .max_length = 3, .messages = 1, .bytes = 3,
		.storage = storage, .capacity = sizeof(storage), .check = next_right,
		.handoff = ipc_mailbox_handoff, .poll = ipc_mailbox_poll, .context = &mailbox_next};

	if (ipm_service_register(&service, epoch, next_service) ||
	    ipm_service_unregister(&service, next_service) ||
	    !ipm_service_unregister(&service, first_service) ||
	    ipm_service_register(&service, epoch, first_service) ||
	    ipm_service_register(&service, epoch, (ipm_ea01_ref_t){20, 3})) finish(160);
	request_renewal(memory);

	to.recipient.generation = 1;
	if (ipm_service_bind(&service, next_service, &next, &policy, &from, &to, send, receive)) finish(161);
	to.recipient.generation = 2;
	if (ipm_service_bind(&service, next_service, &next, &policy, &from, &to, channel.send_authority, receive) ||
	    ipm_service_bind(&service, next_service, &next, &policy, &from, &to, send, channel.receive_authority) ||
	    next.bound || service.channel) finish(162);

	if (!ipm_service_bind(&service, next_service, &next, &policy, &from, &to, send, receive) ||
	    service.channel != &next || next.connected || next.sent || next.version || next.received) finish(163);
	const ipm_ipc_peer_t shared = {{1, 1}, AppPort};
	if (ipm_service_attach(&service, first_service, epoch, app_vm, system_vm) ||
	    ipm_service_attach(&service, next_service, epoch, system_vm, app_vm) ||
	    ipm_service_attach(&service, next_service, epoch, app_vm, shared) ||
	    !ipm_service_attach(&service, next_service, epoch, app_vm, system_vm) ||
	    ipm_service_attach(&service, next_service, epoch, app_vm, system_vm)) finish(188);
	exercise_successor(&next, epoch);
	if (ipm_service_unregister(&service, first_service) || !ipm_service_unregister(&service, next_service) ||
	    !next.closed || !channel.closed || channel.sent != 2 || channel.bytes != 6) finish(163);
	if (!detached(epoch, next_service) || next.sender.peer.vm.id || next.receiver.peer.vm.id ||
	    ipm_service_attach(&service, next_service, epoch, app_vm, system_vm)) finish(189);
	check_service_storage(epoch, &next);
	static const char detached[] = "IPM: service routes checked both VM and port and expired on retirement\n";
	call(Console, (uintptr_t)detached, sizeof(detached) - 1);
	static const char registered[] = "IPM: service registered again without prior endpoint or grants\n";
	call(Console, (uintptr_t)registered, sizeof(registered) - 1);
}
