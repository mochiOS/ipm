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

/* 試験の第2世代には接続と送信元 Buffer の更新だけを認める。 */
static bool next_right(void *context, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		       ipm_ea01_ref_t object, uint64_t offset, uint64_t length) {
	(void)context;
	if (!same_ref(holder, (ipm_ea01_ref_t){3, 2}) || !same_ref(authority, (ipm_ea01_ref_t){8, 2}) ||
	    object.generation != 2 || offset) return false;
	if (right == IpmIpcLink) return (object.id == 3 || object.id == 1) && length == 1;
	return right == IpmIpcWrite && object.id == 6 && length == sizeof(buffer);
}

static size_t service_ref(uint8_t *out, uint8_t id, uint64_t generation) {
	out[0] = 0x82;
	out[1] = id;
	return 2 + ipm_write_cbor_uint(out + 2, generation);
}

static void connect_successor(ipm_ipc_t *next, uint64_t epoch, uint8_t serial) {
	static const char name[] = "::ea::core::ipc_connect";
	uint8_t frame[128], reply[IpmEa01ReferenceReplyCapacity];
	const uint64_t generation = wire_ref(next->channel, epoch).generation;
	const ipm_ea01_source_t peer = {{3, 2}, {3, 2}};
	size_t end = IpmFrameHeaderSize;
	frame[end++] = 0x8a;
	end += service_ref(frame + end, 13, generation);
	frame[end++] = serial;
	frame[end++] = 0;
	frame[end++] = 0x60 + sizeof(name) - 1;
	memcpy(frame + end, name, sizeof(name) - 1);
	end += sizeof(name) - 1;
	frame[end++] = 1;
	end += service_ref(frame + end, 3, 2);
	end += service_ref(frame + end, 8, serial == 1 ? epoch : generation);
	frame[end++] = 0xf6;
	end += service_ref(frame + end, 3, 2);
	frame[end++] = 0x82;
	end += service_ref(frame + end, 3, generation);
	end += service_ref(frame + end, 1, serial == 2 ? epoch : generation);
	ipm_write_frame_header(frame, '0', IpmEa01Submit, (uint32_t)(end - IpmFrameHeaderSize), serial);

	if (!ipm_ipc_receive(next, &next->source, peer, frame, end, reply, sizeof(reply))) finish(164);
	const ipm_ea01_record_t *record = &next->source.config.records[serial - 1];
	const bool allowed = serial == 3;
	if (record->serial != serial || next->connected != allowed ||
	    record->result.phase != (allowed ? IpmEa01Completed : IpmEa01NotIssued) ||
	    record->result.reason != (allowed ? IpmEa01ReasonNone : IpmEa01ReasonDenied)) finish(165);
}

static void exercise_successor(ipm_ipc_t *next, uint64_t epoch) {
	/* 旧送信権限、旧受信先、両方とも現世代の順に申請する。 */
	for (uint8_t serial = 1; serial <= 3; ++serial) connect_successor(next, epoch, serial);
	const ipm_ea01_source_t peer = {{3, 2}, {3, 2}};
	ipm_ipc_update_t update = {.buffer = {6, 2}, .authority = {8, 1}, .epoch = epoch,
				   .bytes = {(const uint8_t *)"_new_", 5}};
	if (ipm_ipc_replace(next, peer, update) || next->version) finish(166);
	update.authority = next->send_authority;
	if (!ipm_ipc_replace(next, peer, update) || next->version != 1 ||
	    memcmp(next->policy.storage, "_new_", 5) || memcmp(buffer, "_xyz_", 5)) finish(167);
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

/* 新しい世代の通信先には独立した受付を用意する。実機の端点は再割り当てしない。 */
static void register_successor(uint64_t epoch) {
	static ipm_ipc_t next;
	static struct ipc_side client, server;
	static uint8_t storage[sizeof(buffer)];
	static ipm_ipc_mailbox_t mailbox_next = {.port = SystemPort, .target = {1, 2}};
	const ipm_ea01_ref_t send = {8, 2}, receive = {9, 2};
	const ipm_ea01_scope_config_t from = next_endpoint(&client, 3, epoch, 2);
	ipm_ea01_scope_config_t to = next_endpoint(&server, 1, epoch, 2);
	const ipm_ipc_policy_t policy = {
		.channel = {5, 2}, .buffer = {6, 2}, .max_length = 3, .messages = 2, .bytes = 6,
		.storage = storage, .capacity = sizeof(storage), .check = next_right,
		.handoff = ipc_mailbox_handoff, .poll = ipc_mailbox_poll, .context = &mailbox_next};

	if (ipm_service_register(&service, epoch, next_service) ||
	    ipm_service_unregister(&service, next_service) ||
	    !ipm_service_unregister(&service, first_service) ||
	    ipm_service_register(&service, epoch, first_service) ||
	    ipm_service_register(&service, epoch, (ipm_ea01_ref_t){20, 3}) ||
	    !ipm_service_register(&service, epoch, next_service) || service.channel) finish(160);

	to.recipient.generation = 1;
	if (ipm_service_bind(&service, next_service, &next, &policy, &from, &to, send, receive)) finish(161);
	to.recipient.generation = 2;
	if (ipm_service_bind(&service, next_service, &next, &policy, &from, &to, channel.send_authority, receive) ||
	    ipm_service_bind(&service, next_service, &next, &policy, &from, &to, send, channel.receive_authority) ||
	    next.bound || service.channel) finish(162);

	if (!ipm_service_bind(&service, next_service, &next, &policy, &from, &to, send, receive) ||
	    service.channel != &next || next.connected || next.sent || next.version || next.received) finish(163);
	exercise_successor(&next, epoch);
	if (ipm_service_unregister(&service, first_service) || !ipm_service_unregister(&service, next_service) ||
	    !next.closed || !channel.closed || channel.sent != 2 || channel.bytes != 6) finish(163);
	check_service_storage(epoch, &next);
	static const char registered[] = "IPM: service registered again without prior endpoint or grants\n";
	call(Console, (uintptr_t)registered, sizeof(registered) - 1);
}
