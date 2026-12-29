/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/ipc_mailbox.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "../src/service.h"

enum { AppPort = 12, SystemPort = 11 };

/* 旧端点を指定した二件は拒否の記録を残す。旧受付と旧権限は枠を消費しない。 */
#ifdef IPM_TEST_IPC_PRIOR
enum { IpcRecords = 6 };
#else
enum { IpcRecords = 4 };
#endif

struct ipc_side {
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[IpcRecords];
	uint8_t envelopes[IpcRecords * MailboxLimit];
};

static ipm_ipc_t channel;
static struct ipc_side app_side, system_side;
static uint8_t buffer[5];

static ipm_ea01_scope_config_t endpoint(struct ipc_side *side, uint64_t domain, uint64_t epoch) {
	const ipm_ea01_ref_t owner = {domain, 1};
	side->control = (ipm_ea01_control_record_t){
		.target = {5, 1}, .id = {14 + domain, 1}, .stopper = owner, .observer = owner};
	return (ipm_ea01_scope_config_t){
		.scope = {10 + domain, 1}, .owner = owner, .recipient = owner, .reference_epoch = epoch,
		.records = side->records, .count = IpcRecords, .envelopes = side->envelopes,
		.envelope_capacity = sizeof(side->envelopes),
		.controls = {.records = &side->control, .count = 1}};
}

static bool ipc_right(void *context, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		      ipm_ea01_ref_t object, uint64_t offset, uint64_t length) {
	(void)context;
	if (holder.generation != 1 || authority.generation != 1 || object.generation != 1) return false;
	if (right == IpmIpcReceive) return holder.id == 1 && authority.id == 9 && object.id == 5;
	if (holder.id != 3 || authority.id != 8) return false;
	if (right == IpmIpcLink) return object.id == 3 || object.id == 1;
	if (right == IpmIpcWrite) return object.id == 6 && !offset && length == sizeof(buffer);
	if (right == IpmIpcRead) return object.id == 6 && offset == 1 && length == 3;
	return (right == IpmIpcSend || right == IpmIpcUnlink) && object.id == 5;
}

static void check_message(const ipm_ipc_message_t *message) {
	if (message->serial != 2 || message->version != 1 || message->length != 3 ||
	    message->target.id != 1 || memcmp(buffer, "_xyz_", 5)) finish(121);
}

#ifdef IPM_TEST_IPC_ASYNC
static ipm_ipc_mailbox_t transport = {.port = SystemPort, .target = {1, 1}};

static void handoff_system(void *context, const ipm_ipc_transfer_t *transfer, const uint8_t *data) {
	check_message(&transfer->message);
	ipc_mailbox_handoff(context, transfer, data);
	if (transport.ticket != 1) finish(122);
}

/* 時限付き送信を認めない端点では本文をキューに入れず、拒否を一度だけ回収する。 */
static void check_timed_refusal(uint64_t epoch) {
	const ipm_ipc_transfer_t probe = {
		.epoch = epoch, .deadline = {1, 1, 2}, .message = {.target = {1, 1}, .length = 1}};
	const uint8_t byte = 0;
	ipm_ipc_transfer_t receipt;
	ipc_mailbox_timed(&transport, &probe, &byte);
	if (transport.ticket != InvalidArgument ||
	    ipc_mailbox_poll(&transport, false, &receipt) != IpmIpcWithdrawn ||
	    receipt.epoch != epoch || receipt.deadline.expires_at != 2 ||
	    ipc_mailbox_poll(&transport, false, &receipt) != IpmIpcUnknown) finish(148);
}
#else
static void copy_to_system(void *context, const ipm_ipc_message_t *message, const uint8_t *data) {
	(void)context;
	const uint64_t epoch = channel.target.config.reference_epoch;
	check_message(message);
	const ipm_cbor_span_t frame = {data, message->length};
	const uint64_t ticket = send_tracked_frame(SystemPort, NULL, frame, epoch);
	if (ticket != 1) finish(122);
	for (unsigned i = 0; i < 4096; i++) {
		const uint64_t receipt = call3(TakeReceipt, SystemPort, ticket, epoch);
		if (receipt == 1) return;
		if (receipt) finish(123);
		call(Yield, 0, 0);
	}
	finish(124);
}
#endif

static size_t ipc_input(unsigned port) {
	const uint64_t bit = UINT64_C(1) << port;
	if (call(WaitMailbox, bit, 0) != bit) finish(125);
	const uint64_t size = call(Receive, port, 0);
	if (!size || size > MailboxLimit || ipm_read_le64(mailbox + 8) != 1 ||
	    ipm_read_le64(mailbox) != (port == AppPort ? 3u : 1u)) finish(126);
	return size;
}

/* Buffer の登録用データと EA01 の要求は別の転送。更新はアプリ専用端点からだけ受ける。 */
static void replace_buffer(bool expected) {
	if (ipc_input(AppPort) != 9 + sizeof(buffer)) finish(127);
	const ipm_ea01_ref_t peer = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)};
	const ipm_ea01_source_t source = {peer, peer};
	const ipm_ipc_update_t update = {
		.buffer = {6, 1}, .authority = {8, 1}, .epoch = ipm_read_le64(mailbox + MailboxPrefix),
		.previous = mailbox[MailboxPrefix + 8], .bytes = {mailbox + MailboxPrefix + 9, sizeof(buffer)}};
	const bool changed = ipm_ipc_replace(&channel, source, update);
	if (changed != expected) finish(149);
	mailbox[0] = changed ? (uint8_t)channel.version : 0;
	if (call(Send, AppPort, 1)) finish(128);
}

static size_t dispatch_ipc(unsigned port, size_t size, uint8_t *reply, size_t capacity) {
	const ipm_ea01_ref_t peer = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)};
	const ipm_ea01_source_t source = {peer, peer};
	ipm_ea01_scope_t *scope = port == AppPort ? &channel.source : &channel.target;
	return ipm_ipc_receive(&channel, scope, source, mailbox + MailboxPrefix, size, reply, capacity);
}

#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
/* 受領票は回収せず、確定した拒否と未確定の受信をまとめて ACK する。 */
static void check_pending_ack(void) {
	const size_t size = ipc_input(SystemPort);
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const size_t length = dispatch_ipc(SystemPort, size, reply, sizeof(reply));
	if (!length || channel.target.retired_through || !transport.ticket || !channel.awaiting ||
	    system_side.records[0].serial != 3 || system_side.records[0].result.phase != IpmEa01NotIssued ||
	    system_side.records[1].serial != 1 || system_side.records[1].result.phase != IpmEa01IssuedUnknown)
		finish(138);
	memcpy(mailbox, reply, length);
	if (call(Send, SystemPort, length)) finish(130);
}
#endif

static void ipc_request(unsigned port) {
	const size_t size = ipc_input(port);
#ifdef IPM_TEST_IPC_ASYNC
	if (port == SystemPort && channel.awaiting) {
		if (channel.pending.serial != 3 || channel.received || !ipm_ipc_poll(&channel) ||
		    channel.received != 1 || transport.ticket || ipm_ipc_poll(&channel)) finish(137);
		static const char message[] = "IPM: second send accepted before first receipt settled\n";
		call(Console, (uintptr_t)message, sizeof(message) - 1);
	}
#endif
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const size_t length = dispatch_ipc(port, size, reply, sizeof(reply));
	if (!length) finish(129);
#ifdef IPM_TEST_IPC_ASYNC
	/* 本文が返信枠を使う。再照会で確定済みの結果だけを返す。 */
	if (port == SystemPort && channel.awaiting) {
#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
		const size_t index = 1;
#else
		const size_t index = 0;
#endif
		if (!transport.ticket || channel.delivery_record != &system_side.records[index] ||
		    channel.delivery_record->result.phase != IpmEa01IssuedUnknown) finish(138);
		return;
	}
#endif
	memcpy(mailbox, reply, length);
	if (call(Send, port, length)) finish(130);
}

#ifdef IPM_TEST_IPC_RETIRE
/* 通常の直接転送を使わず、終了時に未読のまま残る一件を用意する。 */
static void queue_unread_reply(ipm_ea01_ref_t sender, uint8_t marker) {
	if (sender.id != 3 || sender.generation != 1 || marker != 0x71 || !channel.closed) finish(154);
	mailbox[0] = 0x72;
	if (call(Send, AppPort, 1)) finish(155);
}
#endif

#ifdef IPM_TEST_IPC_GENERATION
#include "service_fixture.h"

/* 停止済みの通信路でも、結果を読めるのは登録した制御主体だけ。 */
static void check_control_generation(uint64_t epoch, bool stop) {
	ipm_ea01_control_record_t *control = &system_side.control;
	ipm_ea01_ref_t *principal = stop ? &control->stopper : &control->observer;
	uint8_t frame[IpmFrameHeaderSize + 12], reply[IpmEa01ReferenceReplyCapacity];
	size_t end = IpmFrameHeaderSize;
	frame[end++] = 0x81;
	frame[end++] = 0x82;
	frame[end++] = stop ? 5 : 15;
	end += ipm_write_cbor_uint(frame + end, epoch);
	ipm_write_frame_header(frame, '0', stop ? IpmEa01ControlStop : IpmEa01ControlStatus,
			       (uint32_t)(end - IpmFrameHeaderSize), stop ? 1 : 2);

	const ipm_ea01_ref_t peer = channel.target.config.recipient;
	++principal->generation;
	if (ipm_ipc_receive(&channel, &channel.target, (ipm_ea01_source_t){*principal, peer},
			    frame, end, reply, sizeof(reply))) finish(158);
	--principal->generation;

	const size_t length = ipm_ipc_receive(&channel, &channel.target, (ipm_ea01_source_t){*principal, peer},
					     frame, end, reply, sizeof(reply));
	if (length != end + 4 || reply[IpmFrameHeaderSize + 2] != 2 ||
	    reply[length - 1] != IpmEa01ControlStopped) finish(159);
}

static void retire_recipient(bool delivered) {
	/* 次世代にも同じ番号の要求がある。受領結果を旧台帳の一件だけに反映する。 */
	static struct ipc_side successor;
	const ipm_ea01_scope_config_t original = channel.target.config;
	successor.records[0] = system_side.records[0];
	channel.target.config.recipient.generation++;
	channel.target.config.records = successor.records;
	channel.target.config.envelopes = successor.envelopes;
	if (!ipm_ipc_poll(&channel) || !channel.closed || channel.pending.serial || transport.ticket ||
	    channel.awaiting || !ipm_ipc_stop(&channel) || ipm_ipc_poll(&channel)) finish(150);

	const ipm_ea01_result_t result = system_side.records[0].result;
	if (result.phase != IpmEa01Completed || result.outcome != (delivered ? IpmEa01OutcomeSuccess : IpmEa01OutcomeFailure) ||
	    result.reason != (delivered ? IpmEa01ReasonNone : IpmEa01ReasonDenied) ||
	    successor.records[0].result.phase != IpmEa01IssuedUnknown)
		finish(157);
	for (size_t i = 0; i < sizeof(channel.snapshot); ++i)
		if (channel.snapshot[i]) finish(151);

	/* 旧 System の再照会にだけ元の受付を使用する。 */
	channel.target.config = original;
	check_control_generation(original.reference_epoch, true);
	check_control_generation(original.reference_epoch, false);
	static const char checked[] = "IPM: only original stop and status principals confirmed retirement\n";
	call(Console, (uintptr_t)checked, sizeof(checked) - 1);
}
#endif

static void exercise_ipc(uint64_t epoch, const ipm_memory_policy_t *memory) {
#ifndef IPM_TEST_IPC_GENERATION
	(void)memory;
#endif
	const ipm_ea01_scope_config_t app = endpoint(&app_side, 3, epoch);
	const ipm_ea01_scope_config_t system = endpoint(&system_side, 1, epoch);
	const ipm_ipc_policy_t policy = {
		.channel = {5, 1}, .buffer = {6, 1}, .max_length = 3, .messages = 2, .bytes = 6,
		.storage = buffer, .capacity = sizeof(buffer), .check = ipc_right,
#ifdef IPM_TEST_IPC_ASYNC
		.handoff = handoff_system, .poll = ipc_mailbox_poll, .context = &transport,
#else
		.deliver = copy_to_system,
#endif
	};
#ifdef IPM_TEST_IPC_GENERATION
	if (!ipm_service_register(&service, epoch, first_service) ||
	    !ipm_service_bind(&service, first_service, &channel, &policy, &app, &system,
			      (ipm_ea01_ref_t){8, 1}, (ipm_ea01_ref_t){9, 1})) finish(120);
#else
	if (!ipm_ipc_bind(&channel, &policy, &app, &system)) finish(120);
#endif
#ifdef IPM_TEST_IPC_ASYNC
	check_timed_refusal(epoch);
#endif

#ifdef IPM_TEST_IPC_PRIOR
	for (unsigned i = 0; i < 4; i++) {
		ipc_request(AppPort);
		if (channel.connected || channel.sent || channel.version || channel.pending.serial) finish(152);
	}
#endif
	ipc_request(AppPort);
	ipc_request(AppPort);
	if (!channel.connected || channel.closed || channel.sent) finish(155);
#ifdef IPM_TEST_IPC_PRIOR
	replace_buffer(false);
#elif defined(IPM_TEST_IPC_RETIRE)
	char line[] = "IPM: IPC buffer epoch 0000000000000000\n";
	for (unsigned i = 0; i < 16; i++) line[sizeof(line) - 3 - i] = "0123456789abcdef"[(epoch >> (4 * i)) & 15];
	call(Console, (uintptr_t)line, sizeof(line) - 1);
#endif
	replace_buffer(true);
	ipc_request(AppPort);
	replace_buffer(true);
	replace_buffer(false);
	ipc_request(AppPort);
#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
	ipc_request(SystemPort);
#endif
	ipc_request(SystemPort);
#ifdef IPM_TEST_IPC_STOP
	ipc_request(AppPort);
	if (!channel.awaiting || !transport.ticket || channel.pending.serial != 3) finish(139);
#ifdef IPM_TEST_IPC_GENERATION
	retire_recipient(false);
	static const char retired[] = "IPM: recipient generation retired both unread messages\n";
	call(Console, (uintptr_t)retired, sizeof(retired) - 1);
	ipc_request(AppPort);
#else
	ipc_request(AppPort);
	if (!channel.closed || transport.ticket || channel.receipt != IpmIpcWithdrawn ||
	    !channel.awaiting) finish(140);
	ipc_request(AppPort);
	if (!channel.awaiting) finish(140);
	ipc_request(AppPort);
	if (channel.awaiting || ipm_ipc_poll(&channel)) finish(140);
#endif

	/* 取消を確定してから同期用の一件を取り出し、System の受信を解禁する。 */
	if (ipc_input(SystemPort) != 1 || mailbox[MailboxPrefix]) finish(141);
	ipc_request(SystemPort);
	ipc_request(SystemPort);
	if (channel.pending.serial || channel.sent != 2 || channel.bytes != 6 ||
	    channel.received || channel.last_delivery.serial) finish(142);
	static const char message[] = "IPM: two sends charged, tracked delivery withdrawn before receive\n";
#else
#ifdef IPM_TEST_IPC_READ
	ipc_request(AppPort);
#ifndef IPM_TEST_IPC_GENERATION
	check_pending_ack();
#endif

	/* System は本文を照合してから再照会する。要求を取り出さずに到着だけを待つ。 */
	const uint64_t bit = UINT64_C(1) << SystemPort;
	if (call(WaitMailbox, bit, 0) != bit || !channel.awaiting || !transport.ticket ||
	    channel.pending.serial != 3 || channel.received) finish(146);

#ifdef IPM_TEST_IPC_GENERATION
	retire_recipient(true);
	ipc_request(AppPort);
	static const char confirmed[] = "IPM: recipient retirement retained the original delivery\n";
#else
	ipc_request(AppPort);
	if (!channel.closed || transport.ticket || channel.receipt != IpmIpcDelivered ||
	    !channel.awaiting) finish(147);
	ipc_request(AppPort);
	if (!channel.awaiting) finish(147);
	ipc_request(AppPort);
	if (channel.awaiting || ipm_ipc_poll(&channel)) finish(147);
	static const char confirmed[] = "IPM: disconnect retained delivery before receipt settlement\n";
#endif
	call(Console, (uintptr_t)confirmed, sizeof(confirmed) - 1);
	ipc_request(SystemPort);
#elif defined(IPM_TEST_IPC_ASYNC)
	ipc_request(AppPort);
	ipc_request(SystemPort);
#else
	ipc_request(SystemPort);
	ipc_request(AppPort);
#endif

	/* 二件目は受信前に切断する。消費は戻さず、先の受領記録も保持する。 */
#ifndef IPM_TEST_IPC_READ
	ipc_request(AppPort);
#endif
	ipc_request(SystemPort);
#if defined(IPM_TEST_IPC_READ) && !defined(IPM_TEST_IPC_GENERATION)
	ipc_request(SystemPort);
	ipc_request(SystemPort);
	if (channel.target.retired_through != 3) finish(138);
	for (size_t i = 0; i < IpcRecords; i++)
		if (system_side.records[i].serial) finish(138);
#endif
	if (!channel.closed || channel.pending.serial || channel.sent != 2 || channel.bytes != 6 ||
	    channel.received != 1 || channel.last_delivery.serial != 2) finish(131);
	static const char message[] = "IPM: two sends charged, one receipt, unread unit cancelled\n";
#endif
#ifdef IPM_TEST_IPC_GENERATION
	register_successor(epoch, memory);
	reuse_service_storage(epoch);
	check_control_generation(epoch, false);
	static const char reclaimed[] = "IPM: final ACKs released cleared storage and retained stop evidence\n";
	call(Console, (uintptr_t)reclaimed, sizeof(reclaimed) - 1);
#endif
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
