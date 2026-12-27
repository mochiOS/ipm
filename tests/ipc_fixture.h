/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/ipc.h"

enum { AppPort = 12, SystemPort = 11 };

struct ipc_side {
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[4];
	uint8_t envelopes[4 * MailboxLimit];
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
		.records = side->records, .count = 4, .envelopes = side->envelopes,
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
	if (right == IpmIpcRead) return object.id == 6 && offset == 1 && length == 3;
	return (right == IpmIpcSend || right == IpmIpcUnlink) && object.id == 5;
}

/* 試験中は一件だけを転送し、受信ページへの複製を mBoot の受領票で確認する。 */
static uint64_t queue_system(const ipm_ipc_message_t *message, const uint8_t *data) {
	if (message->serial != 2 || message->version != 1 || message->length != 3 ||
	    message->target.id != 1 || memcmp(buffer, "_xyz_", 5)) finish(121);

	const uint64_t epoch = channel.target.config.reference_epoch;
	memcpy(mailbox, data, message->length);
	const uint64_t ticket = call3(TrackedSend, SystemPort, message->length, epoch);
	if (ticket != 1) finish(122);
	return ticket;
}

#ifdef IPM_TEST_IPC_ASYNC
static ipm_ipc_transfer_t queued;
static uint64_t pending_ticket;

static void handoff_system(void *context, const ipm_ipc_transfer_t *transfer, const uint8_t *data) {
	(void)context;
	if (pending_ticket) finish(123);
	queued = *transfer;
	pending_ticket = queue_system(&transfer->message, data);
}

static ipm_ipc_receipt_t poll_system(void *context, bool cancel, ipm_ipc_transfer_t *receipt) {
	(void)context;
	if (!pending_ticket) return IpmIpcUnknown;
	const uint64_t command = cancel ? CancelDelivery : TakeReceipt;
	const uint64_t result = call3(command, SystemPort, pending_ticket, queued.epoch);
	if (result != 1 && !(cancel && result == 0)) return IpmIpcUnknown;
	*receipt = queued;
	pending_ticket = 0;
	return result == 1 ? IpmIpcDelivered : IpmIpcWithdrawn;
}
#else
static void copy_to_system(void *context, const ipm_ipc_message_t *message, const uint8_t *data) {
	(void)context;
	const uint64_t epoch = channel.target.config.reference_epoch;
	const uint64_t ticket = queue_system(message, data);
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
static void replace_buffer(void) {
	if (ipc_input(AppPort) != sizeof(buffer)) finish(127);
	memcpy(buffer, mailbox + MailboxPrefix, sizeof(buffer));
	channel.version++;
	mailbox[0] = (uint8_t)channel.version;
	if (call(Send, AppPort, 1)) finish(128);
}

static void ipc_request(unsigned port) {
	const size_t size = ipc_input(port);
	const ipm_ea01_ref_t peer = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)};
	const ipm_ea01_source_t source = {peer, peer};
	ipm_ea01_scope_t *scope = port == AppPort ? &channel.source : &channel.target;
#ifdef IPM_TEST_IPC_ASYNC
	if (port == SystemPort && channel.awaiting) {
		if (channel.pending.serial != 3 || channel.received || !ipm_ipc_poll(&channel) ||
		    channel.received != 1 || pending_ticket || ipm_ipc_poll(&channel)) finish(137);
		static const char message[] = "IPM: second send accepted before first receipt settled\n";
		call(Console, (uintptr_t)message, sizeof(message) - 1);
	}
#endif
	uint8_t reply[IpmEa01ReplyCapacity];
	const size_t length = ipm_ea01_receive(scope, source, mailbox + MailboxPrefix, size, reply, sizeof(reply));
	if (!length) finish(129);
#ifdef IPM_TEST_IPC_ASYNC
	/* 本文が返信枠を使う。再照会で確定済みの結果だけを返す。 */
	if (port == SystemPort && channel.awaiting) {
		if (!pending_ticket || system_side.records[0].result.phase != IpmEa01IssuedUnknown) finish(138);
		return;
	}
#endif
	memcpy(mailbox, reply, length);
	if (call(Send, port, length)) finish(130);
}

static void exercise_ipc(uint64_t epoch) {
	const ipm_ea01_scope_config_t app = endpoint(&app_side, 3, epoch);
	const ipm_ea01_scope_config_t system = endpoint(&system_side, 1, epoch);
	const ipm_ipc_policy_t policy = {
		.channel = {5, 1}, .buffer = {6, 1}, .max_length = 3, .messages = 2, .bytes = 6,
		.check = ipc_right,
#ifdef IPM_TEST_IPC_ASYNC
		.handoff = handoff_system, .poll = poll_system,
#else
		.deliver = copy_to_system,
#endif
	};
	if (!ipm_ipc_bind(&channel, &policy, &app, &system)) finish(120);
	channel.input = (ipm_cbor_span_t){buffer, sizeof(buffer)};

	ipc_request(AppPort);
	replace_buffer();
	ipc_request(AppPort);
	replace_buffer();
	ipc_request(AppPort);
	ipc_request(SystemPort);
#ifdef IPM_TEST_IPC_STOP
	ipc_request(AppPort);
	if (!channel.awaiting || !pending_ticket || channel.pending.serial != 3) finish(139);
	ipc_request(AppPort);
	if (!channel.closed || pending_ticket || channel.receipt != IpmIpcWithdrawn ||
	    !ipm_ipc_poll(&channel) || channel.awaiting || ipm_ipc_poll(&channel)) finish(140);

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

	/* System は本文を照合してから再照会する。要求を取り出さずに到着だけを待つ。 */
	const uint64_t bit = UINT64_C(1) << SystemPort;
	if (call(WaitMailbox, bit, 0) != bit || !channel.awaiting || !pending_ticket ||
	    channel.pending.serial != 3 || channel.received) finish(146);

	ipc_request(AppPort);
	if (!channel.closed || pending_ticket || channel.receipt != IpmIpcDelivered ||
	    !ipm_ipc_poll(&channel) || channel.awaiting || ipm_ipc_poll(&channel)) finish(147);
	static const char confirmed[] = "IPM: disconnect retained delivery before receipt settlement\n";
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
	if (!channel.closed || channel.pending.serial || channel.sent != 2 || channel.bytes != 6 ||
	    channel.received != 1 || channel.last_delivery.serial != 2) finish(131);
	static const char message[] = "IPM: two sends charged, one receipt, unread unit cancelled\n";
#endif
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
