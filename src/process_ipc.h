/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_IPC_H
#define IPM_PROCESS_IPC_H

#include "ipc_mailbox.h"

enum {
	ChildPort = 12, ParentPort = 11, ChildChannel = 21, ChildBuffer = 22,
	ChildSend = 23, ParentReceive = 24, ChildCapacity = 16,
	ParentSharePort = 31, ChildSharePort = 32
};

struct process_endpoint {
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t record;
	uint8_t envelope[MailboxLimit];
};

static ipm_ipc_t process_ipc;
static ipm_ipc_mailbox_t process_transport = {.port = ParentPort, .target = {1, 1}};

static ipm_ea01_scope_config_t process_endpoint(struct process_endpoint *side,
					       uint64_t epoch, unsigned port) {
	const bool child = port == ChildPort || port == ChildSharePort;
	const ipm_ea01_ref_t owner = {child ? ApplicationPrincipal : 1, 1};
	side->control = (ipm_ea01_control_record_t){
		.target = {ChildChannel, 1}, .id = {child ? 25 : 26, 1}, .stopper = {4, 1}, .observer = owner};
	return (ipm_ea01_scope_config_t){
		.scope = {port, 1}, .owner = owner, .recipient = {child ? ApplicationDomain : 1, 1},
		.reference_epoch = epoch, .records = &side->record, .count = 1,
		.envelopes = side->envelope, .envelope_capacity = sizeof(side->envelope),
		.controls = {.records = &side->control, .count = 1}};
}

/* 子の主体と端点は別々に照合する。親には本文を送る権限を与えない。 */
static bool process_right(void *context, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority,
			  uint32_t right, ipm_ea01_ref_t object, uint64_t offset, uint64_t length) {
	(void)context;
	if (holder.generation != 1 || authority.generation != 1 || object.generation != 1) return false;
	if (right == IpmIpcReceive)
		return holder.id == 1 && authority.id == ParentReceive && object.id == ChildChannel;
	if (holder.id != ApplicationPrincipal || authority.id != ChildSend) return false;
	if (right == IpmIpcLink) return object.id == ApplicationDomain || object.id == 1;
	if (right == IpmIpcWrite) return object.id == ChildBuffer && !offset && length == ChildCapacity;
	if (right == IpmIpcRead)
		return object.id == ChildBuffer && offset < ChildCapacity && length <= ChildCapacity - offset;
	return (right == IpmIpcSend || right == IpmIpcUnlink) && object.id == ChildChannel;
}

static bool bind_process_ipc(const struct process_root *root, uint64_t messages, uint64_t bytes) {
	static struct process_endpoint child, parent;
	static uint8_t buffer[ChildCapacity];
	if (!messages || !bytes || messages > 255 || bytes > 255 || root->control_rights != ProcessControl)
		return false;
	const ipm_ea01_scope_config_t from = process_endpoint(&child, root->epoch, ChildPort);
	const ipm_ea01_scope_config_t to = process_endpoint(&parent, root->epoch, ParentPort);
	const ipm_ipc_policy_t policy = {
		.channel = {ChildChannel, 1}, .buffer = {ChildBuffer, 1}, .max_length = sizeof(buffer),
		.messages = messages, .bytes = bytes, .storage = buffer, .capacity = sizeof(buffer),
		.check = process_right, .handoff = ipc_mailbox_handoff,
		.poll = ipc_mailbox_poll, .context = &process_transport};
	if (!ipm_ipc_bind(&process_ipc, &policy, &from, &to)) return false;

	process_ipc.send_authority = (ipm_ea01_ref_t){ChildSend, 1};
	process_ipc.receive_authority = (ipm_ea01_ref_t){ParentReceive, 1};
	const ipm_ipc_peer_t client = {from.recipient, ChildPort};
	const ipm_ipc_peer_t server = {to.recipient, ParentPort};
	return ipm_ipc_attach(&process_ipc, client, server);
}

static void report_cancelled(const ipm_ipc_t *ipc) {
	if (!ipc->closed || ipc->pending.serial || ipc->awaiting || ipc->received || ipc->last_delivery.serial)
		return;
	static const char cancelled[] = "IPM queued application message cancelled\n";
	call(Console, (uintptr_t)cancelled, sizeof(cancelled) - 1);
}

/* 非公開のキューを先に閉じる。論理破棄の可否は通信の失効に影響しない。 */
enum process_ipc_stop { ProcessIpcFailed, ProcessIpcDraining, ProcessIpcStopped };

static enum process_ipc_stop stop_process_ipc(void) {
	ipm_ipc_t *ipc = &process_ipc;
	if (!ipc->bound) return ProcessIpcStopped;
	const bool queued = ipc->pending.serial != 0;
	const uint64_t sent = ipc->sent, bytes = ipc->bytes, received = ipc->received;
	const bool stopped = ipm_ipc_stop(ipc);
	if (ipc->sent != sent || ipc->bytes != bytes) return ProcessIpcFailed;
	if (!stopped) {
		/* 未配信分を撤回し、照合できる受領票だけが残った場合に限り回収を待つ。 */
		if (process_transport.ticket && process_transport.ticket <= INT64_MAX &&
		    ipm_ipc_draining(ipc, &process_transport.queued))
			return ProcessIpcDraining;
		return ProcessIpcFailed;
	}

	if (ipc->received != received) {
		static const char confirmed[] = "IPM application delivery confirmed on stop\n";
		call(Console, (uintptr_t)confirmed, sizeof(confirmed) - 1);
	}
	if (queued && !received) report_cancelled(ipc);
	return ProcessIpcStopped;
}

/* mBoot の停止確認後、親の受付を残して子の送信データを破棄する。 */
static bool release_process_sender(const struct process_root *root) {
	ipm_ipc_t *ipc = &process_ipc;
	if (!ipc->bound) return true;

	const ipm_ipc_peer_t child = {root->template, ChildPort};
	const ipm_ipc_peer_t parent = {root->holder, ParentPort};
	if (process_transport.ticket || !ipm_ipc_release_sender(ipc, root->epoch, child) ||
	    ipm_ipc_resolve(ipc, root->epoch, child) ||
	    ipm_ipc_resolve(ipc, root->epoch, parent) != &ipc->receiver) return false;

	const volatile uint8_t *buffer = ipc->storage;
	const volatile uint8_t *snapshot = ipc->snapshot;
	for (size_t i = 0; i < ipc->capacity; ++i) if (buffer[i]) return false;
	for (size_t i = 0; i < sizeof(ipc->snapshot); ++i) if (snapshot[i]) return false;
	return true;
}

static void serve_process_ipc(const struct process_root *root, unsigned port, ipm_ea01_ref_t peer,
			      const uint8_t *frame, size_t size) {
	ipm_ipc_t *ipc = &process_ipc;
	const ipm_ipc_peer_t origin = {peer, port};
	const ipm_ipc_endpoint_t *side = ipm_ipc_resolve(ipc, root->epoch, origin);
	if (!side) return;

	const bool child = side == &ipc->sender;
	ipm_ea01_scope_t *scope = child ? &ipc->source : &ipc->target;

	/* 閉鎖後も親は結果照会と ACK を行える。新規送受信は閉鎖済みの通信路で拒否する。 */
	const bool settled = !child && ipc->closed && !ipc->awaiting &&
			     (root->phase == ProcessRequested || root->phase == ProcessDestroyed);
	if (!settled && (root->phase != ProcessRunning || root->control.closed)) {
		mailbox[0] = 0;
		call(Send, port, 1);
		return;
	}

	const ipm_ea01_source_t source = {side->owner, side->recipient};
	if (child && size == 12 + ChildCapacity && !memcmp(frame, "BUF1", 4)) {
		const ipm_ipc_update_t update = {.buffer = {ChildBuffer, 1}, .authority = {ChildSend, 1},
			.epoch = root->epoch, .previous = ipm_read_le64(frame + 4),
			.bytes = {frame + 12, ChildCapacity}};
		mailbox[0] = ipm_ipc_replace(ipc, source, update);
		call(Send, port, 1);
		return;
	}

	/* 受信本文は返信ページを占有する。受領票確認後の同一要求には結果だけを返す。 */
	if (!child && ipc->awaiting) ipm_ipc_poll(ipc);
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const bool queued = child && ipc->pending.serial;
	const size_t len = ipm_ipc_receive(ipc, scope, source, frame, size, reply, sizeof(reply));
	if (queued && ipc->closed) report_cancelled(ipc);
	if (!len || (!child && ipc->awaiting)) return;
	memcpy(mailbox, reply, len);
	call(Send, port, len);
}

#endif
