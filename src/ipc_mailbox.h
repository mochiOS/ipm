/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_IPC_MAILBOX_H
#define IPM_IPC_MAILBOX_H

#include "ipc.h"
#include "tracked_frame.h"

/* 起動時に接続先を固定した端点ごとに一件だけ保持する。 */
typedef struct ipm_ipc_mailbox {
	unsigned port;
	ipm_ea01_ref_t target;
	ipm_ipc_transfer_t queued;
	uint64_t ticket;
} ipm_ipc_mailbox_t;

static inline void ipc_mailbox_send(ipm_ipc_mailbox_t *box, const ipm_ipc_transfer_t *unit,
				    const uint8_t *data, const ipm_eap1_deadline_t *deadline) {
	if (box->ticket || unit->message.target.id != box->target.id ||
	    unit->message.target.generation != box->target.generation) return;

	box->queued = *unit;
	const ipm_cbor_span_t frame = {data, unit->message.length};
	box->ticket = send_tracked_frame(box->port, deadline, frame, unit->epoch);
}

static inline void ipc_mailbox_handoff(void *context, const ipm_ipc_transfer_t *unit, const uint8_t *data) {
	ipc_mailbox_send(context, unit, data, NULL);
}

static inline void ipc_mailbox_timed(void *context, const ipm_ipc_transfer_t *unit, const uint8_t *data) {
	ipc_mailbox_send(context, unit, data, &unit->deadline);
}

static inline ipm_ipc_receipt_t ipc_mailbox_poll(void *context, bool cancel, ipm_ipc_transfer_t *receipt) {
	ipm_ipc_mailbox_t *box = context;
	if (!box->ticket) return IpmIpcUnknown;

	/* 登録拒否は未配達。応答不明時は同じ本文を再送しない。 */
	ipm_ipc_receipt_t status = IpmIpcWithdrawn;
	if (box->ticket != InvalidArgument) {
		if (box->ticket > INT64_MAX) return IpmIpcUnknown;
		const uint64_t command = cancel ? CancelDelivery : TakeReceipt;
		const uint64_t result = call3(command, box->port, box->ticket, box->queued.epoch);
		const bool expired = !cancel && box->queued.deadline.clock_epoch && result == ReceiptWithdrawn;
		if (result == 1) status = IpmIpcDelivered;
		else if (!expired && !(cancel && result == 0)) return IpmIpcUnknown;
	}
	*receipt = box->queued;
	box->ticket = 0;
	box->queued = (ipm_ipc_transfer_t){0};
	return status;
}

#endif
