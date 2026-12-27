/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TRACKED_FRAME_H
#define IPM_TRACKED_FRAME_H

#include "cbor.h"
#include "eap1_status.h"
#include "platform.h"

enum { ReceiptWithdrawn = 2 };

/* 期限は本文の外に付ける。旧 mBoot が拒否しても無期限の送信には戻さない。 */
static inline uint64_t send_tracked_frame(unsigned port, const ipm_eap1_deadline_t *deadline,
					  ipm_cbor_span_t frame, uint64_t epoch) {
	if (!frame.data || !frame.len || frame.len > MailboxLimit || !epoch) return InvalidArgument;
	if (!deadline) {
		memcpy(mailbox, frame.data, frame.len);
		return call3(TrackedSend, port, frame.len, epoch);
	}

	const ipm_eap1_deadline_t window = *deadline;
	const uint64_t header[] = {window.clock_epoch, window.not_before, window.expires_at};
	_Static_assert(sizeof(header) + MailboxLimit <= sizeof(mailbox), "deadline and frame");
	memcpy(mailbox, header, sizeof(header));
	memcpy(mailbox + sizeof(header), frame.data, frame.len);
	return call3(TimedSend, port, sizeof(header) + frame.len, epoch);
}

#endif
