/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_LOGICAL_NOTICE_H
#define IPM_LOGICAL_NOTICE_H

#include "recovery.h"

/* 通知は一回限り。購読と停止のどちらが先でも同じ停止記録を渡す。 */
static struct {
	bool subscribed;
	enum { NoticeEmpty, NoticePending, NoticeSent, NoticeConfirmed } phase;
	uint8_t digest[32];
} logical_notice;

static bool remember_stop(const uint8_t digest[32]) {
	if (logical_notice.phase != NoticeEmpty) return false;
	memcpy(logical_notice.digest, digest, sizeof(logical_notice.digest));
	logical_notice.phase = NoticePending;
	return true;
}

static void deliver_stop(bool active) {
	if (!logical_notice.subscribed || logical_notice.phase >= NoticeSent) return;
	if (logical_notice.phase == NoticePending) {
		notice_frame(mailbox, LogicalNotice, logical_notice.digest);
		if (!call(Send, RecoveryPort, NoticeSize)) logical_notice.phase = NoticeSent;
		return;
	}
	if (active) return;

	memcpy(mailbox, subscription_closed, sizeof(subscription_closed));
	call(Send, RecoveryPort, sizeof(subscription_closed));
	logical_notice.subscribed = false;
}

static void notify_logical_stop(const uint8_t digest[32], uint64_t port, size_t *reply) {
	if (!remember_stop(digest)) return;

	/* 通知がメールボックスを再利用する前に、最後の要求へ応答する。 */
	if (*reply) call(Send, port, *reply);
	*reply = 0;
	deliver_stop(true);
}

static void deny_receipt(void) {
	memcpy(mailbox, receipt_denied, sizeof(receipt_denied));
	call(Send, RecoveryPort, sizeof(receipt_denied));
}

/* 受領と申請のたびに送信元、通知内容、現在の閉鎖を独立に確認する。 */
static bool matches_notice(uint8_t kind, uint64_t size, ipm_effect_store_t *store,
			   ipm_eap1_status_session_t *logical, ipm_logical_stop_t *stop) {
	uint8_t expected[NoticeSize];
	notice_frame(expected, kind, logical_notice.digest);
	if (!recovery_message(RecoveryDomain, size, expected, sizeof(expected)))
		return false;

	uint8_t digest[32];
	return ipm_boot_read_stop(store, stop) && ipm_boot_measure_stop(store, stop, digest) &&
	       !memcmp(digest, logical_notice.digest, sizeof(digest)) && logical_status(store, logical, stop);
}

static void receive_receipt(uint64_t size, bool active, ipm_effect_store_t *store,
			    ipm_eap1_status_session_t *logical) {
	if (!logical_notice.subscribed && recovery_message(RecoveryDomain, size, subscribe, sizeof(subscribe))) {
		logical_notice.subscribed = true;
		deliver_stop(active);
		return;
	}
	if (logical_notice.phase < NoticeSent) return;

	ipm_logical_stop_t stop;
	if (logical_notice.phase != NoticeSent || !matches_notice(LogicalReceipt, size, store, logical, &stop)) {
		deny_receipt();
		return;
	}

	notice_frame(mailbox, LogicalConfirmed, logical_notice.digest);
	if (!call(Send, RecoveryPort, NoticeSize)) logical_notice.phase = NoticeConfirmed;
}

#endif
