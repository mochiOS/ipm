/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "recovery.h"

static uint64_t receive_reply(const uint8_t *request, size_t length) {
	memcpy(mailbox, request, length);
	const uint64_t mask = UINT64_C(1) << RecoveryPort;
	const uint64_t ready = call3(SendWait, RecoveryPort, length, mask);
	if ((ready & MailboxPorts) != mask) return 0;

	const uint64_t delivered = ready >> MailboxSizeShift;
	const uint64_t size = delivered ? delivered : call(Receive, RecoveryPort, 0);
	if (request == subscribe && recovery_message(4, size, subscription_closed, sizeof(subscription_closed))) {
#ifdef IPM_TEST_QUIET_RECOVERY
		static const char closed[] = "EA recovery: subscription closed without a fault notice\n";
		call(Console, (uintptr_t)closed, sizeof(closed) - 1);
#endif
		finish(0);
	}
	return size;
}

#ifdef IPM_LOGICAL_NOTICE
#ifdef IPM_TEST_RECEIPT
static void expect_denial(const uint8_t frame[NoticeSize]) {
	const uint64_t size = receive_reply(frame, NoticeSize);
	if (!recovery_message(4, size, receipt_denied, sizeof(receipt_denied))) finish(5);
}

static void request_repair(const uint8_t digest[32]) {
	uint8_t frame[NoticeSize];
	notice_frame(frame, TestRepair, digest);
#ifdef IPM_TEST_REMOTE_REPAIR
	frame[NoticePrefix] ^= 1;
	expect_denial(frame);
	frame[NoticePrefix] ^= 1;

	const uint64_t size = receive_reply(frame, sizeof(frame));
	uint8_t expected[NoticeSize];
	notice_frame(expected, TestRepaired, digest);
	if (!recovery_message(4, size, expected, sizeof(expected))) finish(6);

	expect_denial(frame);
	static const char message[] = "EA recovery: repair once; mismatch and duplicate denied\n";
#else
	expect_denial(frame);
	static const char message[] = "EA recovery: notification grants no repair\n";
#endif
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
#endif

static void acknowledge_stop(void) {
	const uint64_t size = receive_reply(subscribe, sizeof(subscribe));
	if (size != NoticeSize) finish(2);

	uint8_t digest[32], frame[NoticeSize];
	memcpy(digest, mailbox + MailboxPrefix + NoticePrefix, sizeof(digest));
	notice_frame(frame, LogicalNotice, digest);
	if (!recovery_message(4, size, frame, sizeof(frame))) finish(2);

	/* 受領確認だけを返す。変更内容や再開対象は指定できない。 */
	notice_frame(frame, LogicalReceipt, digest);
#ifdef IPM_TEST_RECEIPT
	/* 別の停止記録への応答で、正しい通知が消費されないことを検査する。 */
	frame[NoticeSize - 1] ^= 1;
	expect_denial(frame);
	static const char rejected[] = "EA recovery: mismatched receipt rejected\n";
	call(Console, (uintptr_t)rejected, sizeof(rejected) - 1);
	frame[NoticeSize - 1] ^= 1;
#endif

	const uint64_t confirmed = receive_reply(frame, sizeof(frame));
	notice_frame(frame, LogicalConfirmed, digest);
	if (!recovery_message(4, confirmed, frame, sizeof(frame))) finish(3);

#ifdef IPM_TEST_RECEIPT
	request_repair(digest);
#endif
	static const char message[] = "EA recovery: logical stop acknowledged\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
#else
static uint64_t exchange(const uint8_t *request, size_t length, uint8_t expected) {
	return recovery_identifier(4, receive_reply(request, length), expected);
}
#endif

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->magic != UINT64_C(0x00004d4f44554e4d) || info->version != 14 ||
	    info->size < sizeof(*info) || info->role != 3 || info->domain != RecoveryDomain ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);

#ifdef IPM_LOGICAL_NOTICE
	acknowledge_stop();
#else
	/* 通知までは休止する。通知だけで旧計画を再送しない。 */
	const uint64_t epoch = exchange(subscribe, sizeof(subscribe), RecoveryNotice);
	if (!epoch) finish(2);

	uint8_t request[RecoverySize];
#ifdef IPM_TEST_PRIOR_RECOVERY
	const uint64_t prior = IPM_TEST_PRIOR_RECOVERY;
	if (!prior || prior == epoch) finish(4);
	recovery_frame(request, RecoveryRequest, prior);
	/* 旧申請を繰り返しても、現在の通知を消費せず同じ拒否を返す。 */
	for (unsigned i = 0; i < 8; i++) {
		if (exchange(request, sizeof(request), RecoveryStale) != prior) finish(5);
	}
	static const char message[] = "EA recovery: prior boot request rejected\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
#endif

	recovery_frame(request, RecoveryRequest, epoch);
	if (exchange(request, sizeof(request), RecoveryReceived) != epoch) finish(3);
#endif
	finish(0);
}
