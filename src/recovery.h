/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_RECOVERY_H
#define IPM_RECOVERY_H

#include "ipm_endian.h"
#include "platform.h"

enum { RecoveryCheck = 0x45410116, RecoverySeal = 0x45410117, RecoveryDomain = 6 };

/* 購読は通知の宛先を確認するだけで、復旧の申請権限を与えない。 */
static const uint8_t subscribe[] = {0x81, 0};
static const uint8_t subscription_closed[] = {0x81, 5};
static int recovery_message(uint64_t sender, uint64_t size, const uint8_t *expected, size_t length) {
	return size == length && ipm_read_le64(mailbox) == sender &&
	       ipm_read_le64(mailbox + 8) == 1 && !memcmp(mailbox + MailboxPrefix, expected, length);
}

#ifdef IPM_LOGICAL_NOTICE
/* [種別, 停止記録の SHA-256]。記録には起動識別子、対象、世代、両 ACK を含む。 */
enum { RecoveryPort = 19, NoticePrefix = 4, NoticeSize = NoticePrefix + 32 };
enum { LogicalNotice = 6, LogicalReceipt, LogicalConfirmed };
#if defined(IPM_TEST_RECEIPT) || defined(IPM_TEST_REMOTE_REPAIR)
enum { TestRepair = 10, TestRepaired };
#endif
static const uint8_t receipt_denied[] = {0x81, 9};

static void notice_frame(uint8_t *out, uint8_t kind, const uint8_t digest[32]) {
	const uint8_t prefix[] = {0x82, kind, 0x58, 32};
	memcpy(out, prefix, sizeof(prefix));
	memcpy(out + NoticePrefix, digest, 32);
}
#else
enum { RecoveryPort = 18 };
enum { RecoveryNotice = 1, RecoveryRequest, RecoveryReceived, RecoveryStale };
enum { RecoveryPrefix = 8, RecoverySize = RecoveryPrefix + 8 };

/* [種別, 対象, 発行世代, 停止原因, 起動ごとの識別子]。末尾は固定長のバイト列。 */
static void recovery_frame(uint8_t *out, uint8_t kind, uint64_t epoch) {
	const uint8_t prefix[RecoveryPrefix] = {0x85, kind, 0x82, 2, 1, 1, 1, 0x48};
	memcpy(out, prefix, sizeof(prefix));
	for (unsigned i = 0; i < 8; i++) out[RecoveryPrefix + i] = (uint8_t)(epoch >> (8 * i));
}

static uint64_t recovery_identifier(uint64_t sender, uint64_t size, uint8_t kind) {
	if (size != RecoverySize) return 0;
	const uint64_t epoch = ipm_read_le64(mailbox + MailboxPrefix + RecoveryPrefix);
	uint8_t expected[RecoverySize];
	recovery_frame(expected, kind, epoch);
	return recovery_message(sender, size, expected, sizeof(expected)) ? epoch : 0;
}

#endif
#endif
