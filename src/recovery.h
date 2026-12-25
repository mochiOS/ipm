/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_RECOVERY_H
#define IPM_RECOVERY_H

#include "ipm_endian.h"
#include "platform.h"

enum { RecoveryCheck = 0x45410116, RecoverySeal = 0x45410117, RecoveryPort = 18, RecoveryDomain = 6 };

/* 専用経路の固定契約。種別、対象と世代、発行世代、停止原因を照合する。 */
static const uint8_t received[] = {0x81, 3};
static const uint8_t subscribe[] = {0x81, 0};
static const uint8_t notice[] = {0x84, 1, 0x82, 2, 1, 1, 1};
static const uint8_t resume_request[] = {0x84, 2, 0x82, 2, 1, 1, 1};

static int recovery_message(uint64_t sender, uint64_t size, const uint8_t *expected, size_t length) {
	return size == length && ipm_read_le64(mailbox) == sender &&
	       ipm_read_le64(mailbox + 8) == 1 && !memcmp(mailbox + MailboxPrefix, expected, length);
}

#endif
