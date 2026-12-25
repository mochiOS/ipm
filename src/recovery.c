/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "recovery.h"

static int exchange(const uint8_t *request, size_t length, const uint8_t *expected, size_t count) {
	memcpy(mailbox, request, length);
	const uint64_t mask = UINT64_C(1) << RecoveryPort;
	const uint64_t ready = call3(SendWait, RecoveryPort, length, mask);
	if ((ready & MailboxPorts) != mask) return 0;

	const uint64_t delivered = ready >> MailboxSizeShift;
	const uint64_t size = delivered ? delivered : call(Receive, RecoveryPort, 0);
	if (size == InvalidArgument && request == subscribe) finish(0);
	return recovery_message(4, size, expected, count);
}

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->magic != UINT64_C(0x00004d4f44554e4d) || info->version != 14 ||
	    info->size < sizeof(*info) || info->role != 3 || info->domain != RecoveryDomain ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);

	/* 通知までは休止する。通知だけで旧計画を再送しない。 */
	if (!exchange(subscribe, sizeof(subscribe), notice, sizeof(notice))) finish(2);
	if (!exchange(resume_request, sizeof(resume_request), received, sizeof(received))) finish(3);
	finish(0);
}
