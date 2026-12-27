/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MBOOT_CHANNEL_REPLAY_H
#define IPM_MBOOT_CHANNEL_REPLAY_H

/* 試験専用の固定要求だけを扱う。通常起動の通信内容は出力しない。 */
#ifdef IPM_TEST_RECORD_CHANNEL
static void record_channel(const char *name, size_t size) {
	static const char digits[] = "0123456789abcdef";
	char line[48 + 2 * (MailboxPrefix + MailboxLimit)] = "EA channel ";
	size_t end = sizeof("EA channel ") - 1;
	while (*name && end < 44) line[end++] = *name++;
	if (*name || size > MailboxPrefix + MailboxLimit) finish(91);
	line[end++] = ' ';
	for (size_t i = 0; i < size; i++) {
		line[end++] = digits[mailbox[i] >> 4];
		line[end++] = digits[mailbox[i] & 15];
	}
	line[end++] = '\n';
	call(Console, (uintptr_t)line, end);
}
#define CheckChannel(name, length) record_channel(#name, length)
#else
#include "prior_channel.inc"

static void check_prior_channel(const uint8_t *prior, size_t size, size_t length) {
#ifdef IPM_TEST_SIGNED_QUERY
	const unsigned port = 17;
#else
	const unsigned port = IPM_MBOOT_DOMAIN == 3 ? 12 : 11;
#endif
	uint8_t current[MailboxPrefix + MailboxLimit];
	if (length > sizeof(current) || size > sizeof(current) ||
	    size < MailboxPrefix + IpmFrameHeaderSize || length < MailboxPrefix + IpmFrameHeaderSize)
		finish(91);
	memcpy(current, mailbox, length);

	ipm_frame_header_t old, now;
	if (ipm_decode_frame(IpmFrameEa01Request, prior + MailboxPrefix, size - MailboxPrefix, &old) != IpmFrameOk ||
	    ipm_decode_frame(IpmFrameEa01Request, current + MailboxPrefix, length - MailboxPrefix, &now) != IpmFrameOk ||
	    old.kind != now.kind || old.sequence != now.sequence || memcmp(prior, current, 8) ||
	    !ipm_read_le64(prior + 8) || ipm_read_le64(prior + 8) == ipm_read_le64(current + 8))
		finish(91);

	/* 旧フレームそのものは mBoot が転送前に拒否する。 */
	memcpy(mailbox, prior, size);
	if (call(Send, port, size) != InvalidArgument ||
	    call3(SendWait, port, size, UINT64_C(1) << port) != InvalidArgument) finish(92);

	/* 今回の通信路で旧本文を渡すと IPM が NO_RESULT を返す。 */
	memcpy(mailbox, client_session, MailboxPrefix);
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
	const uint8_t *reply = exchange_message(size, old.sequence, sizeof(denied));
	if (memcmp(reply, denied, sizeof(denied))) finish(93);
	memcpy(mailbox, current, length);
}
#define CheckChannel(name, length) check_prior_channel(prior_##name, sizeof(prior_##name), length)
#endif

#endif
