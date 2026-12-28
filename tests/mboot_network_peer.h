/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "network_test_frame.h"

static void peer_exchange(size_t size, bool accepted) {
	memcpy(mailbox, client_session, MailboxPrefix);
	const uint64_t mask = UINT64_C(1) << 12;
	const uint64_t ready = call3(SendWait, 12, MailboxPrefix + size, mask);
	if ((ready & MailboxPorts) != mask) finish(203);
	const uint64_t direct = ready >> MailboxSizeShift;
	const uint64_t length = direct ? direct : call(Receive, 12, 0);
	if (length != 1 || ipm_read_le64(mailbox) != 4 || ipm_read_le64(mailbox + 8) != 1 ||
	    mailbox[MailboxPrefix] != accepted) finish(204);
}

static void inject_packet(uint64_t epoch, uint8_t version, uint16_t port, const char *payload, bool accepted) {
	struct network_test_frame frame = {.family = 4, .protocol = 17, .address = {192, 0, 2, 1}};
	network_test_encode(&frame, epoch, version, port, (const uint8_t *)payload);
	memcpy(mailbox + MailboxPrefix, &frame, sizeof(frame));
	peer_exchange(sizeof(frame), accepted);
}

#ifdef IPM_TEST_PRIOR_DATAGRAM
/* 先行起動の実際の応答を再提示する。起動番号以外は全バイト同一とする。 */
static void replay_receipt(const uint8_t *frame, size_t size) {
	static const uint8_t prior[] = {IPM_TEST_PRIOR_DATAGRAM};
	_Static_assert(sizeof(prior) == sizeof(struct network_test_frame), "prior datagram size");
	if (ipm_read_le64(prior) == ipm_read_le64(frame) || memcmp(prior + 8, frame + 8, size - 8))
		finish(215);
	uint8_t current[sizeof(prior)];
	memcpy(current, frame, size);
	memcpy(mailbox + MailboxPrefix, prior, size);
	peer_exchange(size, false);
	memcpy(mailbox + MailboxPrefix, current, size);
	report("EA network: prior boot receipt rejected\n");
}
#endif

/* 固定データだけを使う試験用フレームを次の起動に渡す。 */
static void report_receipt(const uint8_t *frame, size_t size) {
	static const char digits[] = "0123456789abcdef";
	static const char prefix[] = "EA network: UDP receipt ";
	char line[sizeof(prefix) + 2 * sizeof(struct network_test_frame) + 1];
	memcpy(line, prefix, sizeof(prefix) - 1);
	size_t at = sizeof(prefix) - 1;
	for (size_t i = 0; i < size; ++i) {
		line[at++] = digits[frame[i] >> 4];
		line[at++] = digits[frame[i] & 15];
	}
	line[at++] = '\n';
	line[at] = 0;
	report(line);
}

/* 試験専用の通信相手。外部の機器は使わず、受け取った要求に一度だけ応答する。 */
static void test_network_peer(void) {
	uint64_t size = 0;
	for (unsigned i = 0; i < 4096 && !size; ++i) {
		size = call(Receive, 12, 0);
		if (!size) call(Yield, 0, 0);
	}

	const uint8_t expected[] = {4, 17, 192, 0, 2, 1, 8, 0, 'a', 'b', 'c'};
	const uint8_t *frame = mailbox + MailboxPrefix;
	if (size != 16 + sizeof(expected) || ipm_read_le64(mailbox) != 4 || ipm_read_le64(mailbox + 8) != 1 ||
	    ipm_read_le64(frame) != system_generation(1) || ipm_read_le64(frame + 8) != 5 ||
	    memcmp(frame + 16, expected, sizeof(expected))) finish(202);

#ifdef IPM_TEST_PRIOR_DATAGRAM
	replay_receipt(frame, size);
#endif
	report_receipt(frame, size);

	/* 起動番号と要求番号を含む元のフレームをそのまま返す。 */
	peer_exchange(size, true);
	report("EA network: peer verified one UDP envelope and payload\n");

	/* 開設前、経路違い、古い世代を拒否しても、最初の正規の版を受け取れる。 */
	const uint64_t epoch = system_generation(1);
	inject_packet(epoch, 1, 2048, "abc", false);
	inject_packet(epoch, 1, 2049, "abc", false);
	inject_packet(system_generation(2), 1, 2048, "abc", false);
	inject_packet(epoch, 1, 2048, "abc", true);
	inject_packet(epoch, 1, 2048, "abc", false);
	inject_packet(epoch, 2, 2048, "xyz", true);
	inject_packet(epoch, 3, 2048, "end", true);
	inject_packet(epoch, 4, 2048, "off", false);
	report("EA network: peer confirmed three arrivals and five rejections\n");
}
