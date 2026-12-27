/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifdef IPM_TEST_QUERY_FAULT
/* 送出に使った起動番号、発行された通番、回答本体を順に記録する。 */
static void record_query_transfer(uint64_t epoch, uint64_t ticket, ipm_cbor_span_t frame) {
	static const char digits[] = "0123456789abcdef";
	char line[32 + 2 * (16 + MailboxLimit)] = "IPM: queued response ";
	size_t end = sizeof("IPM: queued response ") - 1;
	if (!epoch || ticket != 1 || !frame.len || frame.len > MailboxLimit) finish(109);

	for (size_t i = 0; i < 16 + frame.len; i++) {
		const uint64_t field = i < 8 ? epoch : ticket;
		const uint8_t byte = i < 16 ? (uint8_t)(field >> (8 * (i % 8))) : frame.data[i - 16];
		line[end++] = digits[byte >> 4];
		line[end++] = digits[byte & 15];
	}
	line[end++] = '\n';
	call(Console, (uintptr_t)line, end);
}
#endif

#ifdef IPM_TEST_PRIOR_QUERY
static const uint8_t prior_response[] = {
#include "prior_query.inc"
};

/* 現在の送信枠が空いているうちに前回の回答を提示する。 */
static void reject_prior_response(uint64_t epoch) {
	const uint64_t prior = ipm_read_le64(prior_response);
	const size_t size = sizeof(prior_response) - 16;
	if (!prior || prior == epoch || !size || size > MailboxLimit) finish(106);
	memcpy(mailbox, prior_response + 16, size);
	if (call3(TrackedSend, SystemQueryPort, size, prior) != InvalidArgument) finish(106);
}

/* 同じ通番が現に有効な間に検査し、現行の受領待ちが残ることまで確かめる。 */
static void reject_prior_receipt(uint64_t epoch, uint64_t ticket) {
	const uint64_t prior = ipm_read_le64(prior_response);
	if (ticket != 1 || ticket != ipm_read_le64(prior_response + 8)) finish(107);
	if (call3(TakeReceipt, SystemQueryPort, ticket, prior) != InvalidArgument ||
	    call3(CancelDelivery, SystemQueryPort, ticket, prior) != InvalidArgument ||
	    call3(TakeReceipt, SystemQueryPort, ticket, epoch) != 0) finish(108);

	static const char message[] = "IPM: prior response, receipt and cancellation rejected at ticket 1\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
#endif
