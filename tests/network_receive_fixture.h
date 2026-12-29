/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/clock_page.h"
#include "../src/network_receive.h"
#include "../src/tracked_frame.h"
#include "network_test_frame.h"

static struct {
	ipm_network_receiver_t receiver;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[12];
	uint8_t envelopes[12 * MailboxLimit];
	unsigned checks, requests, disclosures, receipts;
	uint64_t ticket;
	ipm_receive_grant_t queued;
	bool stale, revoked;
} inbound;

static bool allow_inbound(void *context, ipm_network_boundary_t boundary, ipm_ea01_ref_t root,
			  const ipm_ea01_submit_t *submit, const ipm_network_route_t *route) {
	if (context != &inbound || root.id != 21 || root.generation != 1 ||
	    submit->authority.id != 10 || submit->authority.generation != 1 ||
	    route->direction != IpmInbound || route->endpoint.id != 6 || route->port != 2048) return false;

	static const ipm_network_boundary_t order[] = {IpmNetworkCreate, IpmNetworkConfigure, IpmNetworkDisclose};
	if (inbound.checks >= 3 || boundary != order[inbound.checks]) finish(199);
	inbound.checks++;
	return true;
}

static bool allow_receive(void *context, ipm_receive_boundary_t boundary, const ipm_receive_grant_t *grant) {
	if (context != &inbound || grant->authority.id != 7 || grant->authority.generation != 1 ||
	    grant->principal.id != 1 || grant->principal.generation != 1 || grant->scope.id != 16 ||
	    grant->endpoint.id != 6 || grant->buffer.id != 7 || grant->length != 3 ||
	    grant->recipient.id != 1 || grant->recipient.generation != 1) return false;

	if (boundary == IpmReceiveRequest) {
		inbound.requests++;
		return true;
	}

	/* 最初の版は受付後、再起動試験の第3版は未読の送出後に失効する。 */
	inbound.disclosures++;
#if defined(IPM_TEST_NETWORK_REPLAY) || defined(IPM_TEST_NETWORK_STOP)
	if (grant->version == 3 && grant->serial == 12)
		return boundary == IpmReceiveDisclosure && !inbound.revoked;
#endif
	return boundary == IpmReceiveDisclosure && grant->version == 2 && grant->serial == 7;
}

static bool allow_receive_close(void *context, const ipm_ea01_submit_t *submit, ipm_ea01_ref_t endpoint) {
	if (submit->serial == 9) inbound.receiver.scope.config.recipient.generation++;
	return context == &inbound && submit->authority.id == 9 && submit->authority.generation == 1 &&
	       endpoint.id == 6 && endpoint.generation == 1;
}

static void deliver_udp(void *context, const ipm_receive_grant_t *grant, ipm_cbor_span_t bytes) {
	const bool first = inbound.receipts == 0;
	if (context != &inbound || grant->serial != (first ? 7 : 12) || bytes.len != 3 ||
	    memcmp(bytes.data, first ? "xyz" : "end", 3)) finish(185);

	if (inbound.ticket || grant->epoch != inbound.receiver.scope.config.reference_epoch) finish(186);
	inbound.queued = *grant;
	const ipm_eap1_deadline_t *window = grant->deadline.clock_epoch ? &grant->deadline : NULL;
	inbound.ticket = send_tracked_frame(11, window, bytes, grant->epoch);
	if (inbound.ticket != inbound.receipts + 1) finish(186);
}

static ipm_receive_receipt_t poll_udp(void *context, bool cancel, ipm_receive_grant_t *receipt) {
	if (context != &inbound || !inbound.ticket) finish(187);
	*receipt = inbound.queued;
	if (inbound.stale) {
		receipt->epoch ^= 1;
		return IpmReceiveDelivered;
	}
	const uint64_t status = call3(cancel ? CancelDelivery : TakeReceipt, 11, inbound.ticket, receipt->epoch);
	const bool expired = !cancel && receipt->deadline.clock_epoch && status == ReceiptWithdrawn;
	if (status != 1 && !expired && !(cancel && status == 0)) return IpmReceiveUnknown;
	inbound.ticket = 0;
	inbound.receipts++;
	return status == 1 ? IpmReceiveDelivered : IpmReceiveWithdrawn;
}

static void bind_inbound(uint64_t epoch) {
	inbound.control = (ipm_ea01_control_record_t){
		.target = {6, 1}, .id = {13, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	const ipm_receive_policy_t policy = {
		.endpoint = {6, 1}, .adapter = {3, 1}, .buffer = {7, 1},
		.address = {IpmIPv4, {192, 0, 2, 1}}, .port = 2048, .packets = 2, .bytes = 6,
		.authorize = allow_receive, .authorize_close = allow_receive_close,
		.track = deliver_udp, .poll = poll_udp, .context = &inbound};
	const ipm_ea01_scope_config_t config = {
		.scope = {16, 1}, .owner = {1, 1}, .recipient = {1, 1}, .reference_epoch = epoch,
		.records = inbound.records, .count = 12, .envelopes = inbound.envelopes,
		.envelope_capacity = sizeof(inbound.envelopes), .controls = {.records = &inbound.control, .count = 1}};
	const ipm_network_open_policy_t opening = {
		.root = {21, 1}, .authorize = allow_inbound, .context = &inbound};
	if (!ipm_network_reserve_receiver(&inbound.receiver, &policy, &config, &opening)) finish(189);
}

static bool inbound_empty(void) {
	return !inbound.receiver.length && !memcmp(inbound.receiver.snapshot, (uint8_t[3]){0}, 3);
}

/* 送信元は mBoot の付けた接頭部から取り、パケットの指定とは区別する。 */
static bool inbound_packet(ipm_network_receiver_t *receiver) {
	struct network_test_frame frame;
	const uint64_t bit = UINT64_C(1) << 12;
	if (call(WaitMailbox, bit, 0) != bit || call(Receive, 12, 0) != sizeof(frame)) finish(209);
	const ipm_ea01_ref_t peer = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)};
	memcpy(&frame, mailbox + MailboxPrefix, sizeof(frame));
	ipm_datagram_t packet = {
		.endpoint = receiver->policy.endpoint, .epoch = ipm_read_le64(frame.epoch),
		.version = ipm_read_le64(frame.serial), .address = {.family = frame.family},
		.protocol = frame.protocol, .port = ipm_read_be16(frame.port), .bytes = {frame.payload, sizeof(frame.payload)}};
	memcpy(packet.address.bytes, frame.address, sizeof(frame.address));
	if (peer.id != 3 || peer.generation != 1 ||
	    ipm_network_arrive(receiver, (ipm_ea01_ref_t){3, 2}, &packet)) finish(210);

	const bool accepted = ipm_network_arrive(receiver, peer, &packet);
	memset(&frame, 0, sizeof(frame));
	memset(mailbox, 0, MailboxPrefix + sizeof(frame));
	mailbox[0] = accepted;
	if (call(Send, 12, 1)) finish(211);
	return accepted;
}

static void exercise_network_receive(uint64_t epoch) {
	bind_inbound(epoch);
	ipm_network_receiver_t *receiver = &inbound.receiver;

	/* 方向・プロトコルが一致する開設要求を受けるまで本文を預からない。 */
	network_request(&receiver->scope);
	network_request(&receiver->scope);
	if (receiver->registration.active || inbound.checks || inbound_packet(receiver)) finish(200);
	network_request(&receiver->scope);
	network_request(&receiver->scope);
	if (!receiver->registration.active || inbound.checks != 3) finish(201);

	/* ポート違いと旧起動世代を拒否してから、第1版を預かる。 */
	if (inbound_packet(receiver) || inbound_packet(receiver)) finish(190);
	if (!inbound_packet(receiver)) finish(191);

	/* 権限違いでは保留し、開示直前に失効した場合は本文を破棄する。 */
	network_request(&receiver->scope);
	if (receiver->length != 3 || inbound.requests) finish(192);
	network_request(&receiver->scope);
	if (!inbound_empty() || inbound.receipts || inbound.disclosures != 1 ||
	    receiver->registration.charged_packets || receiver->registration.charged_bytes ||
	    inbound_packet(receiver)) finish(193);

	if (!inbound_packet(receiver)) finish(194);

	/* 世代が違う要求を拒否する。元の世代に戻っても同じ受付では開示しない。 */
	receiver->policy.buffer.generation++;
	network_request(&receiver->scope);
	receiver->policy.buffer.generation--;
	network_request(&receiver->scope);
	if (inbound.requests != 1 || inbound.disclosures != 1 || inbound.receipts ||
	    receiver->registration.charged_packets || receiver->registration.charged_bytes ||
	    receiver->length != 3 || memcmp(receiver->snapshot, "xyz", 3)) finish(212);

	/* 本文だけを先に送出する。受領票を回収する前の再送と ACK では確定させない。 */
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	dispatch_network(&receiver->scope, reply, sizeof(reply));
	if (!inbound_empty() || !receiver->record || receiver->record->result.phase != IpmEa01IssuedUnknown ||
	    !one_datagram_charged(&receiver->registration)) finish(195);
	network_request(&receiver->scope);
	network_request(&receiver->scope);
#ifdef IPM_TEST_NETWORK_STOP
	/* 受領済みの第2版で期限の参照先を変更する。新しい時計には触れない。 */
	ipm_time_limit_t replacement = {0};
	receiver->policy.limit = &replacement;
#endif
	inbound.stale = true;
	if (receiver->scope.retired_through || ipm_network_poll_receive(receiver) ||
	    !receiver->record || receiver->record->result.phase != IpmEa01IssuedUnknown) finish(187);
#ifdef IPM_TEST_NETWORK_STOP
	if (!receiver->cancelling || replacement.closed || inbound.disclosures != 2) finish(187);
	receiver->policy.limit = NULL;
#endif
	inbound.stale = false;
	if (!ipm_network_poll_receive(receiver) || ipm_network_poll_receive(receiver) ||
	    receiver->record || inbound.receipts != 1 || !one_datagram_charged(&receiver->registration)) finish(188);
	static const char settled[] = "IPM: UDP receive retained until matching receipt, early ACK refused\n";
	call(Console, (uintptr_t)settled, sizeof(settled) - 1);

	/* 前の要求の再送と閉鎖権限のない要求では次の版を消費しない。 */
	if (!inbound_packet(receiver)) finish(196);
	network_request(&receiver->scope);
	network_request(&receiver->scope);
	if (receiver->closed || receiver->length != 3 || memcmp(receiver->snapshot, "end", 3)) finish(197);
	network_request(&receiver->scope);
	if (receiver->scope.config.recipient.generation != 2 || inbound.control.closed ||
	    receiver->closed || receiver->length != 3 || memcmp(receiver->snapshot, "end", 3)) finish(214);
	receiver->scope.config.recipient.generation = 1;
#ifdef IPM_TEST_NETWORK_STOP
	/* 第3版は受信済み。停止時の古い受領票では、成功も撤回も確定できない。 */
	dispatch_network(&receiver->scope, reply, sizeof(reply));
	if (!receiver->record || receiver->record->serial != 12 || !inbound_empty()) finish(215);
	inbound.stale = true;
	network_request(&receiver->scope);
	if (!receiver->closed || !receiver->cancelling || !inbound.ticket ||
	    inbound.control.phase != IpmEa01ControlDraining) finish(216);
	network_request(&receiver->scope);
	if (receiver->scope.retired_through || !receiver->record ||
	    receiver->record->result.phase != IpmEa01IssuedUnknown) finish(217);
	inbound.stale = false;
	network_request(&receiver->scope);
	if (receiver->record || inbound.ticket || inbound.control.phase != IpmEa01ControlStopped ||
	    receiver->registration.charged_packets != 2 || receiver->registration.charged_bytes != 6)
		finish(218);
	network_request(&receiver->scope);
#elif defined(IPM_TEST_NETWORK_REPLAY)
	dispatch_network(&receiver->scope, reply, sizeof(reply));
	if (!receiver->record || receiver->record->serial != 12 || !inbound_empty()) finish(215);
	inbound.revoked = true;
	inbound.stale = true;
	if (ipm_network_poll_receive(receiver) || !receiver->cancelling || !inbound.ticket) finish(215);
	inbound.stale = false;
	inbound.revoked = false;
	if (!ipm_network_poll_receive(receiver) || inbound.ticket || receiver->record ||
	    receiver->registration.charged_packets != 2 || receiver->registration.charged_bytes != 6)
		finish(215);
	const uint64_t bit = UINT64_C(1) << 11;
	if (call(WaitMailbox, bit, 0) != bit || call(Receive, 11, 0) != 1 ||
	    ipm_read_le64(mailbox) != 1 || ipm_read_le64(mailbox + 8) != 1 || mailbox[MailboxPrefix])
		finish(215);
	network_request(&receiver->scope);
#endif
	network_request(&receiver->scope);
	network_request(&receiver->scope);
	if (!receiver->closed || !inbound_empty() || inbound_packet(receiver)) finish(198);
#ifdef IPM_TEST_NETWORK_STOP
	if (inbound.requests != 3 || inbound.disclosures != 3 || inbound.receipts != 2 ||
	    receiver->policy.packets || receiver->policy.bytes) finish(198);
#elif defined(IPM_TEST_NETWORK_REPLAY)
	if (inbound.requests != 3 || inbound.disclosures != 6 || inbound.receipts != 2 ||
	    receiver->policy.packets || receiver->policy.bytes) finish(198);
#else
	if (inbound.requests != 2 || inbound.disclosures != 4 || inbound.receipts != 1 ||
	    !one_datagram_charged(&receiver->registration) ||
	    receiver->policy.packets != 1 || receiver->policy.bytes != 3) finish(198);
#endif
#ifdef IPM_TEST_NETWORK_STOP
	if (receiver->pending_limit || receiver->cancelling) finish(198);
	static const char clock_check[] = "IPM: UDP replacement clock ignored during receipt recovery\n";
	call(Console, (uintptr_t)clock_check, sizeof(clock_check) - 1);
	static const char message[] = "IPM: UDP stop settled by late receipt without refund\n";
#else
	static const char message[] = "IPM: revoked and unread datagrams discarded\n";
#endif
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
