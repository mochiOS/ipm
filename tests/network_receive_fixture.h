/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/network_receive.h"
#include "../src/tracked_frame.h"
#include "network_test_frame.h"

static struct {
	ipm_network_receiver_t receiver;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[11];
	uint8_t envelopes[11 * MailboxLimit];
	unsigned checks, requests, disclosures, receipts;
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

	/* 最初の版は受付後に失効する。次の版に限って開示を許可する。 */
	inbound.disclosures++;
	return boundary == IpmReceiveDisclosure && grant->version == 2 && grant->serial == 7;
}

static bool allow_receive_close(void *context, const ipm_ea01_submit_t *submit, ipm_ea01_ref_t endpoint) {
	if (submit->serial == 9) inbound.receiver.scope.config.recipient.generation++;
	return context == &inbound && submit->authority.id == 9 && submit->authority.generation == 1 &&
	       endpoint.id == 6 && endpoint.generation == 1;
}

static void deliver_udp(void *context, const ipm_receive_grant_t *grant, ipm_cbor_span_t bytes) {
	if (context != &inbound || grant->serial != 7 || inbound.receipts || bytes.len != 3 ||
	    memcmp(bytes.data, "xyz", 3)) finish(185);

	const uint64_t epoch = inbound.receiver.scope.config.reference_epoch;
	const uint64_t ticket = send_tracked_frame(11, NULL, bytes, epoch);
	if (ticket != 1) finish(186);
	for (unsigned i = 0; i < 4096; i++) {
		const uint64_t receipt = call3(TakeReceipt, 11, ticket, epoch);
		if (receipt == 1) {
			inbound.receipts++;
			return;
		}
		if (receipt) finish(187);
		call(Yield, 0, 0);
	}
	finish(188);
}

static void bind_inbound(uint64_t epoch) {
	inbound.control = (ipm_ea01_control_record_t){
		.target = {6, 1}, .id = {13, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	const ipm_receive_policy_t policy = {
		.endpoint = {6, 1}, .adapter = {3, 1}, .buffer = {7, 1},
		.address = {IpmIPv4, {192, 0, 2, 1}}, .port = 2048, .packets = 2, .bytes = 6,
		.authorize = allow_receive, .authorize_close = allow_receive_close,
		.deliver = deliver_udp, .context = &inbound};
	const ipm_ea01_scope_config_t config = {
		.scope = {16, 1}, .owner = {1, 1}, .recipient = {1, 1}, .reference_epoch = epoch,
		.records = inbound.records, .count = 11, .envelopes = inbound.envelopes,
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

	network_request(&receiver->scope);
	if (!inbound_empty() || inbound.receipts != 1 || !one_datagram_charged(&receiver->registration)) finish(195);

	/* 前の要求の再送と閉鎖権限のない要求では次の版を消費しない。 */
	if (!inbound_packet(receiver)) finish(196);
	network_request(&receiver->scope);
	network_request(&receiver->scope);
	if (receiver->closed || receiver->length != 3 || memcmp(receiver->snapshot, "end", 3)) finish(197);
	network_request(&receiver->scope);
	if (receiver->scope.config.recipient.generation != 2 || inbound.control.closed ||
	    receiver->closed || receiver->length != 3 || memcmp(receiver->snapshot, "end", 3)) finish(214);
	receiver->scope.config.recipient.generation = 1;
	network_request(&receiver->scope);
	network_request(&receiver->scope);
	if (!receiver->closed || !inbound_empty() || inbound_packet(receiver) ||
	    inbound.requests != 2 || inbound.disclosures != 2 || inbound.receipts != 1 ||
	    !one_datagram_charged(&receiver->registration) ||
	    receiver->policy.packets != 1 || receiver->policy.bytes != 3) finish(198);
	static const char message[] = "IPM: revoked and unread datagrams discarded\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
