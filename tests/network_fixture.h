/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/network.h"
#include "../src/network_route.h"
#include "network_test_frame.h"

/* 試験用 VM に渡したフレームを保持し、閉鎖後にその応答を照合する。 */
static struct {
	ipm_network_t sender;
	ipm_ea01_scope_t scope;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[11];
	uint8_t envelopes[11 * MailboxLimit];
	ipm_send_ticket_t receipt;
	struct network_test_frame frame;
	unsigned handoffs, checks;
} datagram;

static bool allow_endpoint(void *context, ipm_network_boundary_t boundary, ipm_ea01_ref_t root,
			   const ipm_ea01_submit_t *submit, const ipm_network_route_t *route) {
	if (context != &datagram || root.id != 20 || root.generation != 1 ||
	    submit->authority.id != 10 || submit->authority.generation != 1 ||
	    route->direction != IpmOutbound || route->packets != 2 || route->bytes != 6) return false;

	static const ipm_network_boundary_t order[] = {IpmNetworkCreate, IpmNetworkConfigure, IpmNetworkDisclose};
	if (datagram.checks >= 3 || boundary != order[datagram.checks]) finish(182);
	datagram.checks++;
	return true;
}

static bool allow_datagram(void *context, const ipm_ea01_submit_t *submit, const ipm_send_ticket_t *ticket) {
	if (submit->serial == 10) datagram.sender.input.data = (const uint8_t *)"_def_";
	if (submit->serial == 11) datagram.sender.input.len--;
	return context == &datagram && submit->authority.id == 8 && submit->authority.generation == 1 &&
	       ticket->principal.id == 1 && ticket->principal.generation == 1 &&
	       ticket->offset == 1 && ticket->length == 3 && ticket->version == 3;
}

static bool allow_network_close(void *context, const ipm_ea01_submit_t *submit, ipm_ea01_ref_t endpoint) {
	if (submit->serial == 7) datagram.scope.config.recipient.generation++;
	return context == &datagram && submit->authority.id == 9 && submit->authority.generation == 1 &&
	       endpoint.id == 3 && endpoint.generation == 1;
}

static ipm_network_result_t take_datagram(void *context, const ipm_send_ticket_t *ticket, const uint8_t *bytes) {
	const ipm_network_address_t target = {IpmIPv4, {192, 0, 2, 1}};
	if (context != &datagram || ++datagram.handoffs != 1 || ticket->serial != 5 ||
	    ticket->protocol != IpmUdp || ticket->port != 2048 ||
	    !ipm_network_address_equal(&ticket->address, &target) || memcmp(bytes, "abc", 3)) finish(171);
	struct network_test_frame *frame = &datagram.frame;
	frame->family = ticket->address.family;
	frame->protocol = ticket->protocol;
	memcpy(frame->address, ticket->address.bytes, sizeof(frame->address));
	if (ticket->reference_epoch != datagram.scope.config.reference_epoch ||
	    ticket->recipient.id != 1 || ticket->recipient.generation != 1 ||
	    ticket->authority.id != 8 || ticket->authority.generation != 1) finish(216);
	network_test_encode(frame, ticket->reference_epoch, ticket->serial, ticket->port, bytes);

	datagram.receipt = *ticket;
	memcpy(mailbox, frame, sizeof(datagram.frame));
	if (call(Send, 12, sizeof(datagram.frame))) finish(205);
	return IpmNetworkUnknown;
}

static size_t dispatch_network(ipm_ea01_scope_t *scope, uint8_t *reply, size_t capacity) {
	const uint64_t bit = UINT64_C(1) << 11;
	if (call(WaitMailbox, bit, 0) != bit) finish(172);
	const uint64_t size = call(Receive, 11, 0);
	const ipm_ea01_ref_t peer = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)};
	if (!size || size > MailboxLimit || peer.id != 1 || peer.generation != 1) finish(173);

	const ipm_ea01_source_t source = {peer, peer};
	const size_t length = ipm_ea01_receive(scope, source, mailbox + MailboxPrefix, size, reply, capacity);
	if (!length) finish(174);
	return length;
}

static void network_request(ipm_ea01_scope_t *scope) {
	uint8_t reply[IpmEa01ReferenceReplyCapacity];
	const size_t length = dispatch_network(scope, reply, sizeof(reply));
	memcpy(mailbox, reply, length);
	if (call(Send, 11, length)) finish(175);
}

/* 起動番号は受信した値を台帳で照合する。他のフィールドは送信時の写しと一致させる。 */
static ipm_ea01_ref_t receive_datagram_receipt(ipm_send_ticket_t *receipt) {
	const uint64_t bit = UINT64_C(1) << 12;
	if (call(WaitMailbox, bit, 0) != bit) finish(206);
	const uint64_t size = call(Receive, 12, 0);
	const ipm_ea01_ref_t peer = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)};
	const uint8_t *frame = mailbox + MailboxPrefix;
	if (size != sizeof(datagram.frame) || peer.id != 3 || peer.generation != 1 ||
	    memcmp(frame + 8, (const uint8_t *)&datagram.frame + 8, size - 8)) finish(207);

	*receipt = datagram.receipt;
	receipt->reference_epoch = ipm_read_le64(frame);
	return peer;
}

static void settle_datagram(ipm_network_t *net) {
	ipm_send_ticket_t receipt;
#ifdef IPM_TEST_NETWORK_REPLAY
	const ipm_ea01_ref_t old = receive_datagram_receipt(&receipt);
	if (!receipt.reference_epoch || receipt.reference_epoch == datagram.receipt.reference_epoch ||
	    ipm_network_observe(net, old, &receipt, IpmNetworkAccepted) ||
	    !net->uncertain || datagram.handoffs != 1 || memcmp(net->snapshot, "abc", 3)) finish(217);
	mailbox[0] = 0;
	if (call(Send, 12, 1)) finish(218);
#endif
	/* 正しい応答を照合する前の再送は、閉鎖後でも結果不明のまま返す。 */
	network_request(&datagram.scope);
	if (!net->uncertain || datagram.handoffs != 1) finish(219);

	const ipm_ea01_ref_t peer = receive_datagram_receipt(&receipt);
	ipm_send_ticket_t other = receipt;
	other.port++;
	if (ipm_network_stop_status(net, net->endpoint) != IpmEa01ControlDraining ||
	    ipm_network_observe(net, (ipm_ea01_ref_t){3, 2}, &datagram.receipt, IpmNetworkAccepted) ||
	    ipm_network_observe(net, peer, &other, IpmNetworkAccepted) ||
	    !ipm_network_observe(net, peer, &receipt, IpmNetworkAccepted) ||
	    ipm_network_observe(net, peer, &receipt, IpmNetworkAccepted)) finish(179);

	mailbox[0] = 1;
	if (call(Send, 12, 1)) finish(208);
}

static void reserve_datagram(uint64_t epoch, uint8_t *input, size_t size) {
	ipm_network_t *net = &datagram.sender;
	datagram.control = (ipm_ea01_control_record_t){
		.target = {3, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	*net = (ipm_network_t){
		.scope = &datagram.scope, .endpoint = {3, 1}, .adapter = {3, 1}, .buffer = {4, 1},
		.address = {IpmIPv4, {192, 0, 2, 1}}, .port = 2048, .version = 3, .packets = 2, .bytes = 6,
		.input = {input, size}, .authorize = allow_datagram, .authorize_close = allow_network_close,
		.handoff = take_datagram, .context = &datagram};
	const ipm_ea01_scope_config_t config = {
		.scope = {15, 1}, .owner = {1, 1}, .recipient = {1, 1}, .reference_epoch = epoch,
		.records = datagram.records, .count = 11, .envelopes = datagram.envelopes,
		.envelope_capacity = sizeof(datagram.envelopes), .issue = ipm_network_issue, .context = net,
		.controls = {&datagram.control, 1, ipm_network_close, ipm_network_stop_status, net}};
	const ipm_network_open_policy_t opening = {
		.root = {20, 1}, .authorize = allow_endpoint, .context = &datagram};
	/* 通常の受付、停止記録、本文の退避先はどれも入力に転用できない。 */
	const void *aliases[] = {datagram.records, datagram.envelopes, &datagram.control, net->snapshot};
	for (size_t i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i) {
		net->input.data = aliases[i];
		if (ipm_network_reserve(&datagram.scope, &config, &opening)) finish(176);
	}
	net->input.data = input;
	if (!ipm_network_reserve(&datagram.scope, &config, &opening)) finish(176);
}

/* 同じ要求を再提示しても一件分だけを消費し、片方だけを補充した残量は認めない。 */
static bool one_datagram_charged(const ipm_network_registration_t *slot) {
	return slot->charged_packets == 1 && slot->charged_bytes == 3 &&
	       ipm_network_within_budget(slot, 1, 3) &&
	       !ipm_network_within_budget(slot, 2, 3) && !ipm_network_within_budget(slot, 1, 6);
}

static void exercise_network(uint64_t epoch) {
	static uint8_t input[] = "_abc_";
	ipm_network_t *net = &datagram.sender;
	reserve_datagram(epoch, input, sizeof(input) - 1);

	/* 異なる宛先とポートを拒否し、正しい開設の再送では参照を再開示しない。 */
	network_request(&datagram.scope);
	network_request(&datagram.scope);
	if (net->registration.active || datagram.checks) finish(183);
	network_request(&datagram.scope);
	network_request(&datagram.scope);
	if (!net->registration.active || datagram.checks != 3) finish(184);

	/* 送信、閉鎖とも別の操作に与えた権限では発行できない。 */
	network_request(&datagram.scope);
	const uint8_t empty[3] = {0};
	if (memcmp(net->snapshot, empty, sizeof(empty))) finish(177);

	/* 認可中に入力の場所または長さだけが変わる。拒否後も元の登録で送信できる。 */
	network_request(&datagram.scope);
	if (net->input.data == input || memcmp(net->snapshot, empty, sizeof(empty))) finish(177);
	net->input.data = input;
	network_request(&datagram.scope);
	if (net->input.len != 4 || memcmp(net->snapshot, empty, sizeof(empty))) finish(177);
	net->input.len = sizeof(input) - 1;
	if (datagram.handoffs || net->packets != 2 || net->bytes != 6) finish(177);
	static const char pinned[] = "IPM: UDP input aliases and changed bindings refused without charge\n";
	call(Console, (uintptr_t)pinned, sizeof(pinned) - 1);
	network_request(&datagram.scope);
	memcpy(input, "_xyz_", 5);
	network_request(&datagram.scope);
	network_request(&datagram.scope);
	if (net->closed || !net->uncertain || memcmp(net->snapshot, "abc", 3) ||
	    !one_datagram_charged(&net->registration)) finish(178);
	/* 閉鎖の認可中に受取先の世代が変わっても、未確認の送信履歴を残す。 */
	network_request(&datagram.scope);
	if (datagram.scope.config.recipient.generation != 2 || datagram.control.closed ||
	    net->closed || !net->uncertain || memcmp(net->snapshot, "abc", 3)) finish(213);
	datagram.scope.config.recipient.generation = 1;
	network_request(&datagram.scope);
	settle_datagram(net);
	if (memcmp(net->snapshot, empty, sizeof(empty))) finish(179);

	network_request(&datagram.scope);
	network_request(&datagram.scope);
	if (datagram.checks != 3 || datagram.handoffs != 1 || net->packets != 1 || net->bytes != 3 ||
	    !one_datagram_charged(&net->registration) ||
	    ipm_network_stop_status(net, net->endpoint) != IpmEa01ControlStopped) finish(180);
	static const char message[] = "IPM: one UDP handoff, late receipt matched once\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
