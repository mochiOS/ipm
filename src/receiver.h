/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_RECEIVER_H
#define IPM_RECEIVER_H

#include "abi/frame.h"
#include "block.h"
#include "ea01.h"
#include "ea01_stream.h"
#include "memory.h"
#include "eap1_status.h"
#include "ipm_endian.h"
#include "platform.h"
#include "status_stream.h"

enum { WindowSize = 3 * 4096 };

static const ipm_memory_gate_t gates[] = {
	{{11, 1}, 0}, {{12, 1}, 1}, {{13, 1}, 2}, {{14, 1}, 2},
	{{15, 1}, 3}, {{16, 1}, 4}, {{17, 1}, 5}, {{18, 1}, 6}};
static const ipm_memory_permit_t permit = {
	.operation = {7, 1}, .step = 1, .epoch = 1, .reservation = {9, 1},
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

static bool exchange_control(ipm_eap1_status_session_t *session, size_t size,
			     ipm_eap1_status_reply_t *reply) {
	const uint64_t received = call(Control, size, 0);
	if (received <= StatusFrameLimit &&
	    ipm_eap1_status_accept(session, session->peer, page, (size_t)received,
				   reply) == IpmEap1StatusOk)
		return true;

	ipm_eap1_status_cancel(session);
	return false;
}

static ipm_eap1_status_reply_t receive_control(ipm_eap1_status_session_t *session, size_t size) {
	ipm_eap1_status_reply_t reply;
	if (!exchange_control(session, size, &reply) || reply.status != IpmEap1Ok) finish(17);
	return reply;
}

/* One bounded burst per mailbox wakeup. Other ports and disconnects must
 * regain service even if the producer stops or continues writing forever. */
static void serve_stream(ipm_ea01_scope_t *scope, ipm_ea01_source_t source,
			 ipm_stream_t stream, const uint8_t *notice, uint64_t *last) {
	const unsigned count = notice[4];
	const uint64_t first = ipm_read_le64(notice + 8);
	if (notice[5] || notice[6] || notice[7] || !count || count > IpmStreamBurst ||
	    first <= *last || first > UINT64_MAX - (count - 1))
		return;

	*last = first + (count - 1);
	ipm_status_template_t status = {0};

	/* Both vCPUs must exit before mBoot can resume a preempted peer.
	 * Share the wait limit across all tickets, including repeated stalls. */
	enum { Slices = 4, WaitSlice = 65536 / Slices };
	unsigned budget = WaitSlice;
	unsigned retries = Slices - 1;

	for (unsigned i = 0; i < count; i++) {
		const uint64_t ticket = first + i;
		uint8_t request[IpmStreamBytes], reply[IpmEa01ReplyCapacity];
		if (status_is_current(&status, source) &&
		    ipm_stream_expect(stream, ticket, status.request, status.size, &budget)) {
			if (!ipm_stream_repeat(stream, ticket, status.reply, status.length)) return;
			continue;
		}

		const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
		while (retries && !ipm_stream_wait(slot, ticket, &budget)) {
			if (call(Yield, 0, 0) != 0) return;
			budget = WaitSlice;
			retries--;
		}

		const size_t size = ipm_stream_read(stream, ticket, request, &budget);
		if (size < IpmFrameHeaderSize || ipm_read_le64(request + 16) != ticket ||
		    ipm_read_le16(request + 8) != IpmEa01ControlStatus)
			return;
		const size_t length = ipm_ea01_receive(scope, source, request, size, reply,
						       sizeof(reply));
		if (!ipm_stream_publish(stream, ticket, reply, length)) return;
		if (i + 1 < count)
			remember_status(&status, scope, source, request, size, reply, length);
	}
}

/* The measured boot registry owns the scope, parent grant and stop record.
 * Only the protected receiver can modify them during this boot. */
static ipm_memory_capability_t serve(
	ipm_stream_t stream,
	ipm_eap1_status_session_t *session, void *context,
	ipm_ea01_result_t (*issue_mapping)(void *, const ipm_ea01_submit_t *,
					  const ipm_memory_mapping_t *),
	bool (*close_mapping)(void *, ipm_ea01_ref_t),
	ipm_ea01_control_phase_t (*observe_mapping)(void *, ipm_ea01_ref_t)) {
	ipm_memory_object_t objects[] = {
		{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{2, 1}, 1, IpmMemoryRegion, IpmActive,
		 {.region = {{{1, 1}, 0, WindowSize}, {1, 1}, true}}},
		{{3, 1}, 1, IpmAddressSpace, IpmActive, {.space = {{1, 1}, 0x32000, WindowSize}}},
		{.ref = {4, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{8, 1}, 1, IpmCapability, IpmActive,
		 {.capability = {.holder = {1, 1}, .target = {2, 1}, .parent = {10, 1},
				 .range = {{1, 1}, 0, WindowSize}, .rights = IpmMemoryMap | IpmMemoryRead,
				 .mask = UINT64_MAX}}},
		{{10, 1}, 2, IpmCapability, IpmActive,
		 {.capability = {.holder = {4, 1}, .target = {2, 1}, .range = {{1, 1}, 0, WindowSize},
				 .rights = IpmMemoryMap | IpmMemoryRead | IpmMemoryDelegate,
				 .mask = UINT64_MAX, .limited = true, .remaining = 1}}}};
	ipm_memory_policy_t policy = {
		.objects = objects, .count = sizeof(objects) / sizeof(objects[0]),
		.publish = issue_mapping, .close = close_mapping, .context = context};
	ipm_ea01_record_t records[1];
	uint8_t requests[MailboxLimit];
	ipm_ea01_control_record_t control = {
		.target = {10, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	ipm_ea01_scope_t scope;
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {1, 1},
		.records = records, .count = 1, .envelopes = requests,
		.envelope_capacity = sizeof(requests), .issue = ipm_memory_issue,
		.context = &policy,
		.controls = {&control, 1, ipm_memory_revoke, observe_mapping, &policy}};
	if (ipm_eap1_status_bind(session, (ipm_eap1_peer_t){Control, 1}) != IpmEap1StatusOk)
		finish(2);
	if (!ipm_ea01_bind(&scope, &config)) finish(2);

	size_t state_size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &state_size) != IpmEap1StatusOk)
		finish(41);
	const ipm_eap1_state_t state = receive_control(session, state_size).state;
	if (!state.gate_closed || state.permanent_closed || state.published ||
	    state.generation != 1 || !accept_devices())
		finish(42);

	enum block_phase phase = BlockAvailable;
	const uint64_t client = UINT64_C(1) << BlockClient;
	const uint64_t adapter = UINT64_C(1) << BlockAdapter;
	uint64_t connected = client | adapter | (UINT64_C(1) << 11) | (UINT64_C(1) << 12);
	size_t reply = 0;
	unsigned recipient = 0;
	uint64_t last_ticket = 0;
	while (connected != 0) {
		/* Only defer the last reply. A failed send must not stall other clients. */
		uint64_t ready = InvalidArgument;
		if (reply != 0) {
			ready = call3(SendWait, recipient, reply, connected);
			reply = 0;
		}
		if (ready == InvalidArgument && stream.in)
			ready = call(WaitMailbox, connected, 1);
		if (ready == InvalidArgument) ready = call(WaitMailbox, connected, 0);
		const uint64_t delivered = ready >> MailboxSizeShift;
		ready &= MailboxPorts;
		if (ready == 0 || (ready & ~connected) != 0) finish(46);
		if (delivered && ((ready & (ready - 1)) || (ready & (client | adapter)))) finish(46);

		if ((ready & client) && !block_receive(BlockClient, &phase)) connected &= ~client;
		if ((ready & adapter) && !block_receive(BlockAdapter, &phase)) connected &= ~adapter;
		if (!(connected & adapter) && phase == BlockIssued) finish(45);

		for (unsigned port = 11; port <= 12; port++) {
			const uint64_t bit = UINT64_C(1) << port;
			if (!(ready & bit)) continue;
			const uint64_t size = delivered ? delivered : call(Receive, port, 0);
			if (size == InvalidArgument) {
				connected &= ~bit;
				continue;
			}
			if (size == 0) continue;
			if (size > MailboxLimit) finish(3);
			const ipm_ea01_ref_t sender = {ipm_read_le64(mailbox),
						       ipm_read_le64(mailbox + 8)};
			const uint8_t *frame = mailbox + MailboxPrefix;

			/* This manifest assigns each guest exactly one EA01 channel. */
			const ipm_ea01_source_t source = {sender, sender};
			if (stream.in && port == 11 && size == IpmStreamNotice &&
			    memcmp(frame, "EAS1", 4) == 0) {
				serve_stream(&scope, source, stream, frame, &last_ticket);
				continue;
			}
			reply = ipm_ea01_receive(&scope, source, frame, (size_t)size, mailbox, MailboxLimit);
			recipient = port;
			if (reply != 0 && port == 11 && (ready & (UINT64_C(1) << 12))) {
				call(Send, port, reply);
				reply = 0;
			}
		}
	}
	return objects[5].value.capability;
}

#endif
