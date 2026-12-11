/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "eap1_status.h"
#include "framework/test.h"

#include <string.h>

static const ipm_eap1_peer_t server = {.endpoint = 5, .generation = 9};
static const ipm_eap1_status_query_t descriptor = {.id = 1, .generation = 1};

static void test_status_round_trip(void) {
	const uint8_t selector[] = {0x82, 0x82, 1, 1, 0xf6};
	const uint8_t reply[] = {
		'E', 'A', 'P', '1', 1, 0, 0, 0, IpmEap1Reply, 0, 0, 0,
		5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x82, 0, 0x82, 1, 0xf6};
	ipm_eap1_status_session_t session;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	uint8_t request[IpmEap1StatusFrameCapacity];
	size_t size = 0;
	Assert(ipm_eap1_status_begin(&session, &descriptor, request, sizeof(request),
				    &size) == IpmEap1StatusOk);
	ipm_frame_header_t header = {0};
	Assert(ipm_decode_frame(IpmFrameEap1Request, request, size, &header) == IpmFrameOk);
	Assert(header.kind == IpmEap1Status && header.sequence == 1);
	Assert(header.payload_len == sizeof(selector));
	Assert(memcmp(request + IpmFrameHeaderSize, selector, sizeof(selector)) == 0);
	Assert(ipm_eap1_status_begin(&session, &descriptor, request, sizeof(request),
				    &size) == IpmEap1StatusBusy);

	ipm_eap1_status_reply_t out = {.status = IpmEap1Unknown};
	Assert(ipm_eap1_status_accept(&session, (ipm_eap1_peer_t){6, 9}, reply,
				     sizeof(reply), &out) == IpmEap1StatusWrongEndpoint);
	Assert(ipm_eap1_status_accept(&session, (ipm_eap1_peer_t){5, 8}, reply,
				     sizeof(reply), &out) == IpmEap1StatusWrongGeneration);
	uint8_t wrong_sequence[sizeof(reply)];
	memcpy(wrong_sequence, reply, sizeof(reply));
	wrong_sequence[16] = 2;
	Assert(ipm_eap1_status_accept(&session, server, wrong_sequence,
				     sizeof(wrong_sequence), &out) == IpmEap1StatusWrongSequence);
	Assert(ipm_eap1_status_accept(&session, server, reply, sizeof(reply) - 1,
				     &out) == IpmEap1StatusInvalidReply);
	Assert(out.status == IpmEap1Unknown && session.pending_sequence == 1);
	Assert(ipm_eap1_status_accept(&session, server, reply, sizeof(reply),
				     &out) == IpmEap1StatusOk);
	Assert(out.status == IpmEap1Ok && out.value.data == reply + 26 && out.value.len == 3);
	Assert(ipm_eap1_status_accept(&session, server, reply, sizeof(reply),
				     &out) == IpmEap1StatusNoPending);
}

static void test_cancel_and_sequence_exhaustion(void) {
	ipm_eap1_status_session_t session;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	const ipm_eap1_status_query_t query = {UINT64_MAX, UINT64_MAX, true, UINT64_MAX};
	uint8_t request[IpmEap1StatusFrameCapacity] = {0};
	size_t size = 0;
	Assert(ipm_eap1_status_begin(&session, &query, request, sizeof(request) - 1,
				    &size) == IpmEap1StatusBufferTooSmall);
	Assert(size == 0 && request[0] == 0 && session.pending_sequence == 0);
	Assert(ipm_eap1_status_begin(&session, &query, request, sizeof(request),
				    &size) == IpmEap1StatusOk);
	Assert(size == sizeof(request));
	ipm_eap1_status_cancel(&session);
	Assert(ipm_eap1_status_begin(&session, &query, request, sizeof(request),
				    &size) == IpmEap1StatusOk);
	ipm_frame_header_t header = {0};
	Assert(ipm_decode_frame(IpmFrameEap1Request, request, size, &header) == IpmFrameOk);
	Assert(header.sequence == 2);

	ipm_eap1_status_cancel(&session);
	session.next_sequence = UINT64_MAX;
	Assert(ipm_eap1_status_begin(&session, &query, request, sizeof(request),
				    &size) == IpmEap1StatusOk);
	ipm_eap1_status_cancel(&session);
	Assert(ipm_eap1_status_begin(&session, &query, request, sizeof(request),
				    &size) == IpmEap1StatusSequenceExhausted);
}

int main(void) {
	RunTest(test_status_round_trip);
	RunTest(test_cancel_and_sequence_exhaustion);
	return ipm_test_end();
}
