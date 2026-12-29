/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "eap1_status.h"
#include "framework/test.h"
#include "framework/invalid_cbor.h"
#include "../src/mapping_delivery.h"
#include "../src/mapping_view.h"
#include "../src/wire_write.h"

#include <string.h>

static const ipm_eap1_peer_t server = {.endpoint = 5, .generation = 9};
static const ipm_eap1_status_query_t control = {.id = 1, .generation = 1};

static void test_status_round_trip(void) {
	const uint8_t selector[] = {0x82, 0x82, 1, 1, 0xf6};
	const uint8_t reply[] = {
		'E', 'A', 'P', '1', 1, 0, 0, 0, IpmEap1Reply, 0, 0, 0,
		11, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
		0x82, 0, 0x84, 0x82, 1, 1, 0x82, 2, 1, 5, 0};
	ipm_eap1_status_session_t session;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	uint8_t request[IpmEap1StatusFrameCapacity];
	size_t size = 0;
	Assert(ipm_eap1_status_begin(&session, &control, request, sizeof(request),
				    &size) == IpmEap1StatusOk);
	ipm_frame_header_t header = {0};
	Assert(ipm_decode_frame(IpmFrameEap1Request, request, size, &header) == IpmFrameOk);
	Assert(header.kind == IpmEap1Status && header.sequence == 1);
	Assert(header.payload_len == sizeof(selector));
	Assert(memcmp(request + IpmFrameHeaderSize, selector, sizeof(selector)) == 0);
	Assert(ipm_eap1_status_begin(&session, &control, request, sizeof(request),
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
	Assert(out.status == IpmEap1Ok && out.value.data == reply + 26 && out.value.len == 9);
	Assert(ipm_eap1_status_accept(&session, server, reply, sizeof(reply),
				     &out) == IpmEap1StatusNoPending);
}

static void test_cancel_and_sequence_exhaustion(void) {
	ipm_eap1_status_session_t session;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	const ipm_eap1_status_query_t query = {UINT64_MAX, UINT64_MAX, true, UINT32_MAX};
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

static ipm_eap1_status_error_t accept(ipm_eap1_status_session_t *session,
				      const uint8_t *payload, size_t size,
				      ipm_eap1_status_reply_t *out) {
	static uint8_t reply[IpmEap1PublishFrameCapacity];
	ipm_write_frame_header(reply, 'P', IpmEap1Reply, (uint32_t)size, session->pending_sequence);
	memcpy(reply + IpmFrameHeaderSize, payload, size);
	return ipm_eap1_status_accept(session, server, reply, IpmFrameHeaderSize + size, out);
}

/* 不正な応答は待機中の要求・公開記録・呼出側の出力を一切変更しない。 */
static void reject_payload(ipm_eap1_status_session_t *session, const uint8_t *payload, size_t size) {
	uint8_t before[sizeof(*session)];
	memcpy(before, session, sizeof(before));
	ipm_eap1_status_reply_t reply = {.status = IpmEap1Unknown};
	uint8_t original[sizeof(reply)];
	memcpy(original, &reply, sizeof(original));

	Assert(accept(session, payload, size, &reply) == IpmEap1StatusInvalidReply);
	Assert(!memcmp(original, &reply, sizeof(original)));
	Assert(!memcmp(before, session, sizeof(before)));
}

static void reject_invalid_reply(ipm_eap1_status_session_t *session, const uint8_t *valid, size_t size) {
	uint8_t payload[IpmEap1PublishFrameCapacity - IpmFrameHeaderSize];
	for (unsigned form = 0; form < InvalidForms; form++) {
		const size_t n = invalid_array(payload, sizeof(payload), valid, size, form);
		reject_payload(session, payload, n);
	}

	/* 正しい外枠で値だけを切り詰めた場合と、非最短の status も調べる。 */
	for (size_t n = 0; n < size; n++) reject_payload(session, valid, n);
	payload[0] = 0x82;
	payload[1] = 0x18;
	memcpy(payload + 2, valid + 1, size - 1);
	reject_payload(session, payload, size + 1);

	const uint8_t invalid[][3] = {
		{0x82, 6, 0xf6}, {0x82, IpmEap1Denied, 0}, {0x82, IpmEap1Unknown, 0xf4}, {0x82, 0, 0x80},
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
		reject_payload(session, invalid[i], sizeof(invalid[i]));
	const uint8_t trailing[] = {0x82, IpmEap1Conflict, 0xf6, 0xf6};
	reject_payload(session, trailing, sizeof(trailing));
}

static void test_reply_envelope(void) {
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply = {.status = IpmEap1Unknown};
	uint8_t frame[IpmEap1StatusFrameCapacity];
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_status_begin(&session, &control, frame, sizeof(frame), &size) == IpmEap1StatusOk);

	const uint8_t result[] = {0x82, 0, 0x84, 0x82, 1, 1, 0x82, 2, 1, 5, 0};
	reject_invalid_reply(&session, result, sizeof(result));
	/* 別の通番では、形式不正と、値の型だけが現在の要求と違う場合を区別する。 */
	const uint8_t other[] = {0x82, 0, 0xf6};
	ipm_write_frame_header(frame, 'P', IpmEap1Reply, sizeof(other), 2);
	memcpy(frame + IpmFrameHeaderSize, other, sizeof(other));
	size = IpmFrameHeaderSize + sizeof(other);
	Assert(ipm_eap1_status_accept(&session, server, frame, size, &reply) == IpmEap1StatusWrongSequence);
	frame[size - 1] = 0xff;
	Assert(ipm_eap1_status_accept(&session, server, frame, size, &reply) == IpmEap1StatusInvalidReply);

	ipm_write_frame_header(frame, 'P', IpmEap1Reply, sizeof(result), 1);
	memcpy(frame + IpmFrameHeaderSize, result, sizeof(result));
	size = IpmFrameHeaderSize + sizeof(result);
	const uint8_t invalid[][2] = {{2, '0'}, {8, IpmEap1Observation}, {10, 1}, {16, 0}};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		uint8_t *field = &frame[invalid[i][0]];
		const uint8_t saved = *field;
		*field = invalid[i][1];
		Assert(ipm_eap1_status_accept(&session, server, frame, size, &reply) == IpmEap1StatusInvalidReply);
		*field = saved;
	}
	Assert(session.pending_sequence == 1 && reply.status == IpmEap1Unknown);
	Assert(ipm_eap1_status_accept(&session, server, frame, size, &reply) == IpmEap1StatusOk);
}

/* 別通番の値も深さを検査し、拒否後に元の要求を受理できる。 */
static void test_wrong_sequence_nested_value(void) {
	ipm_eap1_status_session_t session;
	uint8_t request[IpmEap1StatusFrameCapacity];
	size_t request_size = 0;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_status_begin(&session, &control, request, sizeof(request),
				    &request_size) == IpmEap1StatusOk);

	ipm_eap1_status_session_t before;
	memcpy(&before, &session, sizeof(before));
	ipm_eap1_status_reply_t reply = {.status = IpmEap1Unknown};
	uint8_t original[sizeof(reply)];
	memcpy(original, &reply, sizeof(original));
	uint8_t frame[IpmFrameHeaderSize + 2 + 32 + 1];
	uint8_t *payload = frame + IpmFrameHeaderSize;
	payload[0] = 0x82;
	payload[1] = IpmEap1Ok;
	memset(payload + 2, 0x81, 32);
	payload[34] = 0xf6;

	for (size_t depth = 31; depth <= 32; depth++) {
		payload[2 + depth] = 0xf6;
		ipm_write_frame_header(frame, 'P', IpmEap1Reply, (uint32_t)(3 + depth),
				       session.pending_sequence + 1);
		Assert(ipm_eap1_status_accept(&session, server, frame,
				     IpmFrameHeaderSize + 3 + depth, &reply) ==
		       (depth == 31 ? IpmEap1StatusWrongSequence : IpmEap1StatusInvalidReply));
		Assert(!memcmp(&before, &session, sizeof(session)));
		Assert(!memcmp(original, &reply, sizeof(original)));
	}

	const uint8_t denied[] = {0x82, IpmEap1Denied, 0xf6};
	Assert(accept(&session, denied, sizeof(denied), &reply) == IpmEap1StatusOk);
	Assert(reply.status == IpmEap1Denied && !session.pending_sequence);
}

static void test_command_and_view_replies(void) {
	const uint8_t plan[] = {0x88, 0x82, 1, 1, 1, 1, 0x61, 'c', 0x82, 2, 1, 0x80, 0xf6, 0x82, 3, 1};
	const uint8_t execute[] = {0x86, 0x82, 1, 1, 1, 1, 0, 1, 1};
	const uint8_t close[] = {0x84, 0x82, 3, 1, 0x82, 2, 1, 1, 0};
	const struct {
		ipm_eap1_kind_t kind;
		ipm_cbor_span_t request;
		uint8_t result;
	} commands[] = {
		{IpmEap1PlanRegister, {plan, sizeof(plan)}, 0},
		{IpmEap1Execute, {execute, sizeof(execute)}, 2},
		{IpmEap1CloseGate, {close, sizeof(close)}, 0xf6},
	};

	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	uint8_t frame[IpmEap1PublishFrameCapacity];
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		Assert(ipm_eap1_command_begin(&session, commands[i].kind, commands[i].request,
					      frame, sizeof(frame), &size) == IpmEap1StatusOk);
		const uint8_t result[] = {0x82, 0, commands[i].result};
		reject_invalid_reply(&session, result, sizeof(result));
		Assert(accept(&session, result, sizeof(result), &reply) == IpmEap1StatusOk);
		Assert(!session.pending_sequence && reply.value.len == 1 && *reply.value.data == commands[i].result);
	}

	Assert(ipm_eap1_view_acquire(&session, 5, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	const uint8_t view[] = {0x82, 0, 0x82, 5, 0x82, 3, 1};
	reject_invalid_reply(&session, view, sizeof(view));
	const uint8_t wide_ref[] = {0x82, 0, 0x82, 5, 0x98, 2, 3, 1};
	reject_payload(&session, wide_ref, sizeof(wide_ref));
	Assert(accept(&session, view, sizeof(view), &reply) == IpmEap1StatusOk);
	Assert(reply.view.id == 3 && reply.view.generation == 1);

	Assert(ipm_eap1_view_release(&session, reply.view, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	const uint8_t released[] = {0x82, 0, 0xf6};
	reject_invalid_reply(&session, released, sizeof(released));
	Assert(accept(&session, released, sizeof(released), &reply) == IpmEap1StatusOk);
}

static void test_operation_status_matches_query(void) {
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	uint8_t frame[IpmEap1StatusFrameCapacity];
	size_t size;
	ipm_eap1_status_query_t query = {1, 1, true, 0};
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_status_begin(&session, &query, frame, sizeof(frame), &size) ==
	       IpmEap1StatusInvalidArgument);
	query.step = UINT64_C(1) << 32;
	Assert(ipm_eap1_status_begin(&session, &query, frame, sizeof(frame), &size) ==
	       IpmEap1StatusInvalidArgument);
	query.step = 1;
	Assert(ipm_eap1_status_begin(&session, &query, frame, sizeof(frame), &size) ==
	       IpmEap1StatusOk);

	uint8_t operation[] = {0x82, 0, 0x86, 0x82, 1, 1, 1, 5, 3, 0xf5, 0xf6};
	reject_invalid_reply(&session, operation, sizeof(operation));
	const uint8_t invalid[][2] = {{4, 2}, {5, 2}, {6, 2}, {7, 0}, {8, 6}, {9, 0xf4}, {10, 4}};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		const size_t index = invalid[i][0];
		const uint8_t saved = operation[index];
		operation[index] = invalid[i][1];
		Assert(accept(&session, operation, sizeof(operation), &reply) ==
		       IpmEap1StatusInvalidReply);
		operation[index] = saved;
	}
	Assert(accept(&session, operation, sizeof(operation), &reply) == IpmEap1StatusOk);
}

static void test_operation_confirmation(void) {
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	const ipm_eap1_status_query_t query = {1, 1, true, 1};
	uint8_t frame[IpmEap1StatusFrameCapacity];
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);

	for (uint8_t permit = 0; permit <= 5; permit++) {
		const uint8_t spent = permit >= 2 && permit <= 4 ? 0xf5 : 0xf4;
		uint8_t operation[] = {0x82, 0, 0x86, 0x82, 1, 1, 1, 5, permit, spent, 0xf6};
		Assert(ipm_eap1_status_begin(&session, &query, frame, sizeof(frame), &size) ==
		       IpmEap1StatusOk);
		Assert(accept(&session, operation, sizeof(operation), &reply) == IpmEap1StatusOk);
		Assert(ipm_eap1_operation_confirmed(&reply, IpmEap1PlanRegister, 5) == (permit == 0));
		Assert(ipm_eap1_operation_confirmed(&reply, IpmEap1Execute, 5) == (permit == 2));
		Assert(!ipm_eap1_operation_confirmed(&reply, IpmEap1PlanRegister, 6));
		Assert(!ipm_eap1_operation_confirmed(&reply, IpmEap1Execute, 6));
		Assert(!ipm_eap1_operation_confirmed(&reply, IpmEap1CloseGate, 5));

		Assert(!reply.operation.stopping && !reply.operation.stopped);
		Assert(stopped_delivery(&reply, 5) == DeliveryUnknown);
		for (uint8_t phase = 0; phase <= 3; phase++) {
			operation[10] = phase;
			Assert(ipm_eap1_status_begin(&session, &query, frame, sizeof(frame), &size) ==
			       IpmEap1StatusOk);
			Assert(accept(&session, operation, sizeof(operation), &reply) == IpmEap1StatusOk);
			Assert(reply.operation.stopping && reply.operation.stopped == (phase == 2));
			enum mapping_delivery expected = DeliveryUnknown;
			if (phase == 2 && permit == 2) expected = DeliveryHandedOff;
			if (phase == 2 && permit == 5) expected = DeliveryCancelled;
			Assert(stopped_delivery(&reply, 5) == expected);
			Assert(stopped_delivery(&reply, 6) == DeliveryUnknown);
			Assert(!ipm_eap1_operation_confirmed(&reply, IpmEap1PlanRegister, 5));
			Assert(!ipm_eap1_operation_confirmed(&reply, IpmEap1Execute, 5));
		}
	}
}

static void reject_changed_publication(const ipm_eap1_status_session_t *pending,
				       uint8_t *state, size_t length, size_t offset, size_t count) {
	for (size_t i = offset; i < offset + count; i++) {
		ipm_eap1_status_session_t session = *pending;
		ipm_eap1_status_reply_t reply;

		state[i]++;
		Assert(accept(&session, state, length, &reply) == IpmEap1StatusOk);
		Assert(!ipm_eap1_can_append(&session));
		state[i]--;
	}
}

static void test_recover_lost_publication(void) {
	const uint8_t initial[] = {0x82, 0, 0x88, 7, 1, 0xf6, 0xf6, 0xf6, 0xf6, 0xf4, 0xf4};
	const ipm_eap1_descriptor_t descriptor = {
		.candidate = {8, 1}, .candidate_digest = {0x47},
		.projection = {9, 1}, .projection_digest = {0x54}};
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	uint8_t frame[IpmEap1PublishFrameCapacity];
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);

	const uint8_t partial[] = {0x82, 0, 0x88, 7, 1, 0xf6, 0xf6, 0x82, 1, 1, 0xf6, 0xf4, 0xf4};
	Assert(accept(&session, partial, sizeof(partial), &reply) == IpmEap1StatusInvalidReply);
	Assert(accept(&session, initial, sizeof(initial), &reply) == IpmEap1StatusOk);
	Assert(!reply.state.published && session.boot_epoch == 7);

	Assert(ipm_eap1_publish_begin(&session, 1, &descriptor, NULL, frame, sizeof(frame),
				     &size) == IpmEap1StatusOk);
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEap1Request, frame, size, &header) == IpmFrameOk);
	Assert(header.kind == IpmEap1Publish && header.sequence == 2);

	uint8_t state[81] = {0x82, 0, 0x88, 7, 2, 0x82, 8, 1, 0x58, 32, 0x47,
			     [42] = 0x82, 9, 1, 0x58, 32, 0x54, [79] = 0xf4, 0xf4};
	Assert(memcmp(frame + IpmFrameHeaderSize + 2, state + 5, 74) == 0);
	reject_invalid_reply(&session, state, sizeof(state));
	ipm_eap1_status_cancel(&session);
	Assert(ipm_eap1_publish_begin(&session, 1, &descriptor, NULL, frame, sizeof(frame),
				     &size) == IpmEap1StatusBusy);

	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, initial, sizeof(initial), &reply) == IpmEap1StatusOk);
	Assert(!reply.publication_confirmed && session.publication_unknown);

	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	reject_invalid_reply(&session, state, sizeof(state));
	state[3]++;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	state[3]--;
	/* 別の射影が先に確定した経路では、同じ版を使った差し替えを拒否する。 */
	ipm_eap1_status_session_t conflict = session;
	state[78]++;
	Assert(accept(&conflict, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!reply.publication_confirmed && conflict.publication_unknown);

	state[78]--;
	Assert(ipm_eap1_state_begin(&conflict, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&conflict, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	Assert(conflict.publication_unknown);

	/* 競合のない経路だけが公開を確認できる。 */
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(reply.publication_confirmed && !session.publication_unknown);
	Assert(reply.state.generation == 2 && reply.state.descriptor.projection.id == 9);
	Assert(!ipm_eap1_can_append(&conflict));

	/* 登録・実行後の版で、公開済みの候補と射影の両方を照合する。 */
	state[4] = 4;
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(!ipm_eap1_can_append(&session));
	reject_changed_publication(&session, state, sizeof(state), 6, 2);
	reject_changed_publication(&session, state, sizeof(state), 10, sizeof(descriptor.candidate_digest));
	reject_changed_publication(&session, state, sizeof(state), 43, 2);
	reject_changed_publication(&session, state, sizeof(state), 47, sizeof(descriptor.projection_digest));

	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!ipm_eap1_publication_matches(&session) && ipm_eap1_can_append(&session));
	state[79] = 0xf5;
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!ipm_eap1_can_append(&session));
	Assert(ipm_eap1_publish_begin(&session, 1, &descriptor, NULL, frame, sizeof(frame),
				     &size) == IpmEap1StatusWrongGeneration);
	Assert(ipm_eap1_view_acquire(&session, 1, frame, sizeof(frame),
				    &size) == IpmEap1StatusWrongGeneration);
}

static void test_logical_publication_after_reclosure(void) {
	const ipm_eap1_descriptor_t descriptor = {
		.candidate = {25, 8}, .candidate_digest = {0x47},
		.projection = {26, 8}, .projection_digest = {0x54}};
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	uint8_t frame[IpmEap1PublishFrameCapacity];
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	session.boot_epoch = 11;
	Assert(ipm_eap1_publish_begin(&session, 4, &descriptor, NULL, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	ipm_eap1_status_cancel(&session);
	Assert(!ipm_eap1_publication_matches(&session));
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);

	/* 公開の直後に再遮断された。公開済みと判明しても、両ゲートは閉じたまま。 */
	uint8_t state[83] = {0x82, 0, 0x88, 11, 5, 0x82, 0x18, 25, 8, 0x58, 32, 0x47,
			     [43] = 0x82, 0x18, 26, 8, 0x58, 32, 0x54, [81] = 0xf5, 0xf4};
	/* 公開と再遮断で版が2回進んだ場合、停止先だけを特定できる。 */
	ipm_eap1_status_session_t advanced = session;
	state[4] = 6;
	Assert(accept(&advanced, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!reply.publication_confirmed && advanced.publication_unknown);
	Assert(ipm_eap1_pending_stop_matches(&advanced) && !ipm_eap1_can_append(&advanced));
	Assert(!ipm_eap1_publication_matches(&advanced));
	advanced.observed.gate_closed = false;
	Assert(!ipm_eap1_pending_stop_matches(&advanced));
	advanced.observed.gate_closed = true;
	advanced.observed.descriptor.projection_digest[31]++;
	Assert(!ipm_eap1_pending_stop_matches(&advanced));
	state[4] = 5;

	ipm_eap1_status_session_t other = session;
	state[80]++;
	Assert(accept(&other, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(other.publication_unknown && !ipm_eap1_publication_matches(&other));
	state[80]--;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(reply.publication_confirmed && reply.state.gate_closed && ipm_eap1_publication_matches(&session));

	/* 読取り枠の取得は公開時の照合対象を変更しない。 */
	Assert(ipm_eap1_view_acquire(&session, 5, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	ipm_eap1_status_cancel(&session);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!reply.publication_confirmed && reply.state.gate_closed && ipm_eap1_publication_matches(&session));

	/* 次の再開が拒否された場合、確認済みの旧版だけを再照合できる。 */
	const uint8_t denied[] = {0x82, IpmEap1Denied, 0xf6};
	ipm_eap1_descriptor_t next = descriptor;
	next.candidate.generation++;
	next.projection.generation++;
	Assert(ipm_eap1_publish_begin(&session, 5, &next, NULL, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, denied, sizeof(denied), &reply) == IpmEap1StatusOk);
	Assert(!ipm_eap1_publication_matches(&session));
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!reply.publication_confirmed && ipm_eap1_publication_matches(&session));
	Assert(session.expected_generation == 4 && session.observed.gate_closed);
}

static void test_publication_rejection_requires_observation(void) {
	const uint8_t initial[] = {0x82, 0, 0x88, 7, 1, 0xf6, 0xf6, 0xf6, 0xf6, 0xf5, 0xf4};
	const uint8_t denied[] = {0x82, IpmEap1Denied, 0xf6};
	const uint8_t unknown[] = {0x82, IpmEap1Unknown, 0xf6};
	const ipm_eap1_descriptor_t descriptor = {.candidate = {8, 1}, .projection = {9, 1}};
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	uint8_t frame[IpmEap1PublishFrameCapacity];
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, initial, sizeof(initial), &reply) == IpmEap1StatusOk);
	Assert(ipm_eap1_publish_begin(&session, 1, &descriptor, NULL, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	ipm_eap1_status_session_t lost = session;
	Assert(accept(&lost, unknown, sizeof(unknown), &reply) == IpmEap1StatusOk);
	Assert(lost.publication_unknown && lost.expected_generation == 1);
	Assert(ipm_eap1_state_begin(&lost, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&lost, initial, sizeof(initial), &reply) == IpmEap1StatusOk);
	Assert(ipm_eap1_publish_begin(&lost, 1, &descriptor, NULL, frame, sizeof(frame), &size) == IpmEap1StatusBusy);

	Assert(accept(&session, denied, sizeof(denied), &reply) == IpmEap1StatusOk);
	Assert(!session.expected_generation && !session.publication_unknown && session.refresh_required);
	Assert(ipm_eap1_view_acquire(&session, 1, frame, sizeof(frame), &size) == IpmEap1StatusBusy);
	const uint8_t close[] = {0x84, 0x82, 9, 1, 0x82, 2, 1, 1, 0};
	const ipm_cbor_span_t stop = {.data = close, .len = sizeof(close)};
	Assert(ipm_eap1_command_begin(&session, IpmEap1Execute, stop, frame, sizeof(frame), &size) == IpmEap1StatusBusy);
	Assert(ipm_eap1_command_begin(&session, IpmEap1CloseGate, stop, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	ipm_eap1_status_cancel(&session);
	Assert(session.refresh_required);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, denied, sizeof(denied), &reply) == IpmEap1StatusOk);
	Assert(ipm_eap1_publish_begin(&session, 1, &descriptor, NULL, frame, sizeof(frame), &size) == IpmEap1StatusBusy);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, initial, sizeof(initial), &reply) == IpmEap1StatusOk);
	Assert(ipm_eap1_publish_begin(&session, 1, &descriptor, NULL, frame, sizeof(frame), &size) == IpmEap1StatusOk);
}

static void test_state_revision_and_permanent_closure(void) {
	uint8_t state[] = {0x82, 0, 0x88, 7, 3, 0xf6, 0xf6, 0xf6, 0xf6, 0xf5, 0xf4};
	uint8_t frame[IpmEap1PublishFrameCapacity];
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	size_t size;

	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	state[4] = 2;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	state[4] = 3;
	state[10] = 0xf5;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);

	/* 永久閉鎖後は、より新しい版を示す応答でも再開できない。 */
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	state[4] = 4;
	state[10] = 0xf4;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	state[10] = 0xf5;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
}

static void test_closed_gate_requires_a_new_revision(void) {
	uint8_t state[] = {0x82, 0, 0x88, 7, 3, 0xf6, 0xf6, 0xf6, 0xf6, 0xf5, 0xf4};
	uint8_t frame[IpmEap1PublishFrameCapacity];
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	size_t size;

	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);

	/* 同じ版の再開は観測済みの遮断を取り消さず、照会も消費しない。 */
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	state[9] = 0xf4;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	Assert(session.observed.gate_closed && session.observed.generation == 3);
	Assert(session.pending_sequence != 0);

	state[4] = 4;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!session.observed.gate_closed && session.observed.generation == 4);
}

static void test_ready_observation_is_single_use(void) {
	uint8_t state[] = {0x82, 0, 0x88, 7, 1, 0xf6, 0xf6, 0xf6, 0xf6, 0xf5, 0xf4};
	uint8_t frame[IpmEap1PublishFrameCapacity];
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	session.activation_pending = true;

	/* 起動番号の違う応答は準備完了の証拠にならない。 */
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	state[3] = 8;
	state[9] = 0xf4;
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	state[3] = 7;
	ipm_eap1_status_session_t lost = session;
	ipm_eap1_status_cancel(&lost);
	Assert(ipm_eap1_state_begin(&lost, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&lost, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);

	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(!session.activation_pending && !session.observed.gate_closed);
	state[9] = 0xf5;
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	state[9] = 0xf4;
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusInvalidReply);
	Assert(session.observed.gate_closed);
}

static void test_permanent_closure_preserves_stop(void) {
	const uint8_t state[] = {0x82, 0, 0x88, 7, 3, 0xf6, 0xf6, 0xf6, 0xf6, 0xf5, 0xf5};
	const uint8_t close[] = {0x84, 0x82, 9, 1, 0x82, 2, 1, 1, 0};
	const uint8_t execute[] = {0x86, 0x82, 7, 1, 1, 1, 0xf6, 0xf6, 0xf6};
	const ipm_eap1_descriptor_t descriptor = {.candidate = {8, 1}, .projection = {9, 1}};
	ipm_eap1_status_session_t session;
	ipm_eap1_status_reply_t reply;
	uint8_t frame[IpmEap1PublishFrameCapacity];
	size_t size;

	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	Assert(ipm_eap1_state_begin(&session, frame, sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(accept(&session, state, sizeof(state), &reply) == IpmEap1StatusOk);
	Assert(ipm_eap1_publish_begin(&session, 3, &descriptor, NULL, frame, sizeof(frame),
				     &size) == IpmEap1StatusBusy);
	Assert(ipm_eap1_view_acquire(&session, 3, frame, sizeof(frame), &size) == IpmEap1StatusBusy);

	const ipm_cbor_span_t issue = {.data = execute, .len = sizeof(execute)};
	const ipm_cbor_span_t stop = {.data = close, .len = sizeof(close)};
	Assert(ipm_eap1_command_begin(&session, IpmEap1Execute, issue, frame, sizeof(frame),
				     &size) == IpmEap1StatusBusy);
	Assert(session.next_sequence == 2);
	Assert(ipm_eap1_command_begin(&session, IpmEap1CloseGate, stop, frame, sizeof(frame),
				     &size) == IpmEap1StatusOk);
}

static void test_publication_reply_and_deadline(void) {
	const ipm_eap1_descriptor_t descriptor = {
		.candidate = {UINT64_MAX, UINT64_MAX},
		.projection = {UINT64_MAX - 1, UINT64_MAX}};
	ipm_eap1_deadline_t deadline = {UINT64_MAX, UINT64_MAX - 1, UINT64_MAX};
	const uint64_t revision = UINT64_MAX - 1;
	uint8_t frame[IpmEap1PublishFrameCapacity];
	ipm_eap1_status_session_t session;
	size_t size;
	Assert(ipm_eap1_status_bind(&session, server) == IpmEap1StatusOk);
	session.boot_epoch = 7;
	Assert(ipm_eap1_publish_begin(&session, revision, &descriptor, &deadline, frame,
				     sizeof(frame) - 1, &size) == IpmEap1StatusBufferTooSmall);
	Assert(!session.publication_unknown && session.next_sequence == 1);
	Assert(ipm_eap1_publish_begin(&session, revision, &descriptor, &deadline, frame,
				     sizeof(frame), &size) == IpmEap1StatusOk);
	Assert(size == sizeof(frame));
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEap1Request, frame, size, &header) == IpmFrameOk);

	uint8_t result[118] = {0x82, 0, 0x85};
	ipm_write_cbor_uint(result + 3, UINT64_MAX);
	memcpy(result + 12, frame + IpmFrameHeaderSize + 10, sizeof(result) - 12);
	ipm_eap1_status_reply_t reply;
	reject_invalid_reply(&session, result, sizeof(result));
	result[117] = 1;
	Assert(accept(&session, result, sizeof(result), &reply) == IpmEap1StatusInvalidReply);
	Assert(session.publication_unknown);
	result[117] = 0;
	Assert(accept(&session, result, sizeof(result), &reply) == IpmEap1StatusOk);
	Assert(reply.publication_confirmed && !session.publication_unknown);
}

static void test_mapping_view(void) {
	const ipm_eap1_state_t state = {
		.boot_epoch = 7, .generation = 12, .published = true, .gate_closed = true,
		.descriptor = {.candidate = {3, 1}, .projection = {4, 1}}};
	const uint8_t bytes[] = {0x81, 1};
	const ipm_cbor_span_t plan = {bytes, sizeof(bytes)};
	uint8_t row[ViewHeader + sizeof(bytes) + ViewTrailer] = {
		[0] = 7, [8] = 12, [16] = 1, [24] = 3, [32] = 1, [40] = 4, [48] = 1,
		[56] = 5, [128] = 1, [129] = 2, [130] = 2, [ViewHeader] = 0x81, 1, 9};
	struct mapping_progress first = {0};
	Assert(stopped_row(&first, &state, 1, row, sizeof(row), plan, false));
	Assert(first.last == 5 && first.cutoff == 9);

	row[56] = 9;
	for (size_t i = 0; i < sizeof(row); i++) {
		struct mapping_progress current = first;
		row[i] ^= 0x80;
		Assert(!stopped_row(&current, &state, 1, row, sizeof(row), plan, true));
		Assert(current.last == 5 && current.cutoff == 9);
		row[i] ^= 0x80;
	}
	Assert(!stopped_row(&first, &state, 1, row, sizeof(row) - 1, plan, true));
	Assert(!stopped_row(&first, &state, 1, row, UINT64_MAX, plan, true));
	struct mapping_progress current = first;
	Assert(stopped_row(&current, &state, 1, row, sizeof(row), plan, true));
	Assert(consistent_delivery(&current, DeliveryHandedOff));
	Assert(!consistent_delivery(&current, DeliveryCancelled));
	Assert(!consistent_delivery(&current, DeliveryUnknown));
	Assert(!stopped_row(&current, &state, 1, row, sizeof(row), plan, true));

	row[130] = 3;
	Assert(!stopped_row(&first, &state, 1, row, sizeof(row), plan, false));
	current = first;
	Assert(stopped_row(&current, &state, 1, row, sizeof(row), plan, true));
	Assert(!consistent_delivery(&current, DeliveryCancelled));
	Assert(consistent_delivery(&current, DeliveryHandedOff));

	row[130] = 5;
	row[56] = 0;
	Assert(!stopped_row(&current, &state, 1, row, sizeof(row), plan, true));
	Assert(!stopped_row(&first, &state, 1, row, sizeof(row), plan, true));

	/* 取消時の遮断位置は直前の発行位置に一致する。 */
	row[ViewHeader + sizeof(bytes)] = 5;
	first = (struct mapping_progress){0};
	row[56] = 5;
	row[130] = 2;
	Assert(stopped_row(&first, &state, 1, row, sizeof(row), plan, false));
	row[56] = 0;
	row[130] = 5;
	Assert(stopped_row(&first, &state, 1, row, sizeof(row), plan, true));
	Assert(consistent_delivery(&first, DeliveryCancelled));
	Assert(!consistent_delivery(&first, DeliveryHandedOff));
	Assert(!consistent_delivery(&first, DeliveryUnknown));
	Assert(!stopped_row(&first, &state, 1, row, sizeof(row), plan, false));
}

int main(void) {
	RunTest(test_mapping_view);
	RunTest(test_status_round_trip);
	RunTest(test_reply_envelope);
	RunTest(test_wrong_sequence_nested_value);
	RunTest(test_command_and_view_replies);
	RunTest(test_cancel_and_sequence_exhaustion);
	RunTest(test_operation_status_matches_query);
	RunTest(test_operation_confirmation);
	RunTest(test_recover_lost_publication);
	RunTest(test_publication_rejection_requires_observation);
	RunTest(test_logical_publication_after_reclosure);
	RunTest(test_state_revision_and_permanent_closure);
	RunTest(test_closed_gate_requires_a_new_revision);
	RunTest(test_ready_observation_is_single_use);
	RunTest(test_permanent_closure_preserves_stop);
	RunTest(test_publication_reply_and_deadline);
	return ipm_test_end();
}
