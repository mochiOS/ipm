/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "abi/reply.h"
#include "eap1_status.h"
#include "wire_write.h"

static bool valid_peer(ipm_eap1_peer_t peer) {
	return peer.endpoint != 0 && peer.generation != 0;
}

ipm_eap1_status_error_t ipm_eap1_status_bind(ipm_eap1_status_session_t *session,
					  ipm_eap1_peer_t peer) {
	if (session == NULL || !valid_peer(peer)) return IpmEap1StatusInvalidArgument;
	*session = (ipm_eap1_status_session_t){.peer = peer, .next_sequence = 1};
	return IpmEap1StatusOk;
}

static bool valid_ref(ipm_eap1_ref_t ref) {
	return ref.id != 0 && ref.generation != 0;
}

static size_t write_ref(uint8_t *out, ipm_eap1_ref_t ref) {
	out[0] = 0x82;
	size_t end = 1 + ipm_write_cbor_uint(out + 1, ref.id);
	return end + ipm_write_cbor_uint(out + end, ref.generation);
}

static size_t write_digest(uint8_t *out, const uint8_t digest[32]) {
	out[0] = 0x58;
	out[1] = 32;
	for (size_t i = 0; i < 32; i++) out[2 + i] = digest[i];
	return 34;
}

static ipm_eap1_status_error_t begin(ipm_eap1_status_session_t *session,
				     ipm_eap1_kind_t kind,
				     const uint8_t *payload, size_t length,
				     uint8_t *frame, size_t capacity, size_t *size) {
	if (session == NULL || !valid_peer(session->peer) || frame == NULL || size == NULL)
		return IpmEap1StatusInvalidArgument;
	if (session->pending_sequence != 0) return IpmEap1StatusBusy;
	if (session->next_sequence == 0) return IpmEap1StatusSequenceExhausted;
	if (payload == NULL || length > IpmFrameMaxPayload) return IpmEap1StatusInvalidArgument;
	if (IpmFrameHeaderSize + length > capacity) return IpmEap1StatusBufferTooSmall;

	ipm_write_frame_header(frame, 'P', (uint16_t)kind, (uint32_t)length, session->next_sequence);
	for (size_t i = 0; i < length; i++) frame[IpmFrameHeaderSize + i] = payload[i];

	if (kind == IpmEap1PlanRegister || kind == IpmEap1Execute || kind == IpmEap1CloseGate) {
		ipm_frame_header_t header;
		if (ipm_decode_frame(IpmFrameEap1Request, frame, IpmFrameHeaderSize + length,
				     &header) != IpmFrameOk)
			return IpmEap1StatusInvalidArgument;
	}

	session->pending_kind = kind;
	session->pending_sequence = session->next_sequence++;
	*size = IpmFrameHeaderSize + length;
	return IpmEap1StatusOk;
}

static bool publication_blocked(const ipm_eap1_status_session_t *session) {
	return session->publication_unknown || session->refresh_required || session->observed.permanent_closed;
}

ipm_eap1_status_error_t ipm_eap1_command_begin(ipm_eap1_status_session_t *session,
					      ipm_eap1_kind_t kind,
					      ipm_cbor_span_t payload,
					      uint8_t *frame,
					      size_t capacity,
					      size_t *size) {
	if (kind != IpmEap1PlanRegister && kind != IpmEap1Execute && kind != IpmEap1CloseGate)
		return IpmEap1StatusInvalidArgument;
	if (session && kind != IpmEap1CloseGate && publication_blocked(session))
		return IpmEap1StatusBusy;
	return begin(session, kind, payload.data, payload.len, frame, capacity, size);
}

ipm_eap1_status_error_t ipm_eap1_status_begin(ipm_eap1_status_session_t *session,
					   const ipm_eap1_status_query_t *query,
					   uint8_t *frame,
					   size_t capacity,
					   size_t *size) {
	if (query == NULL || query->id == 0 || query->generation == 0 ||
	    (query->has_step && (query->step == 0 || query->step > UINT32_MAX)))
		return IpmEap1StatusInvalidArgument;

	uint8_t request[IpmEap1StatusFrameCapacity - IpmFrameHeaderSize];
	size_t end = 0;
	request[end++] = 0x82;
	end += write_ref(request + end, (ipm_eap1_ref_t){query->id, query->generation});
	if (query->has_step)
		end += ipm_write_cbor_uint(request + end, query->step);
	else
		request[end++] = 0xf6;

	const ipm_eap1_status_error_t result =
		begin(session, IpmEap1Status, request, end, frame, capacity, size);
	if (result == IpmEap1StatusOk) session->query = *query;
	return result;
}

ipm_eap1_status_error_t ipm_eap1_state_begin(ipm_eap1_status_session_t *session,
					    uint8_t *frame,
					    size_t capacity,
					    size_t *size) {
	const uint8_t request[] = {0x80};
	return begin(session, IpmEap1StateStatus, request, sizeof(request), frame, capacity, size);
}

ipm_eap1_status_error_t ipm_eap1_publish_begin(ipm_eap1_status_session_t *session,
					      uint64_t expected_generation,
					      const ipm_eap1_descriptor_t *descriptor,
					      const ipm_eap1_deadline_t *deadline,
					      uint8_t *frame,
					      size_t capacity,
					      size_t *size) {
	if (session == NULL || session->boot_epoch == 0 || descriptor == NULL ||
	    expected_generation == 0 || expected_generation == UINT64_MAX ||
	    !valid_ref(descriptor->candidate) || !valid_ref(descriptor->projection))
		return IpmEap1StatusInvalidArgument;
	if (publication_blocked(session))
		return IpmEap1StatusBusy;
	if (expected_generation < session->observed.generation) return IpmEap1StatusWrongGeneration;
	if (deadline != NULL && (deadline->clock_epoch == 0 ||
				 deadline->not_before >= deadline->expires_at))
		return IpmEap1StatusInvalidArgument;

	uint8_t request[IpmEap1PublishFrameCapacity - IpmFrameHeaderSize];
	size_t end = 0;
	request[end++] = 0x86;
	end += ipm_write_cbor_uint(request + end, expected_generation);
	end += write_ref(request + end, descriptor->candidate);
	end += write_digest(request + end, descriptor->candidate_digest);
	end += write_ref(request + end, descriptor->projection);
	end += write_digest(request + end, descriptor->projection_digest);
	if (deadline == NULL) {
		request[end++] = 0xf6;
	} else {
		request[end++] = 0x83;
		end += ipm_write_cbor_uint(request + end, deadline->clock_epoch);
		end += ipm_write_cbor_uint(request + end, deadline->not_before);
		end += ipm_write_cbor_uint(request + end, deadline->expires_at);
	}

	const ipm_eap1_status_error_t result =
		begin(session, IpmEap1Publish, request, end, frame, capacity, size);
	if (result == IpmEap1StatusOk) {
		session->previous_confirmed = ipm_eap1_publication_matches(session);
		session->expected_generation = expected_generation;
		session->pending_descriptor = *descriptor;
		session->publication_unknown = true;
	}
	return result;
}

ipm_eap1_status_error_t ipm_eap1_view_acquire(ipm_eap1_status_session_t *session,
					     uint64_t expected_generation,
					     uint8_t *frame,
					     size_t capacity,
					     size_t *size) {
	if (session == NULL || expected_generation == 0) return IpmEap1StatusInvalidArgument;
	if (publication_blocked(session))
		return IpmEap1StatusBusy;
	if (expected_generation < session->observed.generation) return IpmEap1StatusWrongGeneration;

	uint8_t request[10] = {0x81};
	const size_t end = 1 + ipm_write_cbor_uint(request + 1, expected_generation);
	const ipm_eap1_status_error_t result =
		begin(session, IpmEap1ViewAcquire, request, end, frame, capacity, size);
	if (result == IpmEap1StatusOk) session->view_generation = expected_generation;
	return result;
}

ipm_eap1_status_error_t ipm_eap1_view_release(ipm_eap1_status_session_t *session,
					     ipm_eap1_ref_t view,
					     uint8_t *frame,
					     size_t capacity,
					     size_t *size) {
	if (!valid_ref(view)) return IpmEap1StatusInvalidArgument;

	uint8_t request[20] = {0x81};
	const size_t end = 1 + write_ref(request + 1, view);
	return begin(session, IpmEap1ViewRelease, request, end, frame, capacity, size);
}

static bool read_array(ipm_cbor_reader_t *reader, uint64_t expected) {
	uint64_t count;
	return ipm_cbor_read_array(reader, &count) == IpmCborOk && count == expected;
}

static bool read_positive(ipm_cbor_reader_t *reader, uint64_t *value) {
	return ipm_cbor_read_uint(reader, value) == IpmCborOk && *value != 0;
}

static bool read_ref(ipm_cbor_reader_t *reader, ipm_eap1_ref_t *ref) {
	return read_array(reader, 2) && read_positive(reader, &ref->id) &&
	       read_positive(reader, &ref->generation);
}

static bool read_digest(ipm_cbor_reader_t *reader, uint8_t digest[32]) {
	ipm_cbor_span_t bytes;
	if (ipm_cbor_read_bytes(reader, &bytes) != IpmCborOk || bytes.len != 32)
		return false;
	for (size_t i = 0; i < 32; i++) digest[i] = bytes.data[i];
	return true;
}

static bool read_descriptor(ipm_cbor_reader_t *reader, ipm_eap1_descriptor_t *descriptor) {
	return read_ref(reader, &descriptor->candidate) &&
	       read_digest(reader, descriptor->candidate_digest) &&
	       read_ref(reader, &descriptor->projection) &&
	       read_digest(reader, descriptor->projection_digest);
}

static bool same_descriptor(const ipm_eap1_descriptor_t *a, const ipm_eap1_descriptor_t *b) {
	if (a->candidate.id != b->candidate.id ||
	    a->candidate.generation != b->candidate.generation ||
	    a->projection.id != b->projection.id ||
	    a->projection.generation != b->projection.generation)
		return false;

	for (size_t i = 0; i < 32; i++) {
		if (a->candidate_digest[i] != b->candidate_digest[i] ||
		    a->projection_digest[i] != b->projection_digest[i])
			return false;
	}
	return true;
}

static bool matches_publication(const ipm_eap1_status_session_t *session,
				const ipm_eap1_state_t *state) {
	return session->expected_generation && session->expected_generation != UINT64_MAX && state->published &&
	       session->boot_epoch == state->boot_epoch &&
	       session->expected_generation + 1 == state->generation &&
	       same_descriptor(&session->pending_descriptor, &state->descriptor);
}

bool ipm_eap1_publication_matches(const ipm_eap1_status_session_t *session) {
	return session && session->boot_epoch && !session->publication_unknown && !session->refresh_required &&
	       matches_publication(session, &session->observed);
}

bool ipm_eap1_pending_stop_matches(const ipm_eap1_status_session_t *session) {
	if (!session || !session->publication_unknown || session->pending_sequence ||
	    session->refresh_required || !session->boot_epoch || !session->expected_generation)
		return false;

	const ipm_eap1_state_t *state = &session->observed;
	return state->published && state->gate_closed && state->boot_epoch == session->boot_epoch &&
	       state->generation > session->expected_generation &&
	       same_descriptor(&session->pending_descriptor, &state->descriptor);
}

bool ipm_eap1_can_append(const ipm_eap1_status_session_t *session) {
	if (!session || session->pending_sequence || publication_blocked(session)) return false;

	const ipm_eap1_state_t *state = &session->observed;
	return session->boot_epoch && session->boot_epoch == state->boot_epoch &&
	       session->expected_generation && session->expected_generation < state->generation &&
	       state->published && !state->gate_closed &&
	       same_descriptor(&session->pending_descriptor, &state->descriptor);
}

/* 同じ起動中に観測した公開記録は巻き戻さない。版が尽きても永久閉鎖は有効。 */
static bool consistent_state(const ipm_eap1_status_session_t *session, const ipm_eap1_state_t *next) {
	const ipm_eap1_state_t *previous = &session->observed;
	if (next->generation < previous->generation ||
	    (previous->permanent_closed && !next->permanent_closed))
		return false;
	if (next->generation != previous->generation) return true;

	/* 準備中と遮断中は同じ閉鎖ビットで表される。初回 Ready 後の未公開状態だけを区別する。 */
	if (previous->gate_closed && !next->gate_closed) {
		return session->activation_pending && session->pending_sequence == 2 &&
		       session->pending_kind == IpmEap1StateStatus && !previous->published && !next->published;
	}

	return previous->published == next->published &&
	       (!next->published || same_descriptor(&previous->descriptor, &next->descriptor));
}

static bool read_state(ipm_cbor_reader_t *reader, ipm_eap1_state_t *state) {
	if (!read_array(reader, 8) || !read_positive(reader, &state->boot_epoch) ||
	    !read_positive(reader, &state->generation))
		return false;

	if (ipm_cbor_read_null(reader) == IpmCborOk) {
		for (unsigned i = 0; i < 3; i++) {
			if (ipm_cbor_read_null(reader) != IpmCborOk) return false;
		}
	} else {
		if (!read_descriptor(reader, &state->descriptor)) return false;
		state->published = true;
	}

	int closed;
	int permanent;
	if (ipm_cbor_read_bool(reader, &closed) != IpmCborOk ||
	    ipm_cbor_read_bool(reader, &permanent) != IpmCborOk || (permanent && !closed))
		return false;
	state->gate_closed = closed != 0;
	state->permanent_closed = permanent != 0;
	return true;
}

static bool read_phase(ipm_cbor_reader_t *reader, bool *stopped) {
	uint64_t phase;
	if (ipm_cbor_read_uint(reader, &phase) != IpmCborOk || phase > 3) return false;
	if (stopped) *stopped = phase == 2;
	return true;
}

bool ipm_eap1_operation_confirmed(const ipm_eap1_status_reply_t *reply,
				  ipm_eap1_kind_t kind, uint64_t issue_epoch) {
	if (reply == NULL || reply->status != IpmEap1Ok || issue_epoch == 0) return false;

	const ipm_eap1_operation_t *operation = &reply->operation;
	if (operation->issue_epoch != issue_epoch || operation->stopping) return false;
	switch (kind) {
	case IpmEap1PlanRegister: return operation->permit == 0 && !operation->spent;
	case IpmEap1Execute: return operation->permit == 2 && operation->spent;
	default: return false;
	}
}

static bool read_status(ipm_cbor_reader_t *reader, const ipm_eap1_status_query_t *query,
			ipm_eap1_operation_t *operation) {
	ipm_eap1_ref_t ref;
	uint64_t epoch;
	if (!read_array(reader, query->has_step ? 6 : 4) || !read_ref(reader, &ref) ||
	    ref.id != query->id || ref.generation != query->generation)
		return false;
	if (!query->has_step)
		return read_ref(reader, &ref) && read_positive(reader, &epoch) && read_phase(reader, NULL);

	uint64_t step;
	uint64_t permit;
	int spent;
	if (!read_positive(reader, &step) || step != query->step || !read_positive(reader, &epoch) ||
	    ipm_cbor_read_uint(reader, &permit) != IpmCborOk || permit > 5 ||
	    ipm_cbor_read_bool(reader, &spent) != IpmCborOk)
		return false;
	if (spent != (permit >= 2 && permit <= 4)) return false;

	const bool stopping = ipm_cbor_read_null(reader) != IpmCborOk;
	bool stopped = false;
	if (stopping && !read_phase(reader, &stopped)) return false;

	*operation = (ipm_eap1_operation_t){
		.issue_epoch = epoch, .permit = (uint8_t)permit, .spent = spent,
		.stopping = stopping, .stopped = stopped};
	return true;
}

static bool read_success(const ipm_eap1_status_session_t *session,
			 ipm_cbor_reader_t *reader, ipm_eap1_status_reply_t *reply) {
	uint64_t permit;
	switch (session->pending_kind) {
	case IpmEap1PlanRegister:
	case IpmEap1Execute:
		return ipm_cbor_read_uint(reader, &permit) == IpmCborOk &&
		       (permit == 2 || permit == 5 ||
			(session->pending_kind == IpmEap1PlanRegister && (permit == 0 || permit == 4)));
	case IpmEap1CloseGate: return ipm_cbor_read_null(reader) == IpmCborOk;
	case IpmEap1Status: return read_status(reader, &session->query, &reply->operation);
	case IpmEap1StateStatus:
		if (!read_state(reader, &reply->state)) return false;
		if (session->boot_epoch != 0 && reply->state.boot_epoch != session->boot_epoch)
			return false;
		reply->publication_confirmed = session->publication_unknown && matches_publication(session, &reply->state);
		return true;
	case IpmEap1Publish:
		reply->state.boot_epoch = session->boot_epoch;
		reply->state.published = true;
		if (!read_array(reader, 5) || !read_positive(reader, &reply->state.generation) ||
		    !read_descriptor(reader, &reply->state.descriptor))
			return false;
		reply->publication_confirmed = session->publication_unknown && matches_publication(session, &reply->state);
		return reply->publication_confirmed;
	case IpmEap1ViewAcquire:
		return read_array(reader, 2) && read_positive(reader, &reply->state.generation) &&
		       reply->state.generation == session->view_generation &&
		       read_ref(reader, &reply->view);
	case IpmEap1ViewRelease: return ipm_cbor_read_null(reader) == IpmCborOk;
	default: return false;
	}
}

/* 明示的な拒否では旧版を残す。照会で見ただけの記述子を自分の公開とは扱わない。 */
static void reject_publication(ipm_eap1_status_session_t *session) {
	const ipm_eap1_state_t *old = &session->observed;
	session->expected_generation = session->previous_confirmed ? old->generation - 1 : 0;
	session->pending_descriptor = session->previous_confirmed ? old->descriptor : (ipm_eap1_descriptor_t){0};
	session->publication_unknown = false;
	session->refresh_required = true;
}

/* 別の通番の成功応答には、現在の要求の型を当てはめない。 */
static bool read_reply_value(const ipm_eap1_status_session_t *session, uint64_t sequence,
			     ipm_cbor_reader_t *reader, ipm_eap1_status_reply_t *reply) {
	if (reply->status != IpmEap1Ok) return ipm_cbor_read_null(reader) == IpmCborOk;
	if (sequence != session->pending_sequence) return ipm_cbor_skip_nested(reader, 1) == IpmCborOk;

	/* 各要求の成功値は基本型と深さが固定された配列だけで構成する。 */
	return read_success(session, reader, reply);
}

ipm_eap1_status_error_t ipm_eap1_status_accept(ipm_eap1_status_session_t *session,
					    ipm_eap1_peer_t peer,
					    const uint8_t *frame,
					    size_t size,
					    ipm_eap1_status_reply_t *out) {
	if (session == NULL || frame == NULL || out == NULL ||
	    !valid_peer(session->peer))
		return IpmEap1StatusInvalidArgument;
	if (session->pending_sequence == 0) return IpmEap1StatusNoPending;
	if (peer.endpoint != session->peer.endpoint) return IpmEap1StatusWrongEndpoint;
	if (peer.generation != session->peer.generation) return IpmEap1StatusWrongGeneration;

	ipm_frame_header_t header;
	if (ipm_decode_frame_header(frame, size, &header) != IpmFrameOk ||
	    header.magic[2] != 'P' || header.kind != IpmEap1Reply || header.payload_len > IpmFrameMaxPayload)
		return IpmEap1StatusInvalidReply;

	ipm_cbor_reader_t reader = {.buf = frame + IpmFrameHeaderSize, .len = header.payload_len};
	ipm_eap1_status_reply_t reply = {0};
	if (!ipm_read_reply_prefix(&reader, &reply.status)) return IpmEap1StatusInvalidReply;
	reply.value = (ipm_cbor_span_t){reader.buf + reader.offset, reader.len - reader.offset};
	if (!read_reply_value(session, header.sequence, &reader, &reply) ||
	    ipm_cbor_finish(&reader) != IpmCborOk)
		return IpmEap1StatusInvalidReply;
	if (header.sequence != session->pending_sequence) return IpmEap1StatusWrongSequence;

	if (reply.status == IpmEap1Ok) {
		if (session->pending_kind == IpmEap1StateStatus || session->pending_kind == IpmEap1Publish) {
			if (!consistent_state(session, &reply.state))
				return IpmEap1StatusInvalidReply;
			session->observed = reply.state;
			session->boot_epoch = reply.state.boot_epoch;
		}
		if (session->pending_kind == IpmEap1StateStatus) session->refresh_required = false;
		if (reply.publication_confirmed) session->publication_unknown = false;
	} else if (session->pending_kind == IpmEap1Publish && reply.status != IpmEap1Unknown) {
		reject_publication(session);
	}

	session->activation_pending = false;
	*out = reply;
	session->pending_sequence = 0;
	return IpmEap1StatusOk;
}

void ipm_eap1_status_cancel(ipm_eap1_status_session_t *session) {
	if (session == NULL) return;
	session->pending_sequence = 0;
	session->activation_pending = false;
}
