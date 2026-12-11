/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "eap1_status.h"

static bool valid_peer(ipm_eap1_peer_t peer) {
	return peer.endpoint != 0 && peer.generation != 0;
}

static size_t write_uint(uint8_t *out, uint64_t value) {
	if (value < 24) {
		out[0] = (uint8_t)value;
		return 1;
	}

	size_t width;
	if (value <= UINT8_MAX) {
		out[0] = 24;
		width = 1;
	} else if (value <= UINT16_MAX) {
		out[0] = 25;
		width = 2;
	} else if (value <= UINT32_MAX) {
		out[0] = 26;
		width = 4;
	} else {
		out[0] = 27;
		width = 8;
	}
	for (size_t i = 0; i < width; i++)
		out[1 + i] = (uint8_t)(value >> (8 * (width - i - 1)));
	return width + 1;
}

ipm_eap1_status_error_t ipm_eap1_status_bind(ipm_eap1_status_session_t *session,
					  ipm_eap1_peer_t peer) {
	if (session == NULL || !valid_peer(peer)) return IpmEap1StatusInvalidArgument;
	*session = (ipm_eap1_status_session_t){.peer = peer, .next_sequence = 1};
	return IpmEap1StatusOk;
}

ipm_eap1_status_error_t ipm_eap1_status_begin(ipm_eap1_status_session_t *session,
					   const ipm_eap1_status_query_t *query,
					   uint8_t *frame,
					   size_t capacity,
					   size_t *size) {
	if (session == NULL || query == NULL || frame == NULL || size == NULL ||
	    !valid_peer(session->peer) || query->id == 0 || query->generation == 0)
		return IpmEap1StatusInvalidArgument;
	if (session->pending_sequence != 0) return IpmEap1StatusBusy;
	const uint64_t sequence = session->next_sequence;
	if (sequence == 0) return IpmEap1StatusSequenceExhausted;

	uint8_t request[IpmEap1StatusFrameCapacity] = {
		'E', 'A', 'P', '1', 1, 0, 0, 0, IpmEap1Status, 0, 0, 0};
	size_t end = IpmFrameHeaderSize;
	request[end++] = 0x82;
	request[end++] = 0x82;
	end += write_uint(request + end, query->id);
	end += write_uint(request + end, query->generation);
	if (query->has_step)
		end += write_uint(request + end, query->step);
	else
		request[end++] = 0xf6;
	if (end > capacity) return IpmEap1StatusBufferTooSmall;

	request[12] = (uint8_t)(end - IpmFrameHeaderSize);
	for (size_t i = 0; i < 8; i++)
		request[16 + i] = (uint8_t)(sequence >> (8 * i));
	for (size_t i = 0; i < end; i++) frame[i] = request[i];

	session->pending_sequence = sequence;
	session->next_sequence = sequence + 1;
	*size = end;
	return IpmEap1StatusOk;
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
	if (ipm_decode_frame(IpmFrameEap1Response, frame, size, &header) != IpmFrameOk ||
	    header.kind != IpmEap1Reply)
		return IpmEap1StatusInvalidReply;
	if (header.sequence != session->pending_sequence) return IpmEap1StatusWrongSequence;

	ipm_cbor_reader_t reader = {
		.buf = frame + IpmFrameHeaderSize, .len = header.payload_len};
	uint64_t field;
	if (ipm_cbor_read_array(&reader, &field) != IpmCborOk ||
	    ipm_cbor_read_uint(&reader, &field) != IpmCborOk)
		return IpmEap1StatusInvalidReply;
	*out = (ipm_eap1_status_reply_t){
		.status = (ipm_eap1_status_t)field,
		.value = {reader.buf + reader.offset, reader.len - reader.offset}};
	session->pending_sequence = 0;
	return IpmEap1StatusOk;
}

void ipm_eap1_status_cancel(ipm_eap1_status_session_t *session) {
	if (session != NULL) session->pending_sequence = 0;
}
