/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EAP1_STATUS_H
#define IPM_EAP1_STATUS_H

#include "cbor.h"
#include "eap1.h"

#include <stdbool.h>

#define IpmEap1StatusFrameCapacity 53u

typedef struct ipm_eap1_peer {
	uint64_t endpoint;
	uint64_t generation;
} ipm_eap1_peer_t;

typedef struct ipm_eap1_status_session {
	ipm_eap1_peer_t peer;
	uint64_t next_sequence;
	uint64_t pending_sequence;
} ipm_eap1_status_session_t;

typedef struct ipm_eap1_status_query {
	uint64_t id;
	uint64_t generation;
	bool has_step;
	uint64_t step;
} ipm_eap1_status_query_t;

typedef struct ipm_eap1_status_reply {
	ipm_eap1_status_t status;
	ipm_cbor_span_t value;
} ipm_eap1_status_reply_t;

typedef enum ipm_eap1_status_error {
	IpmEap1StatusOk,
	IpmEap1StatusInvalidArgument,
	IpmEap1StatusBusy,
	IpmEap1StatusNoPending,
	IpmEap1StatusSequenceExhausted,
	IpmEap1StatusBufferTooSmall,
	IpmEap1StatusWrongEndpoint,
	IpmEap1StatusWrongGeneration,
	IpmEap1StatusWrongSequence,
	IpmEap1StatusInvalidReply,
} ipm_eap1_status_error_t;

/* Peer metadata comes from the protected transport. Bind once per generation. */
ipm_eap1_status_error_t ipm_eap1_status_bind(ipm_eap1_status_session_t *session,
					  ipm_eap1_peer_t peer);
ipm_eap1_status_error_t ipm_eap1_status_begin(ipm_eap1_status_session_t *session,
					   const ipm_eap1_status_query_t *query,
					   uint8_t *frame,
					   size_t capacity,
					   size_t *size);
/* A successful result borrows the validated value from the reply frame. */
ipm_eap1_status_error_t ipm_eap1_status_accept(ipm_eap1_status_session_t *session,
					    ipm_eap1_peer_t peer,
					    const uint8_t *frame,
					    size_t size,
					    ipm_eap1_status_reply_t *out);
void ipm_eap1_status_cancel(ipm_eap1_status_session_t *session);

#endif
