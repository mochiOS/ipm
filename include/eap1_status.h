/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EAP1_STATUS_H
#define IPM_EAP1_STATUS_H

#include "cbor.h"
#include "eap1.h"

#include <stdbool.h>

#define IpmEap1StatusFrameCapacity 49u
#define IpmEap1PublishFrameCapacity 168u

typedef struct ipm_eap1_peer {
	uint64_t endpoint;
	uint64_t generation;
} ipm_eap1_peer_t;

typedef struct ipm_eap1_ref {
	uint64_t id;
	uint64_t generation;
} ipm_eap1_ref_t;

typedef struct ipm_eap1_descriptor {
	ipm_eap1_ref_t candidate;
	uint8_t candidate_digest[32];
	ipm_eap1_ref_t projection;
	uint8_t projection_digest[32];
} ipm_eap1_descriptor_t;

typedef struct ipm_eap1_state {
	uint64_t boot_epoch;
	uint64_t generation;
	bool published;
	ipm_eap1_descriptor_t descriptor;
	bool gate_closed;
	bool permanent_closed;
} ipm_eap1_state_t;

typedef struct ipm_eap1_deadline {
	uint64_t clock_epoch;
	uint64_t not_before;
	uint64_t expires_at;
} ipm_eap1_deadline_t;

typedef struct ipm_eap1_status_query {
	uint64_t id;
	uint64_t generation;
	bool has_step;
	uint64_t step;
} ipm_eap1_status_query_t;

typedef struct ipm_eap1_status_session {
	ipm_eap1_peer_t peer;
	uint64_t next_sequence;
	uint64_t pending_sequence;
	ipm_eap1_kind_t pending_kind;
	ipm_eap1_status_query_t query;

	uint64_t boot_epoch;
	uint64_t expected_generation;
	uint64_t view_generation;
	ipm_eap1_descriptor_t pending_descriptor;
	ipm_eap1_state_t observed;
	bool publication_unknown;
	bool previous_confirmed;
	bool refresh_required;
	bool activation_pending;
} ipm_eap1_status_session_t;

typedef struct ipm_eap1_operation {
	uint64_t issue_epoch;
	uint8_t permit;
	bool spent;
	bool stopping;
	/* 停止要求の受理と、旧アクセスの停止完了を区別する。 */
	bool stopped;
} ipm_eap1_operation_t;

typedef struct ipm_eap1_status_reply {
	ipm_eap1_status_t status;
	ipm_cbor_span_t value;
	ipm_eap1_state_t state;
	ipm_eap1_operation_t operation;
	ipm_eap1_ref_t view;
	bool publication_confirmed;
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

bool ipm_eap1_operation_confirmed(const ipm_eap1_status_reply_t *reply,
				  ipm_eap1_kind_t kind, uint64_t issue_epoch);

/* PLAN_REGISTER, EXECUTE and CLOSE_GATE share the protected sequence space. */
ipm_eap1_status_error_t ipm_eap1_command_begin(ipm_eap1_status_session_t *session,
					      ipm_eap1_kind_t kind,
					      ipm_cbor_span_t payload,
					      uint8_t *frame,
					      size_t capacity,
					      size_t *size);

ipm_eap1_status_error_t ipm_eap1_status_begin(ipm_eap1_status_session_t *session,
					   const ipm_eap1_status_query_t *query,
					   uint8_t *frame,
					   size_t capacity,
					   size_t *size);

ipm_eap1_status_error_t ipm_eap1_state_begin(ipm_eap1_status_session_t *session,
					    uint8_t *frame,
					    size_t capacity,
					    size_t *size);

/* Read STATE_STATUS once to bind the boot epoch before publishing. */
ipm_eap1_status_error_t ipm_eap1_publish_begin(ipm_eap1_status_session_t *session,
					      uint64_t expected_generation,
					      const ipm_eap1_descriptor_t *descriptor,
					      const ipm_eap1_deadline_t *deadline,
					      uint8_t *frame,
					      size_t capacity,
					      size_t *size);

ipm_eap1_status_error_t ipm_eap1_view_acquire(ipm_eap1_status_session_t *session,
					     uint64_t expected_generation,
					     uint8_t *frame,
					     size_t capacity,
					     size_t *size);

ipm_eap1_status_error_t ipm_eap1_view_release(ipm_eap1_status_session_t *session,
					     ipm_eap1_ref_t view,
					     uint8_t *frame,
					     size_t capacity,
					     size_t *size);

/* A successful result borrows the validated value from the reply frame. */
ipm_eap1_status_error_t ipm_eap1_status_accept(ipm_eap1_status_session_t *session,
					    ipm_eap1_peer_t peer,
					    const uint8_t *frame,
					    size_t size,
					    ipm_eap1_status_reply_t *out);

/* 最後に確定した公開と観測結果の一致を確認する。現在の利用可否は gate_closed で別に判定する。 */
bool ipm_eap1_publication_matches(const ipm_eap1_status_session_t *session);

/* 公開応答を失い、さらに版が進んだ場合の停止先の照合に限る。発行許可には使わない。 */
bool ipm_eap1_pending_stop_matches(const ipm_eap1_status_session_t *session);

/* 登録と実行で版が進んでも、直前に確定した公開にだけ追記できる。 */
bool ipm_eap1_can_append(const ipm_eap1_status_session_t *session);

/* Losing a PUBLISH reply keeps the candidate pinned until STATE_STATUS matches. */
void ipm_eap1_status_cancel(ipm_eap1_status_session_t *session);

#endif
