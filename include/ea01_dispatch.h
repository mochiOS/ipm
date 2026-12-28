/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_DISPATCH_H
#define IPM_EA01_DISPATCH_H

#include "cbor.h"

#include <stdbool.h>

#define IpmEa01ReplyCapacity 60u
#define IpmEa01ReferenceReplyCapacity 78u
#define IpmEa01DelegationReplyCapacity 80u

struct ipm_delegation;
struct ipm_query;
struct ipm_query_transport;

typedef struct ipm_ea01_ref {
	uint64_t id;
	uint64_t generation;
} ipm_ea01_ref_t;

typedef struct ipm_ea01_source {
	ipm_ea01_ref_t principal;
	ipm_ea01_ref_t reply_endpoint;
} ipm_ea01_source_t;

typedef struct ipm_ea01_submit {
	uint64_t serial;
	/* 受信した端点に結び付くスコープ。引数の値からは決めない。 */
	ipm_ea01_ref_t scope;
	ipm_ea01_ref_t principal;
	ipm_ea01_ref_t authority;
	uint32_t version;
	ipm_cbor_span_t operation;
	ipm_cbor_span_t arguments;
	/* 受信時に端点と委任内容を照合した後だけ設定する。 */
	bool delegated;
} ipm_ea01_submit_t;

typedef enum ipm_ea01_phase {
	IpmEa01NotIssued,
	IpmEa01InProgress,
	IpmEa01Completed,
	IpmEa01IssuedUnknown,
} ipm_ea01_phase_t;

typedef enum ipm_ea01_outcome {
	IpmEa01OutcomeNone,
	IpmEa01OutcomeSuccess,
	IpmEa01OutcomeFailure,
} ipm_ea01_outcome_t;

typedef enum ipm_ea01_reason {
	IpmEa01ReasonNone = 0,
	IpmEa01ReasonDenied = 1,
	IpmEa01ReasonInvalid = 2,
	IpmEa01ReasonConflict = 3,
	IpmEa01ReasonEvaluationError = 4,
	IpmEa01ReasonEvaluationLimit = 5,
	IpmEa01ReasonDeviceFailure = 6,
	IpmEa01ReasonResultUnavailable = 7,
	IpmEa01ReasonResourceLimit = 8,
	IpmEa01ReasonExpired = 9,
	IpmEa01ReasonUnsupported = 10,
	IpmEa01ReasonKeyConflict = 11,
	IpmEa01ReasonScopeClosed = 12,
} ipm_ea01_reason_t;

typedef struct ipm_ea01_result {
	ipm_ea01_phase_t phase;
	ipm_ea01_outcome_t outcome;
	ipm_ea01_reason_t reason;
} ipm_ea01_result_t;

/* The handler owns policy authorization and protected issuance. */
typedef ipm_ea01_result_t (*ipm_ea01_issue_fn)(void *, const ipm_ea01_submit_t *);

typedef struct ipm_ea01_record {
	uint64_t serial;
	size_t size;
	ipm_ea01_result_t result;
	bool creates_delegation;
	bool delegated;
	/* 包絡の直後に保存した外部入力の識別情報。通信フレームには含めない。 */
	uint16_t input_size;
} ipm_ea01_record_t;

typedef enum ipm_ea01_control_phase {
	IpmEa01ControlBlocked,
	IpmEa01ControlDraining,
	IpmEa01ControlStopped,
	IpmEa01ControlQuarantined,
} ipm_ea01_control_phase_t;

/* 受信処理が世代ごとに保持する内部記録。EA01 の通番や ACK とは独立する。 */
typedef struct ipm_issue_boundary {
	uint64_t issued;
	uint64_t cutoff;
	uint8_t causes;
} ipm_issue_boundary_t;

typedef struct ipm_ea01_control_record {
	ipm_ea01_ref_t target;
	ipm_ea01_ref_t id;
	ipm_ea01_ref_t stopper;
	ipm_ea01_ref_t observer;
	bool closed;
	ipm_ea01_control_phase_t phase;
	ipm_issue_boundary_t boundary;
} ipm_ea01_control_record_t;

typedef struct ipm_ea01_controls {
	/* Reserved by the trusted core before the corresponding target is exposed. */
	ipm_ea01_control_record_t *records;
	size_t count;
	/* Must confirm that the gate is closed. May be retried if the result is lost. */
	bool (*close)(void *context, ipm_ea01_ref_t target);
	/* STOPPED requires evidence that all access for this reservation is gone. */
	ipm_ea01_control_phase_t (*observe)(void *context, ipm_ea01_ref_t target);
	void *context;
} ipm_ea01_controls_t;

typedef struct ipm_ea01_scope_config {
	ipm_ea01_ref_t scope;
	ipm_ea01_ref_t owner;
	ipm_ea01_ref_t recipient;
	ipm_ea01_record_t *records;
	size_t count;
	uint8_t *envelopes;
	size_t envelope_capacity;
	ipm_ea01_issue_fn issue;
	void *context;
	ipm_ea01_controls_t controls;
	struct ipm_delegation *delegation;
	const struct ipm_query *query;
	struct ipm_query_disclosure *disclosure;
	const struct ipm_query_transport *transport;
	/* 専用の受付では、外部に渡す参照世代を起動番号から始める。 */
	uint64_t reference_epoch;
} ipm_ea01_scope_config_t;

typedef struct ipm_ea01_scope {
	ipm_ea01_scope_config_t config;
	size_t envelope_stride;
	uint64_t retired_through;
	bool query_closed;
	/* 受信処理と固定の停止先が一つの発行境界を共有する。 */
	uint8_t receiving;
	bool ordered_stop;
	/* 新規発行だけに適用し、開示した参照を受付台帳に保存しない。 */
	ipm_ea01_ref_t (*created)(void *, const ipm_ea01_submit_t *, ipm_ea01_source_t);
} ipm_ea01_scope_t;

/* One serialized receiver owns the protected record and envelope buffers. */
bool ipm_ea01_bind(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config);

/* The protected channel supplies the principal and the endpoint used for the reply.
 * The serialized receiver consumes the frame before writing an overlapping reply. */
/* Query の値を同期送出したときは 0 を返す。呼出し側で同じ応答を送らない。 */
size_t ipm_ea01_receive(ipm_ea01_scope_t *scope,
		       ipm_ea01_source_t source,
		       const uint8_t *frame,
		       size_t size,
		       uint8_t *reply,
		       size_t capacity);

#endif
