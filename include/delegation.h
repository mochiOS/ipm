/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DELEGATION_H
#define IPM_DELEGATION_H

#include "ea01_dispatch.h"

typedef struct ipm_delegation_time {
	uint64_t epoch;
	uint64_t earliest;
	uint64_t latest;
	uint64_t boundary_delay;
} ipm_delegation_time_t;

typedef struct ipm_delegation_request {
	ipm_ea01_ref_t principal;
	ipm_ea01_ref_t issuer_endpoint;
	uint64_t issuer_serial;
	ipm_ea01_ref_t authority;
	ipm_ea01_ref_t agent;
	ipm_ea01_ref_t scope;
	ipm_ea01_ref_t recipient;
	uint64_t epoch;
	uint64_t not_before;
	uint64_t expires_at;
	ipm_cbor_span_t intended;
} ipm_delegation_request_t;

typedef enum ipm_delegation_boundary {
	IpmDelegateCreate,
	IpmDelegateUse,
	IpmDelegateObserve,
	IpmDelegateDisclose,
	IpmDelegateIssue,
	/* 委任参照の返却とは別に、代理人への照会本文の開示を許可する。 */
	IpmDelegatePayload,
} ipm_delegation_boundary_t;

/* IPM が本人の記録に限定して設定する。委任自体の行使や参照の返却には使わない。 */
typedef struct ipm_delegation_status {
	ipm_ea01_ref_t scope;
	ipm_ea01_source_t source;
	uint64_t serial;
	uint64_t epoch;
	uint64_t not_before;
	uint64_t expires_at;
	bool revoked;
} ipm_delegation_status_t;

/* 保護された受信処理が所有する一回委任。スコープ間で直列化する。
 * 認可、時刻、発行契約を固定できない構成では接続しない。 */
typedef struct ipm_delegation {
	/* 論理変更と外部発行は消費の確定点が異なる。どちらか一方だけを登録する。 */
	const struct ipm_logical_delegation *logical;
	ipm_ea01_ref_t ref;
	ipm_ea01_ref_t issuer_scope;
	ipm_ea01_ref_t agent_scope;
	uint64_t epoch;
	uint8_t *storage;
	size_t capacity;
	/* Use は計画と予約の確定前、Issue は消費済みの同じ計画の発行直前。 */
	bool (*authorize)(void *, const ipm_delegation_request_t *, ipm_delegation_boundary_t);
	bool (*clock)(void *, ipm_delegation_time_t *);
	ipm_ea01_result_t (*issue)(void *, const ipm_delegation_request_t *,
				   const ipm_ea01_submit_t *);
	void *context;

	const ipm_delegation_status_t *issuer_status;
	const ipm_delegation_status_t *agent_status;
	ipm_delegation_request_t request;
	uint64_t last_earliest;
	uint64_t last_latest;
	bool clock_failed;
	bool consumed;
	bool reference_sent;
	bool revoked;
	/* 作成側と代理側で共有する受付枠。初期値は false。 */
	bool receiving;
} ipm_delegation_t;

#endif
