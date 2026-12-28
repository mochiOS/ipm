/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_GATE_H
#define IPM_EA01_GATE_H

#include "ea01_dispatch.h"
#include "region.h"

enum {
	IpmReceiveActive = 1,
	IpmReceiveStopping = 2,
	IpmReceiveSending = 4,
	IpmReceiveInvalidated = 8,
};

/* 一つの停止先を持つ受付枠で、停止と引き渡しの先後を確定する。 */
static inline bool ipm_ea01_begin_handoff(ipm_ea01_scope_t *scope) {
	uint8_t active = IpmReceiveActive;
	return scope->ordered_stop &&
	       __atomic_compare_exchange_n(&scope->receiving, &active, IpmReceiveActive | IpmReceiveSending,
					   false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

/* 受付枠を保持して次の引き渡しに移る。途中で受けた停止要求は消さない。 */
static inline void ipm_ea01_end_handoff(ipm_ea01_scope_t *scope) {
	__atomic_fetch_and(&scope->receiving, (uint8_t)~IpmReceiveSending, __ATOMIC_RELEASE);
}

static inline bool ipm_ea01_begin_observation(ipm_ea01_scope_t *scope) {
	uint8_t idle = 0;
	return scope->ordered_stop &&
	       __atomic_compare_exchange_n(&scope->receiving, &idle, IpmReceiveActive, false,
					   __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

/* 通常の要求と同じ受付・台帳を使い、参照先の入力も再送時に照合する。 */
size_t ipm_ea01_receive_bound(ipm_ea01_scope_t *, ipm_ea01_source_t, const uint8_t *, size_t,
			      uint8_t *, size_t, ipm_cbor_span_t);

/* 受付を初期化する前に、発行先の状態と入力が台帳や互いに重ならないことを確認する。 */
bool ipm_ea01_bind_separate(ipm_ea01_scope_t *, const ipm_ea01_scope_config_t *,
			    const ipm_region_t *, size_t);

bool ipm_ea01_independent(const ipm_ea01_scope_t *left, const ipm_ea01_scope_t *right);
void ipm_ea01_finish_receive(ipm_ea01_scope_t *scope);

/* 受信担当が切断を確認した単一の窓口で、通常の停止と同じ証拠を取得する。 */
bool ipm_ea01_disconnect(ipm_ea01_scope_t *scope);

#endif
