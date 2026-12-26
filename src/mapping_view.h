/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MAPPING_VIEW_H
#define IPM_MAPPING_VIEW_H

#include "mapping_delivery.h"
#include "ipm_endian.h"

#if __STDC_HOSTED__
#include <string.h>
#endif

enum { ViewHeader = 131, ViewTrailer = 24, ViewPlanLimit = 96 };

struct mapping_progress {
	uint64_t last;
	uint64_t cutoff;
	enum { TailPending, TailIssued, TailCancelled } tail;
};

/* 発行後に結果不明でも消費は確定している。照会で未発行に戻してはならない。 */
static inline bool consistent_delivery(const struct mapping_progress *progress, enum mapping_delivery delivery) {
	return (progress->tail == TailIssued && delivery == DeliveryHandedOff) ||
	       (progress->tail == TailCancelled && delivery == DeliveryCancelled);
}

/* 状態照会で取得した版と候補を、各行の固定ヘッダーに照合する。 */
static inline bool stopped_header(const uint8_t *row, const ipm_eap1_state_t *state, uint64_t epoch) {
	const ipm_eap1_descriptor_t *d = &state->descriptor;
	return state->published && state->gate_closed && ipm_read_le64(row) == state->boot_epoch &&
	       ipm_read_le64(row + 8) == state->generation && ipm_read_le64(row + 16) == epoch &&
	       ipm_read_le64(row + 24) == d->candidate.id && ipm_read_le64(row + 32) == d->candidate.generation &&
	       ipm_read_le64(row + 40) == d->projection.id && ipm_read_le64(row + 48) == d->projection.generation &&
	       !memcmp(row + 64, d->candidate_digest, 32) && !memcmp(row + 96, d->projection_digest, 32) &&
	       row[128] == 1 && row[129] == 2;
}

/* 最後の行だけは未発行の取消、または結果不明になり得る。停止から成功は推定しない。 */
static inline bool stopped_row(struct mapping_progress *progress, const ipm_eap1_state_t *state,
			       uint64_t epoch, const uint8_t *row, uint64_t length,
			       ipm_cbor_span_t plan, bool final) {
	if (progress->tail != TailPending) return false;
	if (!plan.len || plan.len > ViewPlanLimit || length != ViewHeader + plan.len + ViewTrailer ||
	    !stopped_header(row, state, epoch) || memcmp(row + ViewHeader, plan.data, plan.len))
		return false;

	const uint8_t *trailer = row + ViewHeader + plan.len;
	const uint64_t cutoff = ipm_read_le64(trailer);
	if (cutoff > state->generation || (progress->last && cutoff != progress->cutoff) ||
	    ipm_read_le64(trailer + 8) || ipm_read_le64(trailer + 16)) return false;

	const uint64_t issued = ipm_read_le64(row + 56);
	if (final && !issued && row[130] == 5) {
		if (progress->last != cutoff) return false;
		progress->tail = TailCancelled;
		return true;
	}
	if (issued <= progress->last || issued > cutoff || (final && issued != cutoff) ||
	    (row[130] != 2 && !(final && row[130] == 3))) return false;

	*progress = (struct mapping_progress){issued, cutoff, final ? TailIssued : TailPending};
	return true;
}

#endif
