/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_CLOCK_PAGE_H
#define IPM_CLOCK_PAGE_H

#include <stddef.h>

#include "delegation.h"
#include "eap1_status.h"

#define IpmClockRequest UINT64_C(0x3f4b434f4c434145)
#define IpmClockVersion UINT64_C(0x314b434f4c434145)

typedef struct ipm_clock_page {
	uint64_t version;
	uint64_t epoch;
	uint64_t sequence;
	uint64_t ticks;
	uint64_t guarantees;
	uint64_t earliest;
	uint64_t latest;
	uint64_t boundary_delay;
	uint64_t boot_epoch;
	uint64_t recovery_epoch;
	uint64_t reserved[502];
} ipm_clock_page_t;

_Static_assert(offsetof(ipm_clock_page_t, recovery_epoch) == 72, "recovery boot epoch");
_Static_assert(sizeof(ipm_clock_page_t) == 4096, "clock page size");
_Static_assert(offsetof(ipm_clock_page_t, boot_epoch) == 64, "control boot epoch");

typedef struct ipm_clock {
	const volatile ipm_clock_page_t *page;
	uint64_t boot_epoch;
	uint64_t recovery_epoch;
	uint64_t epoch;
	uint64_t sequence;
	uint64_t sampled;
	uint64_t earliest;
	uint64_t latest;
	bool failed;
} ipm_clock_t;

/* 読み取り途中に vCPU が停止しても、別々の標本を一つの区間にしない。 */
static inline bool ipm_clock_read(ipm_clock_t *clock, ipm_delegation_time_t *time) {
	if (!clock || clock->failed || !clock->page) return false;
	const volatile ipm_clock_page_t *page = clock->page;
	const uint64_t sequence = page->sequence;
	const uint64_t boot_epoch = page->boot_epoch;
	const uint64_t recovery_epoch = page->recovery_epoch;
	const uint64_t epoch = page->epoch;
	const uint64_t guarantees = page->guarantees;
	const ipm_delegation_time_t sample = {
		epoch, page->earliest, page->latest, page->boundary_delay};

	const uint64_t version = page->version;
	if (page->sequence != sequence) return false;

	/* 起動・復旧・時計の世代を同じ標本から固定し、途中での差し替えを認めない。 */
	const bool changed = clock->epoch && (epoch != clock->epoch || boot_epoch != clock->boot_epoch ||
					      recovery_epoch != clock->recovery_epoch);
	if (version != IpmClockVersion || !boot_epoch || !epoch || !sequence ||
	    changed || sequence < clock->sequence) {
		clock->failed = true;
		return false;
	}
	clock->boot_epoch = boot_epoch;
	clock->recovery_epoch = recovery_epoch;
	clock->epoch = epoch;
	clock->sequence = sequence;

	/* 通常の起動確認では時刻保証を要求しない。 */
	if (!time) return true;
	if (guarantees != 1 || sequence == clock->sampled ||
	    sample.earliest > sample.latest || sample.earliest < clock->earliest ||
	    sample.latest < clock->latest || sample.boundary_delay > UINT64_MAX - sample.latest) {
		clock->failed = true;
		return false;
	}

	clock->sampled = sequence;
	clock->earliest = sample.earliest;
	clock->latest = sample.latest;

	*time = sample;
	return true;
}

/* 保護対象ごとに専用の読取状態を持ち、各境界で新しい標本を要求する。 */
typedef struct ipm_time_limit {
	ipm_clock_t clock;
	ipm_eap1_deadline_t deadline;
	bool closed;
} ipm_time_limit_t;

/* 要求中は時計の標本だけを更新し、参照先と許可期間は受理時のままにする。 */
typedef struct ipm_time_binding {
	const ipm_time_limit_t *limit;
	const volatile ipm_clock_page_t *page;
	ipm_eap1_deadline_t deadline;
} ipm_time_binding_t;

static inline ipm_time_binding_t ipm_time_capture(const ipm_time_limit_t *limit) {
	if (!limit) return (ipm_time_binding_t){0};
	return (ipm_time_binding_t){limit, limit->clock.page, limit->deadline};
}

static inline bool ipm_time_matches(const ipm_time_binding_t *saved, const ipm_time_limit_t *limit) {
	if (limit != saved->limit) return false;
	if (!limit) return true;

	return saved->page == limit->clock.page && saved->deadline.clock_epoch == limit->deadline.clock_epoch &&
	       saved->deadline.not_before == limit->deadline.not_before &&
	       saved->deadline.expires_at == limit->deadline.expires_at;
}

static inline bool ipm_time_permits(ipm_time_limit_t *limit) {
	if (!limit) return true;
	if (limit->closed) return false;

	ipm_delegation_time_t now;
	const ipm_eap1_deadline_t window = limit->deadline;
	if (!ipm_clock_read(&limit->clock, &now) || now.epoch != window.clock_epoch ||
	    window.not_before >= window.expires_at || now.latest >= window.expires_at) {
		limit->closed = true;
		return false;
	}

	return window.not_before <= now.earliest &&
	       now.boundary_delay < window.expires_at - now.latest;
}

#endif
