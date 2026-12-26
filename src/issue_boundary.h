/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_ISSUE_BOUNDARY_H
#define IPM_ISSUE_BOUNDARY_H

#include "ea01_dispatch.h"

enum {
	IpmStopRequested = 1,
	IpmStopClock = 2,
	IpmStopExhausted = 4
};

/* 発行と遮断は同じ受信処理で直列化する。最初の遮断後は原因だけを追加する。 */
static inline void ipm_issue_cutoff(ipm_issue_boundary_t *boundary, uint8_t cause) {
	if (!boundary->causes) boundary->cutoff = boundary->issued;
	boundary->causes |= cause;
}

static inline bool ipm_issue_fresh(ipm_issue_boundary_t boundary) {
	return !boundary.issued && !boundary.cutoff && !boundary.causes;
}

static inline bool ipm_issue_open(const ipm_issue_boundary_t *boundary) {
	return !boundary->causes && boundary->issued != UINT64_MAX;
}

static inline bool ipm_issue_record(ipm_issue_boundary_t *boundary) {
	if (!ipm_issue_open(boundary)) return false;
	if (++boundary->issued == UINT64_MAX) ipm_issue_cutoff(boundary, IpmStopExhausted);
	return true;
}

static inline bool ipm_issue_stopped(ipm_issue_boundary_t boundary) {
	return (boundary.causes & IpmStopRequested) && boundary.cutoff == boundary.issued &&
	       !(boundary.causes & ~(IpmStopRequested | IpmStopClock | IpmStopExhausted)) &&
	       ((boundary.issued == UINT64_MAX) == !!(boundary.causes & IpmStopExhausted));
}

#endif
