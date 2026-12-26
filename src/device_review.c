/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device_review.h"
#include "input.h"
#include "display.h"
#include "ipm_endian.h"

/* mBoot の検査開始時刻の差。前回の応答にかかった時間は加算しない。 */
enum { ReviewIntervalMs = 5000, ReviewTimeoutMs = 2 * ReviewIntervalMs };

/* 両機器と共有先を一括で検査する。どれか一つでも拒否したら前回の記録を保つ。 */
bool ipm_device_review(ipm_device_review_t *last, const uint8_t *page, size_t size,
		       const ipm_device_lease_t *display, const ipm_device_lease_t *input,
		       size_t display_bytes) {
	const size_t span = IpmDeviceWindowBytes;
	const size_t required = 16 + (input ? 5 * span : 2 * span + IpmDisplayPlanBytes);
	if (!last || !page || size < required || !display ||
	    display->contract.profile.id != IpmDisplayProfile || last->serial == UINT64_MAX)
		return false;

	const uint64_t serial = ipm_read_le64(page);
	const uint64_t elapsed = ipm_read_le64(page + 8);
	if (serial != last->serial + 1 || elapsed <= last->elapsed_ms) return false;

	const uint64_t interval = elapsed - last->elapsed_ms;
	if (interval < ReviewIntervalMs || interval >= ReviewTimeoutMs) return false;

	const uint8_t *policy = page + 16;
	if (!ipm_device_recheck_window(display, policy, policy + span, span, elapsed))
		return false;

	policy += 2 * span;
	if (input) {
		if (display->contract.expires != input->contract.expires ||
		    !ipm_device_recheck_window(input, policy, policy + span, span, elapsed) ||
		    !ipm_input_check_plans(policy + 2 * span, span, display, input, display_bytes))
			return false;
	} else if (!ipm_display_check_plan(policy, IpmDisplayPlanBytes, display, display_bytes)) {
		return false;
	}

	*last = (ipm_device_review_t){.serial = serial, .elapsed_ms = elapsed};
	return true;
}
