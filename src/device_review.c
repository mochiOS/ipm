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
	_Static_assert(16 + 5 * IpmDeviceWindowBytes == IpmDeviceReviewBody, "device review size");
	if (!last || !page || size != IpmDeviceReviewBytes || !display ||
	    !last->boot_epoch || ipm_read_le64(page + IpmDeviceReviewBody) != last->boot_epoch ||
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
	} else {
		if (!ipm_display_check_plan(policy, IpmDisplayPlanBytes, display, display_bytes))
			return false;

		/* 入力を持たない構成では、画面の共有設定より後ろは予約領域。 */
		for (size_t i = 16 + 2 * span + IpmDisplayPlanBytes; i < IpmDeviceReviewBody; ++i) {
			if (page[i]) return false;
		}
	}

	last->serial = serial;
	last->elapsed_ms = elapsed;
	return true;
}
