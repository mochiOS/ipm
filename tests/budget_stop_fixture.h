/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 署名済み規則が最後の使用権を列挙した時点で、後続フレームの到着だけを待つ。
 * 内容の受信と停止判定は通常の受信ループで行う。評価結果や燃料には触れない。 */
const ipm_fact_t *__real_ipm_enumerate(ipm_observation_t *, uint64_t, size_t);

const ipm_fact_t *__wrap_ipm_enumerate(ipm_observation_t *view, uint64_t kind, size_t position) {
	const ipm_fact_t *fact = __real_ipm_enumerate(view, kind, position);
	if (kind != IpmCapability || position != 1 || !fact || !fact->exhausted) return fact;

	const uint64_t mask = UINT64_C(1) << 11;
	if (call(WaitMailbox, mask, 0) != mask) finish(86);
	static const char queued[] = "IPM: next frame queued during policy evaluation\n";
	call(Console, (uintptr_t)queued, sizeof(queued) - 1);
	return fact;
}
