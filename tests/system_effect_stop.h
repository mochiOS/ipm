/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 発行回数は成功した変更8件と、取消済みの1件を含む照会の送出4件。 */
static void check_effect_stop(const struct system_queries *queries) {
	const ipm_ea01_control_record_t *read = query_control(queries);
	const ipm_ea01_control_record_t *write = effect_control(queries);
	if (read->phase != IpmEa01ControlStopped || write->phase != IpmEa01ControlStopped) return;

	if (!ipm_issue_stopped(read->boundary) || read->boundary.cutoff != 4 ||
	    !ipm_issue_stopped(write->boundary) || write->boundary.cutoff != 8 ||
	    !ipm_boot_effect_stopped(&queries->store) || queries->store.version != 9 ||
	    queries->ticket || queries->grant.uncertain) finish(117);

	static bool retained, retired;
	if (!retained) {
		if (queries->record.serial != 5 || queries->effect_record.serial != 14 ||
		    !queries->grant.cancelled || queries->grant.confirmed != 1 ||
		    queries->grant.issued.deliveries != 1 || queries->grant.issued.bytes != 1) finish(118);
		retained = true;
	}
	if (retired || queries->scope.retired_through != 5 || queries->effects.retired_through != 14) return;
	if (queries->record.serial || queries->effect_record.serial || queries->grant.issued.deliveries)
		finish(119);

	retired = true;
	static const char message[] = "IPM: both cutoffs and revision preserved across ACK\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
