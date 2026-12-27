/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EFFECT_GATE_H
#define IPM_EFFECT_GATE_H

#include "ea01_ref.h"
#include "issue_boundary.h"

/* 受信処理が外部の配送結果を待つ間、旧世代の枠を新しい枠に読み替えない。 */
typedef struct ipm_effect_gate {
	ipm_ea01_ref_t scope, owner, recipient;
	ipm_ea01_ref_t control, target;
	uint64_t issued;
} ipm_effect_gate_t;

static inline ipm_effect_gate_t ipm_effect_gate(const ipm_ea01_scope_t *scope) {
	const ipm_ea01_scope_config_t *config = &scope->config;
	const ipm_ea01_control_record_t *record = config->controls.records;

	return (ipm_effect_gate_t){config->scope, config->owner, config->recipient,
				   record->id, record->target, record->boundary.issued};
}

static inline bool ipm_effect_gate_current(const ipm_ea01_scope_t *scope, ipm_effect_gate_t gate) {
	const ipm_ea01_scope_config_t *config = &scope->config;
	const ipm_ea01_control_record_t *record = config->controls.records;
	if (scope->query_closed || config->controls.count != 1 || !record || record->closed) return false;

	return same_ref(gate.scope, config->scope) && same_ref(gate.owner, config->owner) &&
	       same_ref(gate.recipient, config->recipient) && same_ref(gate.control, record->id) &&
	       same_ref(gate.target, record->target) && gate.issued == record->boundary.issued &&
	       ipm_issue_open(&record->boundary);
}

#endif
