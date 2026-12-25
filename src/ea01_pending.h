/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_PENDING_H
#define IPM_EA01_PENDING_H

#include "ea01_dispatch.h"

/* 受付先が異なれば同じ要求番号でも別の操作。引数は保存済み包絡の末尾にある。 */
static inline ipm_ea01_record_t *ipm_ea01_pending(const ipm_ea01_scope_t *scope,
						 const ipm_ea01_submit_t *submit) {
	const ipm_ea01_scope_config_t *config = &scope->config;
	const size_t stride = scope->envelope_stride;
	for (size_t i = 0; i < config->count; i++) {
		ipm_ea01_record_t *record = &config->records[i];
		if (record->serial != submit->serial) continue;
		if (record->size > stride || record->size < submit->arguments.len ||
		    (record->result.phase != IpmEa01InProgress && record->result.phase != IpmEa01IssuedUnknown))
			return NULL;

		const size_t offset = i * stride + record->size - submit->arguments.len;
		return submit->arguments.data == config->envelopes + offset ? record : NULL;
	}
	return NULL;
}

#endif
