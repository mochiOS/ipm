/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_QUERY_INTERNAL_H
#define IPM_QUERY_INTERNAL_H

#include "query.h"

enum {
	IpmQueryActive = 1,
	IpmQueryStopping = 2,
	IpmQuerySending = 4,
};

bool ipm_query_settle(const ipm_ea01_scope_config_t *config, size_t index);
bool ipm_query_bound(const ipm_ea01_scope_config_t *config);
ipm_ea01_result_t ipm_query_accept(const ipm_ea01_scope_config_t *config, size_t index,
				  const ipm_ea01_submit_t *submit);
void ipm_query_materialize(const ipm_ea01_scope_config_t *config, size_t index);
bool ipm_query_current(const ipm_ea01_scope_config_t *config, const ipm_query_grant_t *grant,
		       uint64_t serial, ipm_ea01_source_t source);
bool ipm_query_send(ipm_ea01_scope_t *scope, ipm_query_grant_t *grant,
		    const uint8_t *reply, size_t length);

#endif
