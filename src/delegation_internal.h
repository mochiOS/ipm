/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DELEGATION_INTERNAL_H
#define IPM_DELEGATION_INTERNAL_H

#include "delegation.h"

bool ipm_delegation_bound(const ipm_delegation_t *grant, ipm_ea01_ref_t scope);
bool ipm_delegation_create(ipm_delegation_t *grant, ipm_ea01_source_t source,
			    uint64_t serial, ipm_cbor_reader_t reader);
bool ipm_delegation_matches(const ipm_delegation_t *grant, ipm_ea01_source_t source,
			     ipm_cbor_span_t prefix, ipm_cbor_span_t suffix);
bool ipm_delegation_status_current(ipm_delegation_t *grant, const ipm_delegation_status_t *status,
				   ipm_ea01_ref_t scope, ipm_ea01_source_t source, uint64_t serial);
bool ipm_delegation_commit_ready(ipm_delegation_t *grant);
bool ipm_delegation_permits(ipm_delegation_t *grant, ipm_delegation_boundary_t boundary);
void ipm_delegation_issue(ipm_delegation_t *grant, const ipm_ea01_submit_t *submit,
			  ipm_ea01_record_t *record);

#endif
