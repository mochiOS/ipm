/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_STORAGE_INTERNAL_H
#define IPM_STORAGE_INTERNAL_H

#include "storage.h"

bool ipm_storage_registered(const ipm_storage_t *storage);
bool ipm_storage_open(const ipm_storage_t *storage);
bool ipm_storage_current(const ipm_storage_t *storage, const ipm_storage_ticket_t *ticket);
ipm_ea01_result_t ipm_storage_read(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				    ipm_cbor_reader_t *reader, ipm_storage_ticket_t ticket);

#endif
