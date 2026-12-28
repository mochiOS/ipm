/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DIRECTORY_INTERNAL_H
#define IPM_DIRECTORY_INTERNAL_H

#include "directory.h"

ipm_directory_entry_t *ipm_directory_file(const ipm_directory_t *directory, ipm_ea01_ref_t file,
					 ipm_ea01_ref_t owner);
bool ipm_directory_initial(const ipm_directory_t *directory, size_t index);
bool ipm_directory_registered(const ipm_directory_t *directory);
ipm_ea01_ref_t ipm_directory_created(void *, const ipm_ea01_submit_t *, ipm_ea01_source_t);
ipm_ea01_result_t ipm_directory_issue(void *context, const ipm_ea01_submit_t *submit);

#endif
