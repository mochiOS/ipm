/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DIRECTORY_INTERNAL_H
#define IPM_DIRECTORY_INTERNAL_H

#include "directory.h"

bool ipm_directory_registered(const ipm_directory_t *directory);
ipm_ea01_result_t ipm_directory_issue(void *context, const ipm_ea01_submit_t *submit);

#endif
