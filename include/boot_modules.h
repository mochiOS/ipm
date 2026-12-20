/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_MODULES_H
#define IPM_BOOT_MODULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Only for the manifest-bound image authenticated by mBoot. */
bool ipm_check_boot_modules(const uint8_t *image, size_t size);

#endif
