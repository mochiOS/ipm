/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_LINK_H
#define IPM_BOOT_LINK_H

#include "boot_modules.h"
#include "cbor.h"

enum { MaxBootModules = 64 };

typedef struct ipm_boot_module {
	ipm_cbor_span_t name;
	uint16_t version[3];
	const uint8_t *digest;
	ipm_cbor_reader_t definitions;
} ipm_boot_module_t;

typedef struct ipm_boot_set {
	ipm_boot_module_t modules[MaxBootModules];
	uint8_t order[MaxBootModules];
	size_t count;
} ipm_boot_set_t;

/* The set borrows the immutable, authenticated image until initial validation ends. */
ipm_boot_result_t ipm_link_boot_modules(const uint8_t *image, size_t size, ipm_boot_set_t *set);

#endif
