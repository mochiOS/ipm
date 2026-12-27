/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_NAME_H
#define IPM_BOOT_NAME_H

#include "cbor.h"

#include <stdbool.h>
#include <string.h>

static inline bool ipm_boot_identifier(ipm_cbor_span_t name) {
	if (!name.len || name.len > 255) return false;
	for (size_t i = 0; i < name.len; i++) {
		const uint8_t c = name.data[i];
		if (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) continue;
		if (i == 0 || c < '0' || c > '9') return false;
	}
	return true;
}

static inline bool ipm_boot_qualified_suffix(ipm_cbor_span_t name, size_t offset) {
	if (offset >= name.len || name.len > 255) return false;
	while (offset < name.len) {
		if (name.len - offset < 3 || memcmp(name.data + offset, "::", 2) != 0) return false;
		offset += 2;
		const size_t start = offset;
		while (offset < name.len && name.data[offset] != ':') offset++;
		if (!ipm_boot_identifier((ipm_cbor_span_t){name.data + start, offset - start})) return false;
	}
	return true;
}

#endif
