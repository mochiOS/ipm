/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "endian.h"
#include <stdint.h>

uint16_t ipm_read_le16(const uint8_t *buf) {
	return (uint16_t)(buf[0] | ((uint16_t)buf[1] << 8));
}

uint32_t ipm_read_le32(const uint8_t *buf) {
	return (uint32_t)ipm_read_le16(buf) |
	       ((uint32_t)ipm_read_le16(buf + 2) << 16);
}

uint64_t ipm_read_le64(const uint8_t *buf) {
	return (uint64_t)ipm_read_le32(buf) |
	       ((uint64_t)ipm_read_le32(buf + 4) << 32);
}