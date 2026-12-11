/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ipm_endian.h"
#include <stdint.h>

uint16_t ipm_read_le16(const uint8_t *buf) {
	return (uint16_t)((uint32_t)buf[0] + (uint32_t)buf[1] * UINT32_C(256));
}

uint32_t ipm_read_le32(const uint8_t *buf) {
	return (uint32_t)ipm_read_le16(buf) +
	       (uint32_t)ipm_read_le16(buf + 2) * UINT32_C(65536);
}

uint64_t ipm_read_le64(const uint8_t *buf) {
	return (uint64_t)ipm_read_le32(buf) +
	       (uint64_t)ipm_read_le32(buf + 4) * UINT64_C(4294967296);
}

uint16_t ipm_read_be16(const uint8_t *buf) {
	return (uint16_t)((uint32_t)buf[1] + (uint32_t)buf[0] * UINT32_C(256));
}

uint32_t ipm_read_be32(const uint8_t *buf) {
	return (uint32_t)ipm_read_be16(buf) * UINT32_C(65536) +
	       (uint32_t)ipm_read_be16(buf + 2);
}

uint64_t ipm_read_be64(const uint8_t *buf) {
	return (uint64_t)ipm_read_be32(buf) * UINT64_C(4294967296) +
	       (uint64_t)ipm_read_be32(buf + 4);
}
