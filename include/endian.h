/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_ENDIAN_H
#define IPM_ENDIAN_H
#include <stdint.h>

uint16_t ipm_read_le16(const uint8_t *buf);
uint32_t ipm_read_le32(const uint8_t *buf);
uint64_t ipm_read_le64(const uint8_t *buf);

uint16_t ipm_read_be16(const uint8_t *buf);
uint32_t ipm_read_be32(const uint8_t *buf);
uint64_t ipm_read_be64(const uint8_t *buf);

#endif // IPM_ENDIAN_H
