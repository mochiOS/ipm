/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_CBOR_H
#define IPM_CBOR_H
#include <stddef.h>
#include <stdint.h>

typedef struct ipm_cbor_reader {
	const uint8_t *buf;
	size_t len;
	size_t offset;
} ipm_cbor_reader_t;

typedef struct ipm_cbor_header {
	uint8_t major;
	uint8_t additional;
} ipm_cbor_header_t;

typedef struct ipm_cbor_span {
	const uint8_t *data;
	size_t len;
} ipm_cbor_span_t;

/* CBOR 以外から登録する名前にも同じ UTF-8 の条件を適用する。 */
int ipm_valid_utf8(const uint8_t *data, size_t len);

typedef enum {
	IpmCborOk = 0,
	IpmCborInvalidArgs = 1,
	IpmCborInvalidLen = 2,
	IpmCborInvalidByte = 3,
	IpmCborInvalidTypes = 4,
} ipm_cbor_error_t;

ipm_cbor_error_t ipm_cbor_read_uint(ipm_cbor_reader_t *reader, uint64_t *out);
ipm_cbor_error_t ipm_cbor_read_array(ipm_cbor_reader_t *reader,
				     uint64_t *count);
ipm_cbor_error_t ipm_cbor_read_null(ipm_cbor_reader_t *reader);
ipm_cbor_error_t ipm_cbor_finish(const ipm_cbor_reader_t *reader);
ipm_cbor_error_t ipm_cbor_read_bool(ipm_cbor_reader_t *reader, int *out);
ipm_cbor_error_t ipm_cbor_read_int(ipm_cbor_reader_t *reader, int64_t *out);
ipm_cbor_error_t ipm_cbor_read_bytes(ipm_cbor_reader_t *reader,
				   ipm_cbor_span_t *out);
ipm_cbor_error_t ipm_cbor_read_text(ipm_cbor_reader_t *reader,
				  ipm_cbor_span_t *out);
ipm_cbor_error_t ipm_cbor_skip_nested(ipm_cbor_reader_t *reader, unsigned depth);
ipm_cbor_error_t ipm_cbor_skip_value(ipm_cbor_reader_t *reader);

#endif // IPM_CBOR_H
