/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "cbor.h"

#include <stdint.h>

static ipm_cbor_error_t read_byte(ipm_cbor_reader_t *reader, uint8_t *out);
static ipm_cbor_error_t read_header(ipm_cbor_reader_t *reader,
				    ipm_cbor_header_t *out);
static ipm_cbor_error_t
read_argument(ipm_cbor_reader_t *reader, uint8_t additional, uint64_t *out);

ipm_cbor_error_t ipm_cbor_read_uint(ipm_cbor_reader_t *reader, uint64_t *out) {
	if (reader == NULL || out == NULL) return IpmCborInvalidArgs;

	ipm_cbor_reader_t a = *reader;
	ipm_cbor_header_t header;

	const ipm_cbor_error_t header_result = read_header(&a, &header);
	if (header_result != IpmCborOk) return header_result;

	if (header.major != 0) return IpmCborInvalidTypes;

	uint64_t val;
	const ipm_cbor_error_t arg_result =
		read_argument(&a, header.additional, &val);
	if (arg_result != IpmCborOk) return arg_result;

	*reader = a;
	*out = val;

	return IpmCborOk;
}

ipm_cbor_error_t ipm_cbor_read_array(ipm_cbor_reader_t *reader,
				     uint64_t *count) {
	if (reader == NULL || count == NULL) return IpmCborInvalidArgs;

	ipm_cbor_reader_t a = *reader;
	ipm_cbor_header_t header;

	const ipm_cbor_error_t header_result = read_header(&a, &header);
	if (header_result != IpmCborOk) return header_result;

	if (header.major != 4) return IpmCborInvalidTypes;

	uint64_t val;
	const ipm_cbor_error_t arg_result =
		read_argument(&a, header.additional, &val);
	if (arg_result != IpmCborOk) return arg_result;

	*reader = a;
	*count = val;

	return IpmCborOk;
}

ipm_cbor_error_t ipm_cbor_read_null(ipm_cbor_reader_t *reader) {
	if (reader == NULL) return IpmCborInvalidArgs;

	ipm_cbor_reader_t tmp = *reader;
	ipm_cbor_header_t out;

	const ipm_cbor_error_t result = read_header(&tmp, &out);
	if (result != IpmCborOk) return result;

	if (out.major != 7 || out.additional != 22) return IpmCborInvalidTypes;

	*reader = tmp;

	return IpmCborOk;
}

ipm_cbor_error_t ipm_cbor_finish(const ipm_cbor_reader_t *reader) {
	if (reader == NULL || reader->buf == NULL) return IpmCborInvalidArgs;

	if (reader->len != reader->offset) return IpmCborInvalidLen;

	return IpmCborOk;
}

static ipm_cbor_error_t read_byte(ipm_cbor_reader_t *reader, uint8_t *out) {
	if (reader == NULL || reader->buf == NULL || out == NULL)
		return IpmCborInvalidArgs;

	if (reader->offset >= reader->len) return IpmCborInvalidLen;

	*out = reader->buf[reader->offset];
	reader->offset++;

	return IpmCborOk;
}

static ipm_cbor_error_t read_header(ipm_cbor_reader_t *reader,
				    ipm_cbor_header_t *out) {
	if (out == NULL) return IpmCborInvalidArgs;

	uint8_t byte = 0;

	const ipm_cbor_error_t result = read_byte(reader, &byte);
	if (result != IpmCborOk) return result;

	out->major = byte / 32;
	out->additional = byte % 32;

	return IpmCborOk;
}

static ipm_cbor_error_t read_argument(ipm_cbor_reader_t *reader,
				      const uint8_t additional,
				      uint64_t *out) {
	if (reader == NULL || reader->buf == NULL || out == NULL)
		return IpmCborInvalidArgs;

	if (reader->offset > reader->len) return IpmCborInvalidLen;

	if (additional < 24) {
		*out = additional;
		return IpmCborOk;
	}

	const size_t pos = reader->offset;
	const size_t remaining = reader->len - pos;

	const uint8_t *p;
	uint64_t value;
	uint64_t minimum;
	size_t count;

	switch (additional) {
	case 24:
		if (remaining < 1) return IpmCborInvalidLen;

		count = 1;
		minimum = 24;
		value = reader->buf[pos];
		break;

	case 25:
		if (remaining < 2) return IpmCborInvalidLen;

		count = 2;
		minimum = 256;
		p = reader->buf + pos;

		value = UINT64_C(256) * p[0] + p[1];
		break;

	case 26:
		if (remaining < 4) return IpmCborInvalidLen;

		count = 4;
		minimum = 65536;
		p = reader->buf + pos;

		value = UINT64_C(16777216) * p[0] + UINT64_C(65536) * p[1] +
			UINT64_C(256) * p[2] + p[3];
		break;

	case 27:
		if (remaining < 8) return IpmCborInvalidLen;

		count = 8;
		minimum = UINT64_C(4294967296);
		p = reader->buf + pos;

		value = UINT64_C(72057594037927936) * p[0] +
			UINT64_C(281474976710656) * p[1] +
			UINT64_C(1099511627776) * p[2] +
			UINT64_C(4294967296) * p[3] +
			UINT64_C(16777216) * p[4] + UINT64_C(65536) * p[5] +
			UINT64_C(256) * p[6] + p[7];
		break;

	default: return IpmCborInvalidByte;
	}

	if (value < minimum) return IpmCborInvalidByte;

	reader->offset = pos + count;
	*out = value;

	return IpmCborOk;
}