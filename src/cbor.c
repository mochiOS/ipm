/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "cbor.h"
#include "ipm_endian.h"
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

ipm_cbor_error_t ipm_cbor_read_bool(ipm_cbor_reader_t *reader, int *out) {
	if (reader == NULL || out == NULL || reader->buf == NULL)
		return IpmCborInvalidArgs;
	if (reader->offset >= reader->len) return IpmCborInvalidLen;

	const uint8_t byte = reader->buf[reader->offset];

	if (byte / 32 != 7) return IpmCborInvalidTypes;

	if (byte != 0xf4 && byte != 0xf5) return IpmCborInvalidByte;

	*out = (byte == 0xf5);
	reader->offset++;

	return IpmCborOk;
}

ipm_cbor_error_t ipm_cbor_read_int(ipm_cbor_reader_t *reader, int64_t *out) {
	if (reader == NULL || reader->buf == NULL || out == NULL)
		return IpmCborInvalidArgs;

	if (reader->offset >= reader->len) return IpmCborInvalidLen;

	ipm_cbor_reader_t tmp = {.buf = reader->buf,
				 .len = reader->len,
				 .offset = reader->offset + 1};
	ipm_cbor_header_t header;

	const uint8_t byte = reader->buf[reader->offset];
	header.major = byte / 32;
	header.additional = byte % 32;

	if (header.major != 0 && header.major != 1) return IpmCborInvalidTypes;

	uint64_t val = 0;
	const ipm_cbor_error_t arg_result =
		read_argument(&tmp, header.additional, &val);
	if (arg_result != IpmCborOk) return arg_result;

	if (val > INT64_MAX) return IpmCborInvalidTypes;

	int64_t value;
	if (header.major == 0)
		value = (int64_t)val;
	else
		value = -1 - (int64_t)val;

	reader->offset = tmp.offset;
	*out = value;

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
	if (reader == NULL || reader->buf == NULL || out == NULL)
		return IpmCborInvalidArgs;

	if (reader->offset >= reader->len) return IpmCborInvalidLen;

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

	size_t count;
	uint64_t minimum;
	uint64_t value;

	switch (additional) {
	case 24:
		count = 1;
		minimum = 24;

		if (remaining < count) return IpmCborInvalidLen;

		value = reader->buf[pos];
		break;

	case 25:
		count = 2;
		minimum = (uint64_t)UINT8_MAX + 1;

		if (remaining < count) return IpmCborInvalidLen;

		value = ipm_read_be16(reader->buf + pos);
		break;

	case 26:
		count = 4;
		minimum = (uint64_t)UINT16_MAX + 1;

		if (remaining < count) return IpmCborInvalidLen;

		value = ipm_read_be32(reader->buf + pos);
		break;

	case 27:
		count = 8;
		minimum = (uint64_t)UINT32_MAX + 1;

		if (remaining < count) return IpmCborInvalidLen;

		value = ipm_read_be64(reader->buf + pos);
		break;

	default: return IpmCborInvalidByte;
	}

	if (value < minimum) return IpmCborInvalidByte;

	reader->offset = pos + count;
	*out = value;

	return IpmCborOk;
}
