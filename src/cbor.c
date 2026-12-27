/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "cbor.h"
#include "ipm_endian.h"
#include <stdint.h>

#define IpmCborMaxDepth 32u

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

int ipm_valid_utf8(const uint8_t *data, size_t len) {
	if (!data && len) return 0;
	size_t pos = 0;
	while (pos < len) {
		const uint8_t lead = data[pos++];
		if (lead < 0x80) continue;
		if (lead < 0xc2 || lead > 0xf4) return 0;

		size_t count = 1;
		if (lead >= 0xf0)
			count = 3;
		else if (lead >= 0xe0)
			count = 2;
		if (count > len - pos) return 0;

		const uint8_t first = data[pos];
		if ((lead == 0xe0 && first < 0xa0) ||
		    (lead == 0xed && first > 0x9f) ||
		    (lead == 0xf0 && first < 0x90) ||
		    (lead == 0xf4 && first > 0x8f))
			return 0;

		for (size_t i = 0; i < count; i++) {
			const uint8_t next = data[pos++];
			if (next < 0x80 || next > 0xbf) return 0;
		}
	}

	return 1;
}

static ipm_cbor_error_t read_string(ipm_cbor_reader_t *reader,
				    uint8_t major,
				    ipm_cbor_span_t *out) {
	if (reader == NULL || out == NULL) return IpmCborInvalidArgs;

	ipm_cbor_reader_t tmp = *reader;
	ipm_cbor_header_t header;
	ipm_cbor_error_t result = read_header(&tmp, &header);
	if (result != IpmCborOk) return result;
	if (header.major != major) return IpmCborInvalidTypes;

	uint64_t len;
	result = read_argument(&tmp, header.additional, &len);
	if (result != IpmCborOk) return result;
	if (len > tmp.len - tmp.offset) return IpmCborInvalidLen;

	const ipm_cbor_span_t span = {tmp.buf + tmp.offset, (size_t)len};
	if (major == 3 && !ipm_valid_utf8(span.data, span.len))
		return IpmCborInvalidByte;

	reader->offset = tmp.offset + span.len;
	*out = span;
	return IpmCborOk;
}

ipm_cbor_error_t ipm_cbor_read_bytes(ipm_cbor_reader_t *reader,
				   ipm_cbor_span_t *out) {
	return read_string(reader, 2, out);
}

ipm_cbor_error_t ipm_cbor_read_text(ipm_cbor_reader_t *reader,
				  ipm_cbor_span_t *out) {
	return read_string(reader, 3, out);
}

static ipm_cbor_error_t skip_value(ipm_cbor_reader_t *reader, unsigned depth) {
	if (reader->offset >= reader->len) return IpmCborInvalidLen;

	const uint8_t byte = reader->buf[reader->offset];
	uint64_t count;
	int64_t integer;
	int boolean;
	ipm_cbor_span_t span;
	switch (byte / 32) {
	case 0: return ipm_cbor_read_uint(reader, &count);
	case 1: return ipm_cbor_read_int(reader, &integer);
	case 2: return ipm_cbor_read_bytes(reader, &span);
	case 3: return ipm_cbor_read_text(reader, &span);
	case 4: {
		if (depth == IpmCborMaxDepth) return IpmCborInvalidLen;
		ipm_cbor_error_t result = ipm_cbor_read_array(reader, &count);
		if (result != IpmCborOk) return result;
		if (count > reader->len - reader->offset) return IpmCborInvalidLen;
		while (count > 0) {
			result = skip_value(reader, depth + 1);
			if (result != IpmCborOk) return result;
			count--;
		}
		return IpmCborOk;
	}
	case 7:
		if (byte == 0xf4 || byte == 0xf5)
			return ipm_cbor_read_bool(reader, &boolean);
		return ipm_cbor_read_null(reader);
	default: return IpmCborInvalidTypes;
	}
}

ipm_cbor_error_t ipm_cbor_skip_nested(ipm_cbor_reader_t *reader, unsigned depth) {
	if (depth > IpmCborMaxDepth) return IpmCborInvalidLen;
	if (reader == NULL || reader->buf == NULL) return IpmCborInvalidArgs;

	ipm_cbor_reader_t tmp = *reader;
	const ipm_cbor_error_t result = skip_value(&tmp, depth);
	if (result == IpmCborOk) reader->offset = tmp.offset;
	return result;
}

ipm_cbor_error_t ipm_cbor_skip_value(ipm_cbor_reader_t *reader) {
	return ipm_cbor_skip_nested(reader, 0);
}
