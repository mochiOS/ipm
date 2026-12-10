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

	if (read_byte(reader, &byte) != IpmCborOk)
		return read_byte(reader, &byte);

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

	size_t count;
	uint64_t minimum;

	switch (additional) {
	case 24:
		count = 1;
		minimum = 24;
		break;

	case 25:
		count = 2;
		minimum = 256;
		break;

	case 26:
		count = 4;
		minimum = 65536;
		break;

	case 27:
		count = 8;
		minimum = UINT64_C(4294967296);
		break;

	default: return IpmCborInvalidByte;
	}

	ipm_cbor_reader_t temp = *reader;
	uint64_t value = 0;

	for (size_t i = 0; i < count; i++) {
		uint8_t byte;

		const ipm_cbor_error_t result = read_byte(&temp, &byte);

		if (result != IpmCborOk) return result;

		value = value * 256 + byte;
	}

	if (value < minimum) return IpmCborInvalidByte;

	*reader = temp;
	*out = value;

	return IpmCborOk;
}