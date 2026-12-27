/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "cbor.h"
#include "ea01.h"
#include "reply.h"

#define IpmMaxNameLength 255u

typedef int (*field_reader_t)(ipm_cbor_reader_t *);

static int read_count(ipm_cbor_reader_t *reader, size_t expected) {
	uint64_t count;
	return ipm_cbor_read_array(reader, &count) == IpmCborOk &&
	       count == expected;
}

static int read_record(ipm_cbor_reader_t *reader,
		       const field_reader_t *fields,
		       size_t count) {
	if (!read_count(reader, count)) return 0;
	for (size_t i = 0; i < count; i++) {
		if (!fields[i](reader)) return 0;
	}
	return 1;
}

#define RECORD(reader, ...)                                             \
	read_record((reader), (const field_reader_t[]){__VA_ARGS__},    \
		    sizeof((const field_reader_t[]){__VA_ARGS__}) /    \
			    sizeof(field_reader_t))

static int read_uint(ipm_cbor_reader_t *reader) {
	uint64_t value;
	return ipm_cbor_read_uint(reader, &value) == IpmCborOk;
}

static int read_positive(ipm_cbor_reader_t *reader) {
	uint64_t value;
	return ipm_cbor_read_uint(reader, &value) == IpmCborOk && value != 0;
}

static int read_at_most(ipm_cbor_reader_t *reader, uint64_t max) {
	uint64_t value;
	return ipm_cbor_read_uint(reader, &value) == IpmCborOk && value <= max;
}

static int read_positive_u32(ipm_cbor_reader_t *reader) {
	uint64_t value;
	return ipm_cbor_read_uint(reader, &value) == IpmCborOk &&
	       value != 0 && value <= UINT32_MAX;
}

static int read_bool(ipm_cbor_reader_t *reader) {
	int value;
	return ipm_cbor_read_bool(reader, &value) == IpmCborOk;
}

static int read_null(ipm_cbor_reader_t *reader) {
	return ipm_cbor_read_null(reader) == IpmCborOk;
}

static int read_ref(ipm_cbor_reader_t *reader) {
	return read_count(reader, 2) && read_positive(reader) &&
	       read_positive(reader);
}

static int read_ref_or_null(ipm_cbor_reader_t *reader) {
	return read_null(reader) || read_ref(reader);
}

static int read_step_or_null(ipm_cbor_reader_t *reader) {
	return read_null(reader) || read_positive_u32(reader);
}

/* 固定部分は型ごとに読み、任意の値だけを外側の配列の深さから走査する。 */
static int read_nested_value(ipm_cbor_reader_t *reader, unsigned depth) {
	const size_t start = reader->offset;
	return ipm_cbor_skip_nested(reader, depth) == IpmCborOk &&
	       reader->offset - start <= IpmMaxEncodedValue;
}

static int read_value(ipm_cbor_reader_t *reader) {
	return read_nested_value(reader, 1);
}

static int read_delegated_arguments(ipm_cbor_reader_t *reader) {
	return read_nested_value(reader, 2);
}

static int read_name(ipm_cbor_reader_t *reader, ipm_cbor_span_t *name) {
	return ipm_cbor_read_text(reader, name) == IpmCborOk &&
	       name->len != 0 && name->len <= IpmMaxNameLength;
}

static int is_identifier_start(uint8_t byte) {
	return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
	       byte == '_';
}

static int read_operation_name(ipm_cbor_reader_t *reader) {
	ipm_cbor_span_t name;
	if (!read_name(reader, &name) || name.len < 3 ||
	    name.data[0] != ':' || name.data[1] != ':')
		return 0;

	size_t pos = 2;
	for (;;) {
		if (!is_identifier_start(name.data[pos++])) return 0;
		while (pos < name.len &&
		       (is_identifier_start(name.data[pos]) ||
			(name.data[pos] >= '0' && name.data[pos] <= '9')))
			pos++;
		if (pos == name.len) return 1;
		if (name.len - pos <= 2 || name.data[pos] != ':' ||
		    name.data[pos + 1] != ':')
			return 0;
		pos += 2;
	}
}

static int read_contract_name(ipm_cbor_reader_t *reader) {
	ipm_cbor_span_t name;
	if (!read_name(reader, &name)) return 0;
	for (size_t i = 0; i < name.len; i++) {
		if (name.data[i] < 0x21 || name.data[i] > 0x7e) return 0;
	}
	return 1;
}

static int read_digest(ipm_cbor_reader_t *reader) {
	ipm_cbor_span_t digest;
	return ipm_cbor_read_bytes(reader, &digest) == IpmCborOk &&
	       digest.len == 32;
}

static int read_submit(ipm_cbor_reader_t *reader) {
	uint64_t mode;
	return read_count(reader, 10) && read_ref(reader) &&
	       read_positive(reader) &&
	       ipm_cbor_read_uint(reader, &mode) == IpmCborOk && mode <= 1 &&
	       read_operation_name(reader) && read_positive_u32(reader) &&
	       read_ref(reader) && read_ref(reader) &&
	       (mode == 0 ? read_null(reader) : read_ref(reader)) &&
	       read_ref(reader) && read_value(reader);
}

static int read_delegated_mode(ipm_cbor_reader_t *reader) {
	uint64_t mode;
	return ipm_cbor_read_uint(reader, &mode) == IpmCborOk && mode == 1;
}

static int read_intended_submit(ipm_cbor_reader_t *reader) {
	return RECORD(reader, read_ref, read_positive, read_delegated_mode,
		      read_operation_name, read_positive_u32, read_ref,
		      read_ref, read_ref, read_delegated_arguments);
}

static int read_ea01_request(uint16_t kind, ipm_cbor_reader_t *reader) {
	switch (kind) {
	case IpmEa01Submit: return read_submit(reader);
	case IpmEa01Status:
		return RECORD(reader, read_ref, read_positive, read_bool);
	case IpmEa01ControlStop:
	case IpmEa01ControlStatus: return RECORD(reader, read_ref);
	case IpmEa01Delegate:
		return RECORD(reader, read_ref, read_positive, read_ref, read_ref,
			      read_ref, read_intended_submit, read_uint, read_uint,
			      read_uint);
	case IpmEa01Ack: return RECORD(reader, read_ref, read_uint);
	default: return 0;
	}
}

static int read_operation_result(ipm_cbor_reader_t *reader, unsigned depth) {
	uint64_t phase;
	uint64_t outcome;
	if (!read_count(reader, 6) || !read_ref(reader) ||
	    !read_positive(reader) ||
	    ipm_cbor_read_uint(reader, &phase) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &outcome) != IpmCborOk)
		return 0;

	switch (phase) {
	case 0:
		if (outcome != 2) return 0;
		break;
	case 1:
	case 3:
		if (outcome != 0) return 0;
		break;
	case 2:
		if (outcome != 1 && outcome != 2) return 0;
		break;
	default: return 0;
	}
	return read_at_most(reader, 12) && read_nested_value(reader, depth);
}

static int read_ea01_reply(ipm_cbor_reader_t *reader) {
	uint64_t status;
	uint64_t kind;
	if (!read_count(reader, 3) ||
	    ipm_cbor_read_uint(reader, &status) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &kind) != IpmCborOk)
		return 0;
	if (status == 1) return kind == 0 && read_null(reader);
	if (status != 0) return 0;

	switch (kind) {
	case 1: return read_operation_result(reader, 2);
	case 2:
		return read_count(reader, 2) && read_ref(reader) &&
		       read_at_most(reader, 3);
	case 3: return read_at_most(reader, 1);
	case 4:
		return read_count(reader, 2) && read_operation_result(reader, 3) &&
		       read_ref_or_null(reader);
	default: return 0;
	}
}

static int read_time_range(ipm_cbor_reader_t *reader) {
	uint64_t not_before;
	uint64_t expires_at;
	return ipm_cbor_read_uint(reader, &not_before) == IpmCborOk &&
	       ipm_cbor_read_uint(reader, &expires_at) == IpmCborOk &&
	       not_before < expires_at;
}

static int read_deadline_or_null(ipm_cbor_reader_t *reader) {
	return read_null(reader) ||
	       (read_count(reader, 3) && read_positive(reader) &&
		read_time_range(reader));
}

static int read_execution_window(ipm_cbor_reader_t *reader) {
	if (read_null(reader)) return read_null(reader) && read_null(reader);
	return read_time_range(reader) && read_positive(reader);
}

static int read_eap1_request(uint16_t kind, ipm_cbor_reader_t *reader) {
	switch (kind) {
	case IpmEap1PlanRegister:
		return RECORD(reader, read_ref, read_positive_u32, read_positive,
			      read_contract_name, read_ref, read_value, read_value,
			      read_ref);
	case IpmEap1Execute:
		return read_count(reader, 6) && read_ref(reader) &&
		       read_positive_u32(reader) && read_positive(reader) &&
		       read_execution_window(reader);
	case IpmEap1CloseGate:
		return RECORD(reader, read_ref, read_ref, read_positive,
			      read_value);
	case IpmEap1Status: return RECORD(reader, read_ref, read_step_or_null);
	case IpmEap1Publish:
		return RECORD(reader, read_positive, read_ref, read_digest,
			      read_ref, read_digest, read_deadline_or_null);
	case IpmEap1StateStatus: return read_count(reader, 0);
	case IpmEap1ViewAcquire: return RECORD(reader, read_positive);
	case IpmEap1ViewRelease: return RECORD(reader, read_ref);
	default: return 0;
	}
}

static int read_eap1_response(uint16_t kind, ipm_cbor_reader_t *reader) {
	if (kind == IpmEap1Observation)
		return RECORD(reader, read_ref, read_uint, read_positive,
			      read_uint, read_value);

	ipm_eap1_status_t status;
	return ipm_read_reply_prefix(reader, &status) &&
	       (status == IpmEap1Ok ? read_value(reader) : read_null(reader));
}

ipm_frame_error_t ipm_decode_frame(ipm_frame_endpoint_t endpoint,
				  const uint8_t *buf,
				  size_t len,
				  ipm_frame_header_t *out) {
	if (out == NULL) return IpmFrameInvalidArgument;

	ipm_frame_header_t header;
	const ipm_frame_error_t result =
		ipm_decode_frame_header(buf, len, &header);
	if (result != IpmFrameOk) return result;

	int ea01;
	int allowed_kind;
	switch (endpoint) {
	case IpmFrameEa01Request:
		ea01 = 1;
		allowed_kind = header.kind >= IpmEa01Submit &&
			       header.kind <= IpmEa01Ack &&
			       header.kind != IpmEa01Reply;
		break;
	case IpmFrameEa01Reply:
		ea01 = 1;
		allowed_kind = header.kind == IpmEa01Reply;
		break;
	case IpmFrameEap1Request:
		ea01 = 0;
		allowed_kind =
			(header.kind >= IpmEap1PlanRegister &&
			 header.kind <= IpmEap1Status) ||
			(header.kind >= IpmEap1Publish &&
			 header.kind <= IpmEap1ViewRelease);
		break;
	case IpmFrameEap1Response:
		ea01 = 0;
		allowed_kind = header.kind == IpmEap1Observation ||
			       header.kind == IpmEap1Reply;
		break;
	default: return IpmFrameInvalidArgument;
	}
	if (header.magic[2] != (ea01 ? '0' : 'P'))
		return IpmFrameWrongProtocol;
	if (!allowed_kind) return IpmFrameInvalidKind;
	if (header.payload_len > IpmFrameMaxPayload)
		return IpmFrameInvalidPayload;

	ipm_cbor_reader_t reader = {
		.buf = buf + IpmFrameHeaderSize, .len = header.payload_len};

	int valid;
	switch (endpoint) {
	case IpmFrameEa01Request:
		valid = read_ea01_request(header.kind, &reader);
		break;
	case IpmFrameEa01Reply:
		valid = read_ea01_reply(&reader);
		break;
	case IpmFrameEap1Request:
		valid = read_eap1_request(header.kind, &reader);
		break;
	case IpmFrameEap1Response:
		valid = read_eap1_response(header.kind, &reader);
		break;
	default: return IpmFrameInvalidArgument;
	}
	if (!valid || ipm_cbor_finish(&reader) != IpmCborOk)
		return IpmFrameInvalidPayload;

	*out = header;
	return IpmFrameOk;
}
