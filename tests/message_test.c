/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "abi/frame.h"
#include "cbor.h"
#include "ea01.h"
#include "eap1.h"
#include "framework/test.h"

#include <stdlib.h>
#include <string.h>

#define REF 0x82, 1, 1
#define OP_NAME 0x67, ':', ':', 'e', 'a', ':', ':', 'f'

static void frame_prefix(uint8_t *frame, char protocol, uint16_t kind,
			 uint32_t len) {
	memset(frame, 0, IpmFrameHeaderSize);
	frame[0] = 'E';
	frame[1] = 'A';
	frame[2] = (uint8_t)protocol;
	frame[3] = '1';
	frame[4] = 1;
	frame[8] = (uint8_t)kind;
	frame[9] = (uint8_t)(kind >> 8);
	for (unsigned i = 0; i < 4; i++)
		frame[12 + i] = (uint8_t)(len >> (8u * i));
	frame[16] = 1;
}

static ipm_frame_error_t decode(ipm_frame_endpoint_t endpoint,
				char protocol,
				uint16_t kind,
				const uint8_t *payload,
				size_t size,
				ipm_frame_header_t *out) {
	uint8_t frame[IpmFrameHeaderSize + 128];
	if (size > sizeof(frame) - IpmFrameHeaderSize) return IpmFrameInvalidLength;
	frame_prefix(frame, protocol, kind, (uint32_t)size);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	return ipm_decode_frame(endpoint, frame, IpmFrameHeaderSize + size, out);
}

/* 本番の型別検査が受理した全ケースを、汎用の正準 CBOR 検査でも照合する。 */
static void compare_encoding(ipm_frame_endpoint_t endpoint, char protocol, uint16_t kind,
			     uint8_t *payload, size_t size, size_t index) {
	const uint8_t saved = payload[index];
	for (unsigned value = 0; value <= UINT8_MAX; value++) {
		payload[index] = (uint8_t)value;
		ipm_frame_header_t header = {.kind = 42};
		if (decode(endpoint, protocol, kind, payload, size, &header) != IpmFrameOk) {
			Assert(header.kind == 42);
			continue;
		}

		ipm_cbor_reader_t reader = {.buf = payload, .len = size};
		Assert(ipm_cbor_skip_value(&reader) == IpmCborOk);
		Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	}
	payload[index] = saved;
}

static void test_valid_messages(void) {
	const uint8_t submit[] = {0x8a, REF, 1, 0, OP_NAME, 1, REF,
				   REF, 0xf6, REF, 0x80};
	const uint8_t delegate[] = {0x89, REF, 1, REF, REF, REF,
				     0x89, REF, 1, 1, OP_NAME, 1, REF,
				     REF, REF, 0x80, 0, 1, 1};
	const uint8_t status[] = {0x83, REF, 1, 0xf5};
	const uint8_t ack[] = {0x82, REF, 1};
	const uint8_t control[] = {0x81, REF};
	const uint8_t no_result[] = {0x83, 1, 0, 0xf6};
	const uint8_t result[] = {0x83, 0, 1, 0x86, REF, 1, 2, 1, 0, 0xf6};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, REF, 2};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t granted[] = {0x83, 0, 4, 0x82, 0x86, REF, 1, 2, 1, 0, 0xf6, REF};
	const uint8_t plan[] = {0x88, REF, 1, 1, 0x61, 'c', REF,
				 0x80, 0xf6, REF};
	const uint8_t execute[] = {0x86, REF, 1, 1, 0, 1, 1};
	const uint8_t close_gate[] = {0x84, REF, REF, 1, 0x61, 'c'};
	const uint8_t protected_status[] = {0x82, REF, 0xf6};
	const uint8_t observation[] = {0x85, REF, 0, 1, 0, 0xf6};
	const uint8_t reply[] = {0x82, 0, 0xf6};
	const uint8_t publish[77] = {0x86, 1, REF, 0x58, 32,
				     [39] = 0x82, 2, 1, 0x58, 32, [76] = 0xf6};
	const uint8_t state[] = {0x80};
	const uint8_t acquire[] = {0x81, 1};
	const uint8_t untimed[] = {0x86, REF, 1, 1, 0xf6, 0xf6, 0xf6};

	const struct {
		ipm_frame_endpoint_t endpoint;
		char protocol;
		uint16_t kind;
		const uint8_t *payload;
		size_t size;
	} cases[] = {
		{IpmFrameEa01Request, '0', IpmEa01Submit, submit, sizeof(submit)},
		{IpmFrameEa01Request, '0', IpmEa01Delegate, delegate, sizeof(delegate)},
		{IpmFrameEa01Request, '0', IpmEa01Status, status, sizeof(status)},
		{IpmFrameEa01Request, '0', IpmEa01Ack, ack, sizeof(ack)},
		{IpmFrameEa01Request, '0', IpmEa01ControlStop, control, sizeof(control)},
		{IpmFrameEa01Request, '0', IpmEa01ControlStatus, control, sizeof(control)},
		{IpmFrameEa01Reply, '0', IpmEa01Reply, no_result, sizeof(no_result)},
		{IpmFrameEa01Reply, '0', IpmEa01Reply, result, sizeof(result)},
		{IpmFrameEa01Reply, '0', IpmEa01Reply, stopped, sizeof(stopped)},
		{IpmFrameEa01Reply, '0', IpmEa01Reply, retired, sizeof(retired)},
		{IpmFrameEa01Reply, '0', IpmEa01Reply, granted, sizeof(granted)},
		{IpmFrameEap1Request, 'P', IpmEap1PlanRegister, plan, sizeof(plan)},
		{IpmFrameEap1Request, 'P', IpmEap1Execute, execute, sizeof(execute)},
		{IpmFrameEap1Request, 'P', IpmEap1CloseGate, close_gate, sizeof(close_gate)},
		{IpmFrameEap1Request, 'P', IpmEap1Status, protected_status, sizeof(protected_status)},
		{IpmFrameEap1Request, 'P', IpmEap1Publish, publish, sizeof(publish)},
		{IpmFrameEap1Request, 'P', IpmEap1StateStatus, state, sizeof(state)},
		{IpmFrameEap1Request, 'P', IpmEap1ViewAcquire, acquire, sizeof(acquire)},
		{IpmFrameEap1Request, 'P', IpmEap1ViewRelease, control, sizeof(control)},
		{IpmFrameEap1Request, 'P', IpmEap1Execute, untimed, sizeof(untimed)},
		{IpmFrameEap1Response, 'P', IpmEap1Reply, reply, sizeof(reply)},
		{IpmFrameEap1Response, 'P', IpmEap1Observation, observation, sizeof(observation)},
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_frame_header_t header = {0};
		Assert(decode(cases[i].endpoint, cases[i].protocol, cases[i].kind,
			      cases[i].payload, cases[i].size, &header) == IpmFrameOk);
		Assert(header.kind == cases[i].kind);
		Assert(header.payload_len == cases[i].size);
		Assert(header.sequence == 1);

		uint8_t payload[128];
		Assert(cases[i].size <= sizeof(payload));
		memcpy(payload, cases[i].payload, cases[i].size);
		for (size_t j = 0; j < cases[i].size; j++)
			compare_encoding(cases[i].endpoint, cases[i].protocol, cases[i].kind,
					 payload, cases[i].size, j);
	}
}

static void test_unexpected_protocol_and_kind(void) {
	const uint8_t status[] = {0x82, REF, 0xf6};
	ipm_frame_header_t header = {.kind = 42};
	Assert(decode(IpmFrameEa01Request, 'P', IpmEap1Status, status,
		      sizeof(status), &header) == IpmFrameWrongProtocol);
	Assert(decode(IpmFrameEap1Response, 'P', IpmEap1Status, status,
		      sizeof(status), &header) == IpmFrameInvalidKind);
	Assert(decode(IpmFrameEa01Request, '0', IpmEa01Reply, status,
		      sizeof(status), &header) == IpmFrameInvalidKind);
	Assert(decode(IpmFrameEap1Request, 'P', 99, status,
		      sizeof(status), &header) == IpmFrameInvalidKind);
	Assert(header.kind == 42);
}

static void test_invalid_payloads(void) {
	const struct {
		uint8_t buf[7];
		size_t len;
	} cases[] = {
		{{0x83, REF, 1, 0}, 6},
		{{0x83, 0x82, 1, 0, 1, 0xf4}, 6},
		{{0x83, REF, 0x18, 1, 0xf4}, 7},
		{{0x82, REF, 1}, 5},
		{{0x83, REF, 1, 0xf4, 0xf6}, 7},
	};
	ipm_frame_header_t header = {.kind = 42};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		Assert(decode(IpmFrameEa01Request, '0', IpmEa01Status, cases[i].buf,
			      cases[i].len, &header) == IpmFrameInvalidPayload);

	const uint8_t invalid_deadline[] = {0x86, REF, 1, 1, 1, 1, 1};
	Assert(decode(IpmFrameEap1Request, 'P', IpmEap1Execute, invalid_deadline,
		      sizeof(invalid_deadline), &header) == IpmFrameInvalidPayload);
	const uint8_t legacy[40] = {0x84, 1, REF, 0x58, 32, [39] = 0xf6};
	Assert(decode(IpmFrameEap1Request, 'P', IpmEap1Publish, legacy,
		      sizeof(legacy), &header) == IpmFrameInvalidPayload);
	const uint8_t zero_step[] = {0x82, REF, 0};
	Assert(decode(IpmFrameEap1Request, 'P', IpmEap1Status, zero_step,
		      sizeof(zero_step), &header) == IpmFrameInvalidPayload);
	const uint8_t short_digest[] = {0x86, 1, REF, 0x41, 0, REF, 0x41, 0, 0xf6};
	Assert(decode(IpmFrameEap1Request, 'P', IpmEap1Publish, short_digest,
		      sizeof(short_digest), &header) == IpmFrameInvalidPayload);
	const uint8_t in_progress_success[] = {0x83, 0, 1, 0x86, REF, 1, 1, 1,
					       0, 0xf6};
	Assert(decode(IpmFrameEa01Reply, '0', IpmEa01Reply, in_progress_success,
		      sizeof(in_progress_success), &header) == IpmFrameInvalidPayload);
	const uint8_t denied_with_value[] = {0x82, 1, 0};
	Assert(decode(IpmFrameEap1Response, 'P', IpmEap1Reply, denied_with_value,
		      sizeof(denied_with_value), &header) == IpmFrameInvalidPayload);
	Assert(header.kind == 42);
}

/* 値の外側にある要求・結果・委任の配列も深さに含める。 */
static void check_nested_value(ipm_frame_endpoint_t endpoint, char protocol, uint16_t kind,
			       const uint8_t *sample, size_t length, unsigned outer) {
	const uint8_t *marker = memchr(sample, 0xff, length);
	Assert(marker != NULL);
	if (!marker) return;

	const size_t prefix = (size_t)(marker - sample);
	const size_t depth = 32 - outer;
	uint8_t payload[128];
	memcpy(payload, sample, prefix);
	memset(payload + prefix, 0x81, depth);
	payload[prefix + depth] = 0xf6;
	memcpy(payload + prefix + depth + 1, marker + 1, length - prefix - 1);

	const size_t size = length + depth;
	ipm_frame_header_t header = {0};
	Assert(decode(endpoint, protocol, kind, payload, size, &header) == IpmFrameOk);
	Assert(header.kind == kind && header.payload_len == size);

	/* 同じ値をさらに一段包む。失敗時は直前のヘッダーを変更しない。 */
	memmove(payload + prefix + 1, payload + prefix, size - prefix);
	payload[prefix] = 0x81;
	Assert(decode(endpoint, protocol, kind, payload, size + 1, &header) == IpmFrameInvalidPayload);
	Assert(header.kind == kind && header.payload_len == size);

	/* 最深部の非最短整数も拒否する。 */
	payload[prefix + depth] = 0x18;
	payload[prefix + depth + 1] = 1;
	Assert(decode(endpoint, protocol, kind, payload, size + 1, &header) == IpmFrameInvalidPayload);
	Assert(header.kind == kind && header.payload_len == size);
}

static void test_nested_values(void) {
	const uint8_t submit[] = {0x8a, REF, 1, 0, OP_NAME, 1, REF, REF, 0xf6, REF, 0xff};
	const uint8_t delegate[] = {0x89, REF, 1, REF, REF, REF, 0x89, REF, 1, 1, OP_NAME,
				    1, REF, REF, REF, 0xff, 0, 1, 1};
	const uint8_t result[] = {0x83, 0, 1, 0x86, REF, 1, 2, 1, 0, 0xff};
	const uint8_t granted[] = {0x83, 0, 4, 0x82, 0x86, REF, 1, 2, 1, 0, 0xff, REF};

	check_nested_value(IpmFrameEa01Request, '0', IpmEa01Submit, submit, sizeof(submit), 1);
	check_nested_value(IpmFrameEa01Request, '0', IpmEa01Delegate, delegate, sizeof(delegate), 2);
	check_nested_value(IpmFrameEa01Reply, '0', IpmEa01Reply, result, sizeof(result), 2);
	check_nested_value(IpmFrameEa01Reply, '0', IpmEa01Reply, granted, sizeof(granted), 3);

	const uint8_t plan[] = {0x88, REF, 1, 1, 0x61, 'c', REF, 0xff, 0xf6, REF};
	const uint8_t envelope[] = {0x88, REF, 1, 1, 0x61, 'c', REF, 0xf6, 0xff, REF};
	const uint8_t close[] = {0x84, REF, REF, 1, 0xff};
	const uint8_t observation[] = {0x85, REF, 1, 1, 0, 0xff};
	const uint8_t reply[] = {0x82, 0, 0xff};

	check_nested_value(IpmFrameEap1Request, 'P', IpmEap1PlanRegister, plan, sizeof(plan), 1);
	check_nested_value(IpmFrameEap1Request, 'P', IpmEap1PlanRegister, envelope, sizeof(envelope), 1);
	check_nested_value(IpmFrameEap1Request, 'P', IpmEap1CloseGate, close, sizeof(close), 1);
	check_nested_value(IpmFrameEap1Response, 'P', IpmEap1Observation, observation, sizeof(observation), 1);
	check_nested_value(IpmFrameEap1Response, 'P', IpmEap1Reply, reply, sizeof(reply), 1);
}

static void test_frame_size_limit(void) {
	const uint32_t size = IpmFrameMaxPayload + 1;
	uint8_t *frame = calloc(IpmFrameHeaderSize + size, 1);
	Assert(frame != NULL);
	if (frame == NULL) return;
	frame_prefix(frame, 'P', IpmEap1Reply, size);
	ipm_frame_header_t header = {.kind = 42};
	Assert(ipm_decode_frame(IpmFrameEap1Response, frame,
				IpmFrameHeaderSize + size, &header) ==
	       IpmFrameInvalidPayload);
	Assert(header.kind == 42);
	free(frame);
}

static void test_encoded_value_limit(void) {
	const uint32_t size = 65539;
	uint8_t *frame = calloc(IpmFrameHeaderSize + size, 1);
	Assert(frame != NULL);
	if (frame == NULL) return;

	uint8_t *payload = frame + IpmFrameHeaderSize;
	payload[0] = 0x82;
	payload[2] = 0x59;
	payload[3] = 0xff;
	payload[4] = 0xfd;
	frame_prefix(frame, 'P', IpmEap1Reply, size - 1);
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEap1Response, frame,
				IpmFrameHeaderSize + size - 1, &header) == IpmFrameOk);
	payload[4]++;
	frame_prefix(frame, 'P', IpmEap1Reply, size);
	Assert(ipm_decode_frame(IpmFrameEap1Response, frame,
				IpmFrameHeaderSize + size, &header) ==
	       IpmFrameInvalidPayload);
	free(frame);
}

int main(void) {
	RunTest(test_valid_messages);
	RunTest(test_unexpected_protocol_and_kind);
	RunTest(test_invalid_payloads);
	RunTest(test_nested_values);
	RunTest(test_frame_size_limit);
	RunTest(test_encoded_value_limit);
	return ipm_test_end();
}
