/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ea01.h"
#include "ea01_dispatch.h"
#include "framework/test.h"
#include "framework/invalid_cbor.h"
#include "../src/wire_write.h"
#include "../src/ea01_ref.h"
#include "../src/ea01_gate.h"

#include <string.h>

static const ipm_ea01_ref_t owner = {1, 2};
static const ipm_ea01_ref_t recipient = {17, 5};
static const uint8_t submitted[] = {
	0x8a, 0x82, 11, 2, 7, 0, 0x67, ':', ':', 'e', 'a', ':', ':', 'f',
	1, 0x82, 1, 2, 0x82, 8, 1, 0xf6, 0x82, 17, 5, 0x80};

struct test_scope {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t records[1];
	uint8_t envelopes[64];
	unsigned issues;
	ipm_ea01_result_t result;
	unsigned closes;
	bool close_confirmed;
	ipm_ea01_control_phase_t observed;
};

static bool close_access(void *context, ipm_ea01_ref_t target) {
	struct test_scope *test = context;
	Assert(target.id == 5 && target.generation == 2);
	test->closes++;
	return test->close_confirmed;
}

static ipm_ea01_control_phase_t observe_access(void *context, ipm_ea01_ref_t target) {
	struct test_scope *test = context;
	Assert(target.id == 5 && target.generation == 2);
	return test->observed;
}

static ipm_ea01_result_t issue(void *context, const ipm_ea01_submit_t *submit) {
	struct test_scope *test = context;
	test->issues++;
	Assert(test->records[0].result.phase == IpmEa01InProgress);
	uint8_t serial[9];
	const size_t width = ipm_write_cbor_uint(serial, submit->serial);
	Assert(submit->operation.data == test->envelopes + 6 + width);
	Assert(submit->operation.len == 7 && submit->arguments.len == 1);
	Assert(submit->version == 1 && submit->authority.id == 8);
	Assert(submit->scope.id == 11 && submit->scope.generation == 2);
	return test->result;
}

static void bind(struct test_scope *test, ipm_ea01_result_t result) {
	test->result = result;
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = owner, .recipient = recipient,
		.records = test->records, .count = 1, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .issue = issue, .context = test};
	Assert(ipm_ea01_bind(&test->scope, &config));
}

static size_t send_from(struct test_scope *test, ipm_ea01_source_t source, uint16_t kind,
			uint64_t sequence, const uint8_t *payload, size_t size,
			uint8_t *reply) {
	uint8_t frame[IpmFrameHeaderSize + 64];
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	const size_t length = ipm_ea01_receive(&test->scope, source, frame,
					      IpmFrameHeaderSize + size, reply,
					      IpmEa01ReplyCapacity);
	ipm_frame_header_t decoded;
	Assert(ipm_decode_frame(IpmFrameEa01Reply, reply, length, &decoded) == IpmFrameOk);
	Assert(decoded.sequence == sequence);
	return length;
}

static size_t send(struct test_scope *test, ipm_ea01_ref_t sender, uint16_t kind,
		   uint64_t sequence, const uint8_t *payload, size_t size, uint8_t *reply) {
	return send_from(test, (ipm_ea01_source_t){sender, recipient}, kind, sequence,
			 payload, size, reply);
}

static void test_mailbox_reuse(void) {
	struct test_scope test = {0};
	bind(&test, (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone});

	uint8_t mailbox[16 + IpmFrameHeaderSize + sizeof(submitted) + IpmEa01ReplyCapacity];
	uint8_t *frame = mailbox + 16;
	const ipm_ea01_source_t source = {owner, recipient};
	for (uint64_t sequence = 1; sequence <= 2; sequence++) {
		ipm_write_frame_header(frame, '0', IpmEa01Submit, sizeof(submitted), sequence);
		memcpy(frame + IpmFrameHeaderSize, submitted, sizeof(submitted));
		const size_t length = ipm_ea01_receive(&test.scope, source, frame,
						      IpmFrameHeaderSize + sizeof(submitted),
						      mailbox, IpmEa01ReplyCapacity);
		ipm_frame_header_t decoded;
		Assert(ipm_decode_frame(IpmFrameEa01Reply, mailbox, length, &decoded) == IpmFrameOk);
		Assert(decoded.sequence == sequence && mailbox[32] == IpmEa01Completed);
		Assert(test.issues == 1 && memcmp(test.envelopes, submitted, sizeof(submitted)) == 0);
	}
}

static void test_minimal_operation_status(void) {
	const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	const uint8_t payload[] = {0x83, 0x82, 11, 2, 7, 0xf5};
	uint8_t reply[IpmEa01ReplyCapacity];

	for (unsigned reason = 1; reason <= IpmEa01ReasonUnsupported; reason++) {
		struct test_scope test = {0};
		bind(&test, (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, reason});
		Assert(send(&test, owner, IpmEa01Submit, 1, submitted, sizeof(submitted), reply) == 36);
		Assert(reply[34] == reason);

		/* 本文を希望しても、状態照会だけでは拒否理由を開示しない。 */
		Assert(send(&test, owner, IpmEa01Status, 2, minimal, sizeof(minimal), reply) == 36);
		Assert(reply[32] == IpmEa01NotIssued && reply[33] == IpmEa01OutcomeFailure);
		Assert(reply[34] == IpmEa01ReasonNone && reply[35] == 0xf6);
		Assert(send(&test, owner, IpmEa01Status, 3, payload, sizeof(payload), reply) == 36);
		Assert(reply[32] == IpmEa01NotIssued && reply[33] == IpmEa01OutcomeFailure);
		Assert(reply[34] == IpmEa01ReasonNone && reply[35] == 0xf6);

		Assert(test.records[0].result.reason == reason);
		Assert(send(&test, owner, IpmEa01Submit, 4, submitted, sizeof(submitted), reply) == 36);
		Assert(reply[34] == reason && test.issues == 1);
	}
}

static void test_retransmission_and_retirement(void) {
	struct test_scope test = {0};
	bind(&test, (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone});
	uint8_t reply[IpmEa01ReplyCapacity];
	uint8_t original[IpmEa01ReplyCapacity];
	const size_t length = send(&test, owner, IpmEa01Submit, 1, submitted, sizeof(submitted), original);
	Assert(test.issues == 1 && original[25] == 0 && original[32] == IpmEa01Completed);
	Assert(send(&test, owner, IpmEa01Submit, 2, submitted, sizeof(submitted), reply) == length);
	Assert(test.issues == 1 && memcmp(original + 24, reply + 24, length - 24) == 0);

	uint8_t different[sizeof(submitted)];
	memcpy(different, submitted, sizeof(different));
	different[sizeof(different) - 1] = 0xf6;
	send(&test, owner, IpmEa01Submit, 3, different, sizeof(different), reply);
	Assert(reply[25] == 1 && test.issues == 1);

	const uint8_t status[] = {0x83, 0x82, 11, 2, 7, 0xf5};
	send(&test, (ipm_ea01_ref_t){1, 3}, IpmEa01Status, 4, status, sizeof(status), reply);
	Assert(reply[25] == 1);
	Assert(send(&test, owner, IpmEa01Status, 5, status, sizeof(status), reply) == length);
	Assert(memcmp(original + 24, reply + 24, length - 24) == 0);

	const uint8_t ack[] = {0x82, 0x82, 11, 2, 8};
	send(&test, owner, IpmEa01Ack, 6, ack, sizeof(ack), reply);
	Assert(reply[27] == 0 && test.scope.retired_through == 8);
	different[4] = 8;
	send(&test, owner, IpmEa01Submit, 7, different, sizeof(different), reply);
	Assert(reply[25] == 1 && test.issues == 1);
	different[4] = 9;
	send(&test, owner, IpmEa01Submit, 8, different, sizeof(different), reply);
	Assert(reply[25] == 0 && test.issues == 2);
}

static void test_bound_input_retransmission(void) {
	struct test_scope test = {0};
	bind(&test, (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied});
	const ipm_ea01_source_t source = {owner, recipient};
	uint8_t frame[IpmFrameHeaderSize + sizeof(submitted)], reply[IpmEa01ReplyCapacity];
	memcpy(frame + IpmFrameHeaderSize, submitted, sizeof(submitted));

	/* 1 バイト超過、上限ちょうど、末尾だけ異なる入力、入力なし、元の入力の順に送る。 */
	enum { Room = sizeof(test.envelopes) - sizeof(submitted) };
	uint8_t bytes[Room + 1] = {1};
	const size_t sizes[] = {Room + 1, Room, Room, 0, Room};
	for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i) {
		bytes[Room - 1] = i == 2;
		ipm_write_frame_header(frame, '0', IpmEa01Submit, sizeof(submitted), i + 1);
		const ipm_cbor_span_t input = {bytes, sizes[i]};
		const size_t length = ipm_ea01_receive_bound(&test.scope, source, frame, sizeof(frame),
							     reply, sizeof(reply), input);
		ipm_frame_header_t decoded;
		Assert(ipm_decode_frame(IpmFrameEa01Reply, reply, length, &decoded) == IpmFrameOk);
		Assert(decoded.sequence == i + 1 && test.issues == (unsigned)(i != 0));
		if (i == 1 || i == 4) {
			Assert(length == 36 && !reply[25] && reply[32] == IpmEa01NotIssued);
			Assert(reply[33] == IpmEa01OutcomeFailure && reply[34] == IpmEa01ReasonDenied);
		} else {
			Assert(length == 28 && reply[25] == 1 && !reply[26] && reply[27] == 0xf6);
		}
	}

	const uint8_t ack[] = {0x82, 0x82, 11, 2, 7};
	Assert(test.envelopes[sizeof(submitted)] == 1);
	send(&test, owner, IpmEa01Ack, 6, ack, sizeof(ack), reply);
	Assert(!reply[27] && test.scope.retired_through == 7);
	Assert(!test.records[0].serial && !test.records[0].size && !test.records[0].input_size);
	for (size_t i = 0; i < sizeof(test.envelopes); i++) Assert(!test.envelopes[i]);
	send(&test, owner, IpmEa01Submit, 7, submitted, sizeof(submitted), reply);
	Assert(reply[25] == 1 && test.issues == 1);
}

static void test_unknown_and_storage_exhaustion(void) {
	struct test_scope test = {0};
	bind(&test, (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone,
				      IpmEa01ReasonResultUnavailable});
	uint8_t reply[IpmEa01ReplyCapacity];
	send(&test, owner, IpmEa01Submit, 1, submitted, sizeof(submitted), reply);
	Assert(test.issues == 1 && reply[32] == IpmEa01IssuedUnknown);
	const uint8_t ack[] = {0x82, 0x82, 11, 2, 7};
	send(&test, owner, IpmEa01Ack, 2, ack, sizeof(ack), reply);
	Assert(reply[27] == 1 && test.scope.retired_through == 0);
	uint8_t next[sizeof(submitted)];
	memcpy(next, submitted, sizeof(next));
	next[4] = 8;
	send(&test, owner, IpmEa01Submit, 3, next, sizeof(next), reply);
	Assert(reply[25] == 1 && test.issues == 1);
	send(&test, owner, IpmEa01Submit, 4, submitted, sizeof(submitted), reply);
	Assert(reply[32] == IpmEa01IssuedUnknown && test.issues == 1);
}

static void test_reply_requires_the_bound_endpoint(void) {
	struct test_scope test = {0};
	bind(&test, (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone});
	const ipm_ea01_source_t stale_endpoint = {owner, {17, 4}};
	const uint8_t status[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	uint8_t reply[IpmEa01ReplyCapacity];

	uint8_t changed[sizeof(submitted)];
	memcpy(changed, submitted, sizeof(changed));
	changed[sizeof(changed) - 2] = 4;
	send(&test, owner, IpmEa01Submit, 1, changed, sizeof(changed), reply);
	Assert(reply[25] == 1 && test.issues == 0);
	send_from(&test, stale_endpoint, IpmEa01Submit, 2, submitted, sizeof(submitted), reply);
	Assert(reply[25] == 1 && test.issues == 0);
	send(&test, owner, IpmEa01Submit, 3, submitted, sizeof(submitted), reply);
	Assert(reply[25] == 0 && test.issues == 1);
	send_from(&test, stale_endpoint, IpmEa01Status, 4, status, sizeof(status), reply);
	Assert(reply[25] == 1);
	send(&test, owner, IpmEa01Status, 5, status, sizeof(status), reply);
	Assert(reply[25] == 0 && test.issues == 1);
}

/* 未使用の通番を含む範囲でも、全件の確認が終わるまで回収位置を動かさない。 */
static void check_ack_range(ipm_ea01_phase_t pending) {
	struct test_scope test = {0};
	ipm_ea01_record_t records[3];
	uint8_t envelopes[3 * sizeof(test.envelopes)];
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = owner, .recipient = recipient, .records = records,
		.count = 3, .envelopes = envelopes, .envelope_capacity = sizeof(envelopes),
		.issue = issue, .context = &test};
	Assert(ipm_ea01_bind(&test.scope, &config));

	const ipm_ea01_result_t complete = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	records[0] = (ipm_ea01_record_t){.serial = 3, .result = complete};
	records[1] = (ipm_ea01_record_t){.serial = 9, .result = complete};
	records[2] = (ipm_ea01_record_t){.serial = 7, .result = {pending, IpmEa01OutcomeNone, IpmEa01ReasonNone}};

	uint8_t reply[IpmEa01ReplyCapacity];
	uint8_t ack[] = {0x82, 0x82, 11, 2, 8};
	send(&test, owner, IpmEa01Ack, 1, ack, sizeof(ack), reply);
	Assert(reply[27] == 1 && !test.scope.retired_through);
	Assert(records[0].serial == 3 && records[1].serial == 9 && records[2].serial == 7);

	ack[4] = 6;
	send(&test, owner, IpmEa01Ack, 2, ack, sizeof(ack), reply);
	Assert(!reply[27] && test.scope.retired_through == 6);
	Assert(!records[0].serial && records[1].serial == 9 && records[2].serial == 7);
	Assert(records[2].result.phase == pending);
	uint8_t unused[sizeof(submitted)];
	memcpy(unused, submitted, sizeof(unused));
	unused[4] = 5;
	send(&test, owner, IpmEa01Submit, 3, unused, sizeof(unused), reply);
	Assert(reply[25] == 1 && !test.issues);

	ack[4] = 9;
	records[2].result.phase = IpmEa01Completed;
	send(&test, owner, IpmEa01Ack, 4, ack, sizeof(ack), reply);
	Assert(reply[27] == 1 && test.scope.retired_through == 6);
	Assert(records[1].serial == 9 && records[2].serial == 7);

	records[2].result = complete;
	records[2].size = sizeof(test.envelopes);
	records[2].input_size = 1;
	send(&test, owner, IpmEa01Ack, 5, ack, sizeof(ack), reply);
	Assert(reply[27] == 1 && test.scope.retired_through == 6);
	Assert(records[1].serial == 9 && records[2].serial == 7);

	records[2].input_size = 0;
	ack[4] = 8;
	send(&test, owner, IpmEa01Ack, 6, ack, sizeof(ack), reply);
	Assert(!reply[27] && test.scope.retired_through == 8);
	Assert(!records[0].serial && records[1].serial == 9 && !records[2].serial);
}

static void test_ack_range(void) {
	check_ack_range(IpmEa01InProgress);
	check_ack_range(IpmEa01IssuedUnknown);
}

static void test_key_retirement_under_load(void) {
	struct test_scope test = {0};
	bind(&test, (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone});
	uint8_t reply[IpmEa01ReplyCapacity];
	uint8_t payload[sizeof(submitted) + 8];
	uint8_t ack[13] = {0x82, 0x82, 11, 2};
	uint64_t sequence = 1;

	memcpy(payload, submitted, 4);
	for (unsigned key = 1; key <= 4096; key++) {
		const size_t width = ipm_write_cbor_uint(payload + 4, key);
		const size_t length = sizeof(submitted) + width - 1;
		memcpy(payload + 4 + width, submitted + 5, sizeof(submitted) - 5);

		send(&test, owner, IpmEa01Submit, sequence++, payload, length, reply);
		Assert(reply[25] == 0 && test.issues == key);
		send(&test, owner, IpmEa01Submit, sequence++, payload, length, reply);
		Assert(reply[25] == 0 && test.issues == key);

		memcpy(ack + 4, payload + 4, width);
		send(&test, owner, IpmEa01Ack, sequence++, ack, 4 + width, reply);
		Assert(reply[27] == 0 && test.scope.retired_through == key);
		send(&test, owner, IpmEa01Submit, sequence++, payload, length, reply);
		Assert(reply[25] == 1 && test.issues == key);
	}

	send(&test, owner, IpmEa01Submit, sequence, submitted, sizeof(submitted), reply);
	Assert(reply[25] == 1 && test.issues == 4096);
}

static void test_invalid_outcomes_stay_unknown(void) {
	const ipm_ea01_result_t invalid[] = {
		{IpmEa01InProgress, IpmEa01OutcomeSuccess, IpmEa01ReasonNone},
		{IpmEa01Completed, IpmEa01OutcomeNone, IpmEa01ReasonNone},
		{IpmEa01NotIssued, IpmEa01OutcomeSuccess, IpmEa01ReasonNone},
		{IpmEa01IssuedUnknown, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure},
		{(ipm_ea01_phase_t)4, IpmEa01OutcomeSuccess, IpmEa01ReasonNone},
	};
	uint8_t reply[IpmEa01ReplyCapacity];
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		struct test_scope test = {0};
		bind(&test, invalid[i]);
		send(&test, owner, IpmEa01Submit, 1, submitted, sizeof(submitted), reply);
		Assert(reply[32] == IpmEa01IssuedUnknown && reply[33] == IpmEa01OutcomeNone);
		Assert(reply[34] == IpmEa01ReasonResultUnavailable);
		send(&test, owner, IpmEa01Submit, 2, submitted, sizeof(submitted), reply);
		Assert(test.issues == 1 && reply[32] == IpmEa01IssuedUnknown);
	}
}

static void test_boot_reference_boundaries(void) {
	const uint64_t generations[] = {1, 2, 23, 24, UINT32_MAX, UINT64_C(1) << 32, UINT64_MAX - 1, UINT64_MAX};
	const size_t count = sizeof(generations) / sizeof(generations[0]);
	for (size_t i = 0; i < count; ++i) {
		const uint64_t epoch = generations[i];
		Assert(wire_ref((ipm_ea01_ref_t){8, 1}, epoch).generation == epoch);
		for (size_t j = 0; j < count; ++j) {
			const ipm_ea01_ref_t ref = {8, generations[j]};
			const ipm_ea01_ref_t wire = wire_ref(ref, epoch);
			Assert(valid_ref(wire) && same_ref(local_ref(wire, epoch), ref));
		}
	}
	Assert(wire_ref((ipm_ea01_ref_t){8, 2}, UINT64_MAX).generation == 1);
}

/* 新しい通信路の上で旧スコープの状態照会、ACK、停止を受けても記録を変えない。 */
static void test_boot_reference_retirement(void) {
	struct test_scope test = {.close_confirmed = true, .observed = IpmEa01ControlStopped,
		.result = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone}};
	ipm_ea01_control_record_t record = {
		.target = {5, 2}, .id = {19, 3}, .stopper = {8, 2}, .observer = {9, 2}};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = owner, .recipient = recipient, .reference_epoch = 9,
		.records = test.records, .count = 1, .envelopes = test.envelopes,
		.envelope_capacity = sizeof(test.envelopes), .issue = issue, .context = &test,
		.controls = {&record, 1, close_access, observe_access, &test}};
	Assert(ipm_ea01_bind(&test.scope, &config));

	uint8_t reply[IpmEa01ReplyCapacity];
	uint8_t body[sizeof(submitted)];
	memcpy(body, submitted, sizeof(body));
	body[3] = 10;
	send(&test, owner, IpmEa01Submit, 1, body, sizeof(body), reply);
	Assert(reply[25] == 1 && !test.issues && !test.records[0].serial);
	body[20] = 9;

	/* 本文の世代が正しくても、別の送信者や返信先には発行しない。 */
	const ipm_ea01_source_t foreign = {{3, 2}, recipient};
	const ipm_ea01_source_t wrong_endpoint = {owner, {17, 4}};
	send_from(&test, foreign, IpmEa01Submit, 2, body, sizeof(body), reply);
	Assert(reply[25] == 1 && !test.issues && !test.records[0].serial);
	send_from(&test, wrong_endpoint, IpmEa01Submit, 2, body, sizeof(body), reply);
	Assert(reply[25] == 1 && !test.issues && !test.records[0].serial);

	send(&test, owner, IpmEa01Submit, 2, body, sizeof(body), reply);
	Assert(reply[25] == 0 && reply[30] == 10 && test.issues == 1 && test.records[0].serial == 7);

	const uint8_t status[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	uint8_t ack[] = {0x82, 0x82, 11, 2, 7};
	send(&test, owner, IpmEa01Status, 3, status, sizeof(status), reply);
	Assert(reply[25] == 1);
	send(&test, owner, IpmEa01Ack, 4, ack, sizeof(ack), reply);
	Assert(reply[25] == 1 && !test.scope.retired_through && test.records[0].serial == 7);
	ack[3] = 10;
	send(&test, owner, IpmEa01Ack, 5, ack, sizeof(ack), reply);
	Assert(reply[25] == 0 && test.scope.retired_through == 7 && !test.records[0].serial);

	uint8_t stop[] = {0x81, 0x82, 5, 2};
	send(&test, record.stopper, IpmEa01ControlStop, 6, stop, sizeof(stop), reply);
	Assert(reply[25] == 1 && !record.closed && !test.closes);
	stop[3] = 10;
	send(&test, record.stopper, IpmEa01ControlStop, 7, stop, sizeof(stop), reply);
	Assert(reply[25] == 0 && reply[30] == 11 && record.closed && test.closes == 1);
}

static void test_control_requires_current_reply_endpoint(void) {
	struct test_scope test = {.close_confirmed = true, .observed = IpmEa01ControlDraining};
	ipm_ea01_control_record_t record = {
		.target = {5, 2}, .id = {19, 3}, .stopper = {8, 2}, .observer = {9, 2}};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = owner, .recipient = recipient,
		.records = test.records, .count = 1, .envelopes = test.envelopes,
		.envelope_capacity = sizeof(test.envelopes), .issue = issue, .context = &test,
		.controls = {&record, 1, close_access, observe_access, &test}};
	Assert(ipm_ea01_bind(&test.scope, &config));

	const uint8_t target[] = {0x81, 0x82, 5, 2};
	const uint8_t control[] = {0x81, 0x82, 19, 3};
	uint8_t reply[IpmEa01ReplyCapacity];
	const ipm_ea01_source_t stale = {record.stopper, {17, 4}};
	send_from(&test, stale, IpmEa01ControlStop, 1, target, sizeof(target), reply);
	Assert(reply[25] == 1 && !record.closed && test.closes == 0);
	send(&test, record.stopper, IpmEa01ControlStop, 2, target, sizeof(target), reply);
	Assert(reply[26] == 2 && record.closed && test.closes == 1);

	test.observed = IpmEa01ControlStopped;
	const ipm_ea01_source_t old_observer = {record.observer, {17, 4}};
	const ipm_ea01_source_t other = {record.observer, {18, 5}};
	send_from(&test, old_observer, IpmEa01ControlStatus, 3, control, sizeof(control), reply);
	Assert(reply[25] == 1 && record.phase == IpmEa01ControlDraining);
	send_from(&test, other, IpmEa01ControlStatus, 4, control, sizeof(control), reply);
	Assert(reply[25] == 1 && record.phase == IpmEa01ControlDraining);
	send(&test, record.observer, IpmEa01ControlStatus, 5, control, sizeof(control), reply);
	Assert(reply[26] == 2 && record.phase == IpmEa01ControlStopped);
}

static void reject_invalid(struct test_scope *test, ipm_ea01_ref_t principal, uint16_t kind,
			   const uint8_t *payload, size_t size) {
	uint8_t before[sizeof(*test)], control[sizeof(ipm_ea01_control_record_t)];
	memcpy(before, test, sizeof(before));
	memcpy(control, test->scope.config.controls.records, sizeof(control));
	const ipm_ea01_source_t source = {principal, recipient};
	for (unsigned form = 0; form < InvalidForms; form++) {
		uint8_t frame[IpmFrameHeaderSize + 64], reply[IpmEa01ReplyCapacity];
		const size_t n = invalid_array(frame + IpmFrameHeaderSize, 64, payload, size, form);
		ipm_write_frame_header(frame, '0', kind, (uint32_t)n, 11 + form);
		Assert(!ipm_ea01_receive(&test->scope, source, frame, IpmFrameHeaderSize + n, reply, sizeof(reply)));
		Assert(!memcmp(before, test, sizeof(before)));
		Assert(!memcmp(control, test->scope.config.controls.records, sizeof(control)));
	}
}

/* 通常要求の末尾が停止用の記録に1バイトでも重なる設定は受け付けない。 */
static void test_control_reservations(void) {
	struct test_scope test = {0};
	struct reserved_storage {
		uint8_t bytes[64];
		ipm_ea01_control_record_t control;
	} storage = {.control = {
		.target = {5, 2}, .id = {19, 3}, .stopper = {8, 2}, .observer = {9, 2}}};
	ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = owner, .recipient = recipient,
		.records = test.records, .count = 1, .envelopes = (uint8_t *)&storage,
		.envelope_capacity = offsetof(struct reserved_storage, control), .issue = issue, .context = &test,
		.controls = {&storage.control, 1, close_access, observe_access, &test}};
	Assert(ipm_ea01_bind(&test.scope, &config));
	test.records[0].serial = 7;
	test.scope.retired_through = 6;
	const ipm_ea01_scope_config_t original = config;

	config.envelope_capacity++;
	Assert(!ipm_ea01_bind(&test.scope, &config));
	config = original;
	config.envelopes = (uint8_t *)test.records;
	Assert(!ipm_ea01_bind(&test.scope, &config));
	config.envelopes = (uint8_t *)&test.scope;
	Assert(!ipm_ea01_bind(&test.scope, &config));
	config = original;
	config.envelopes = (uint8_t *)&config;
	Assert(!ipm_ea01_bind(&test.scope, &config));
	config = original;
	config.controls.count = SIZE_MAX / sizeof(storage.control) + 1;
	Assert(!ipm_ea01_bind(&test.scope, &config));
	config = original;
	config.count = SIZE_MAX / sizeof(*test.records) + 1;
	config.envelope_capacity = config.count;
	Assert(!ipm_ea01_bind(&test.scope, &config));
	Assert(test.records[0].serial == 7 && test.scope.retired_through == 6);
	Assert(storage.control.id.id == 19 && !storage.control.closed);
}

static void test_stop_uses_its_reserved_record(void) {
	struct test_scope test = {
		.result = {IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable}};
	ipm_ea01_control_record_t record = {
		.target = {5, 2}, .id = {19, 3}, .stopper = {8, 2}, .observer = {9, 2}};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = owner, .recipient = recipient,
		.records = test.records, .count = 1, .envelopes = test.envelopes,
		.envelope_capacity = sizeof(test.envelopes), .issue = issue, .context = &test,
		.controls = {&record, 1, close_access, observe_access, &test}};
	Assert(ipm_ea01_bind(&test.scope, &config));

	const uint8_t target[] = {0x81, 0x82, 5, 2};
	const uint8_t control[] = {0x81, 0x82, 19, 3};
	const uint8_t stale[] = {0x81, 0x82, 19, 2};
	uint8_t reply[IpmEa01ReplyCapacity];
	send(&test, owner, IpmEa01Submit, 1, submitted, sizeof(submitted), reply);
	const uint8_t status[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	const uint8_t ack[] = {0x82, 0x82, 11, 2, 6};
	reject_invalid(&test, owner, IpmEa01Submit, submitted, sizeof(submitted));
	reject_invalid(&test, owner, IpmEa01Status, status, sizeof(status));
	reject_invalid(&test, owner, IpmEa01Ack, ack, sizeof(ack));
	reject_invalid(&test, record.stopper, IpmEa01ControlStop, target, sizeof(target));
	reject_invalid(&test, record.observer, IpmEa01ControlStatus, control, sizeof(control));

	send(&test, owner, IpmEa01ControlStop, 2, target, sizeof(target), reply);
	Assert(reply[25] == 1 && test.closes == 0);
	send(&test, record.stopper, IpmEa01ControlStop, 3, target, sizeof(target), reply);
	Assert(reply[25] == 1 && test.closes == 1 && !record.closed);
	send(&test, record.observer, IpmEa01ControlStatus, 4, control, sizeof(control), reply);
	Assert(reply[25] == 1 && test.closes == 1);

	test.close_confirmed = true;
	test.observed = IpmEa01ControlDraining;
	send(&test, record.stopper, IpmEa01ControlStop, 5, target, sizeof(target), reply);
	Assert(reply[26] == 2 && reply[31] == IpmEa01ControlDraining && test.closes == 2);
	send(&test, record.observer, IpmEa01ControlStatus, 6, stale, sizeof(stale), reply);
	Assert(reply[25] == 1);
	send(&test, record.stopper, IpmEa01ControlStatus, 7, control, sizeof(control), reply);
	Assert(reply[25] == 1);

	test.observed = IpmEa01ControlQuarantined;
	send(&test, record.observer, IpmEa01ControlStatus, 8, control, sizeof(control), reply);
	Assert(reply[26] == 2 && reply[31] == IpmEa01ControlQuarantined);
	test.observed = IpmEa01ControlDraining;
	send(&test, record.stopper, IpmEa01ControlStop, 9, target, sizeof(target), reply);
	Assert(reply[31] == IpmEa01ControlQuarantined);
	test.observed = IpmEa01ControlStopped;
	send(&test, record.observer, IpmEa01ControlStatus, 10, control, sizeof(control), reply);
	Assert(reply[31] == IpmEa01ControlStopped);
	Assert(test.closes == 2 && test.issues == 1 && test.records[0].serial == 7);
}

int main(void) {
	RunTest(test_boot_reference_boundaries);
	RunTest(test_boot_reference_retirement);
	RunTest(test_mailbox_reuse);
	RunTest(test_minimal_operation_status);
	RunTest(test_retransmission_and_retirement);
	RunTest(test_bound_input_retransmission);
	RunTest(test_unknown_and_storage_exhaustion);
	RunTest(test_reply_requires_the_bound_endpoint);
	RunTest(test_ack_range);
	RunTest(test_key_retirement_under_load);
	RunTest(test_invalid_outcomes_stay_unknown);
	RunTest(test_control_requires_current_reply_endpoint);
	RunTest(test_control_reservations);
	RunTest(test_stop_uses_its_reserved_record);
	return ipm_test_end();
}
