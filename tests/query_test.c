/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifdef IPM_TEST_CONCURRENCY
#define _GNU_SOURCE
#include <sched.h>
#endif

#include "query.h"
#include "../src/clock_page.h"
#include "ea01.h"
#include "framework/test.h"
#include "../src/wire_write.h"

#include <string.h>
#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>
#endif

static const uint8_t submit[] = {
	0x8a, 0x82, 11, 2, 7, 0, 0x67, ':', ':', 'e', 'a', ':', ':', 'f',
	1, 0x82, 1, 2, 0x82, 8, 1, 0xf6, 0x82, 17, 5, 0x80};
static const uint8_t status[] = {0x83, 0x82, 11, 2, 7, 0xf5};
static const uint8_t ack[] = {0x82, 0x82, 11, 2, 7};

struct fixture {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t record;
	ipm_ea01_control_record_t control;
	unsigned closes;
	ipm_ea01_source_t source;
	uint8_t envelope[64];
	uint8_t reply[IpmEa01ReplyCapacity];
	ipm_query_t query;
	ipm_query_grant_t grant;
	ipm_query_value_t current;
	uint64_t sequence;
	unsigned reads;
	unsigned sends;
	unsigned disclosures;
	bool hide;
	bool hide_on_denial;
	bool revoked;
	bool lost;
	bool refused;
	bool drained;
	ipm_clock_page_t *clock_page;
	uint64_t disclosure_time;
	ipm_query_value_t result;
	unsigned polls;
	unsigned materializations;
	bool waiting;
#ifdef IPM_TEST_CONCURRENCY
	pthread_barrier_t *pause;
#endif
};

static ipm_ea01_reason_t snapshot(void *context, const ipm_ea01_submit_t *request, ipm_query_value_t *out) {
	struct fixture *test = context;
	if (request->operation.len != 7 || memcmp(request->operation.data, "::ea::f", 7) ||
	    request->version != 1 || request->arguments.len != 1 || request->arguments.data[0] != 0x80)
		return IpmEa01ReasonInvalid;
	test->reads++;
	*out = test->current;
	return IpmEa01ReasonNone;
}

static bool authorize(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	struct fixture *test = context;
	if (grant->request.authority.id != 8 || grant->request.authority.generation != 1)
		return false;
	if (boundary == IpmQueryObserve) return !test->hide;
	if (grant->value.version != 1 || grant->value.target.id != 9) return false;

	/* 認可の直後に、元データの二つの属性を非公開の新版に置き換える。 */
	if (boundary == IpmQueryAccept) {
		test->current = (ipm_query_value_t){{9, 1}, 2, 3, {0x82, 3, 4}, {0}};
		return true;
	}
	if (test->hide_on_denial && test->revoked) test->hide = true;
	if (boundary == IpmQueryPending) {
		Assert(grant->uncertain);
		return !test->revoked;
	}
	if (boundary == IpmQueryMaterialize) {
		test->materializations++;
		return !test->revoked;
	}

	Assert(grant->end <= grant->value.size);
	if (!grant->value.budget.deliveries) Assert(grant->confirmed < grant->end);
	if (test->clock_page) {
		test->clock_page->sequence++;
		test->clock_page->latest = test->disclosure_time;
	}
	test->disclosures++;
	return !test->revoked;
}

static ipm_query_delivery_t deliver(void *context, ipm_ea01_source_t source, ipm_cbor_span_t frame) {
	struct fixture *test = context;
	Assert(source.principal.id == 1 && source.principal.generation == 2);
	Assert(source.reply_endpoint.id == 17 && source.reply_endpoint.generation == 5);
	const bool repeat = test->grant.value.budget.deliveries != 0;
	if (!repeat) Assert(test->grant.spent == (test->grant.end == test->grant.value.size));
	Assert(test->grant.uncertain);
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEa01Reply, frame.data, frame.len, &header) == IpmFrameOk);
	Assert(header.sequence == test->sequence);
	const uint8_t original[] = {0x82, 1, 2, 0x82, 3, 0x18, 42, 0x82, 5, 6};
	const size_t offsets[] = {0, 3, 7, 10};
	Assert(test->sends < 3);
	if (test->sends >= 3) return IpmQueryUncertain;
	const size_t unit = repeat ? 0 : test->sends;
	const size_t start = offsets[unit];
	const size_t end = offsets[unit + 1];
	Assert(test->grant.issued.deliveries == test->sends + 1);
	Assert(test->grant.issued.bytes == (repeat ? 3 * (test->sends + 1) : end));
	Assert(test->grant.confirmed == (repeat && test->sends ? end : start));
	Assert(test->grant.end == end);
	Assert(frame.len == 35 + end - start && memcmp(frame.data + 35, original + start, end - start) == 0);
	test->sends++;
	if (test->refused) return IpmQueryNotDelivered;
	return test->lost ? IpmQueryUncertain : IpmQueryDelivered;
}

static bool close_query(void *context, ipm_ea01_ref_t target) {
	struct fixture *test = context;
	Assert(target.id == 8 && test->scope.query_closed && test->grant.cancelled);
	return ++test->closes > 1;
}

static ipm_ea01_control_phase_t observe_query(void *context, ipm_ea01_ref_t target) {
	struct fixture *test = context;
	Assert(target.id == 8);
	if (test->grant.uncertain && !test->drained) return IpmEa01ControlDraining;
	return IpmEa01ControlStopped;
}

static void setup(struct fixture *test) {
	*test = (struct fixture){
		.current = {{9, 1}, 1, 3, {0x82, 1, 2}, {0}},
		.source = {{1, 2}, {17, 5}},
		.control = {.target = {8, 1}, .id = {12, 1}, .stopper = {1, 2}, .observer = {1, 2}},
		.query = {&test->grant, 1, 3, 1, snapshot, authorize, deliver, NULL, NULL}};
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 2}, .owner = test->source.principal, .recipient = test->source.reply_endpoint,
		.controls = {&test->control, 1, close_query, observe_query, test},
		.records = &test->record, .count = 1, .envelopes = test->envelope,
		.envelope_capacity = sizeof(test->envelope), .query = &test->query, .context = test};
	Assert(ipm_ea01_bind(&test->scope, &config));
}

static void reserve_query_grant(void) {
	struct fixture test;
	setup(&test);
	ipm_ea01_scope_config_t config = test.scope.config;
	test.record.serial = 7;
	config.envelopes = test.grant.value.bytes;
	config.envelope_capacity = sizeof(test.grant.value.bytes);
	Assert(!ipm_ea01_bind(&test.scope, &config));
	Assert(test.record.serial == 7);
}

static size_t send(struct fixture *test, uint16_t kind, const uint8_t *payload, size_t size) {
	uint8_t frame[IpmFrameHeaderSize + 64];
	if (size > 64) return 0;
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	return ipm_ea01_receive(&test->scope, test->source, frame, IpmFrameHeaderSize + size,
				test->reply, sizeof(test->reply));
}

/* 送出直前に同じ受付先へ戻る。外側の応答通番と送信バッファは共有しない。 */
static bool interleave_ack(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	struct fixture *test = context;
	if (!authorize(context, grant, boundary)) return false;
	if (boundary != IpmQueryDisclose) return true;

	uint8_t frame[IpmFrameHeaderSize + sizeof(ack)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01Ack, sizeof(ack), 91);
	memcpy(frame + IpmFrameHeaderSize, ack, sizeof(ack));
	const size_t length = ipm_ea01_receive(&test->scope, test->source, frame, sizeof(frame),
					       reply, sizeof(reply));
	Assert(length == 28 && reply[16] == 91 && reply[25] == 1);
	Assert(!test->scope.retired_through && test->record.serial == 7);
	Assert(grant->value.size == 3 && !grant->issued.deliveries);
	return true;
}

static void ack_waits_for_disclosure(void) {
	struct fixture test;
	setup(&test);
	test.query.authorize = interleave_ack;
	Assert(!send(&test, IpmEa01Submit, submit, sizeof(submit)));
	Assert(test.reads == 1 && test.sends == 1 && test.grant.issued.deliveries == 1);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) == 28 && !test.reply[27]);
	Assert(test.scope.retired_through == 7 && !test.record.serial);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 28 && test.reply[25] == 1);
	Assert(test.reads == 1 && test.sends == 1);
}

static bool interleave_stop(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	struct fixture *test = context;
	if (!authorize(context, grant, boundary)) return false;
	if (boundary != IpmQueryDisclose) return true;

	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(test, IpmEa01ControlStop, stop, sizeof(stop)) == 28 && test->reply[25] == 1);
	/* 再入した停止側は使用中の枠には触れず、送出確定だけを禁止する。 */
	Assert(!test->sends && !grant->issued.deliveries);
	return true;
}

static void stop_preempts_disclosure(void) {
	struct fixture test;
	setup(&test);
	test.query.authorize = interleave_stop;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
	Assert(test.reply[16] == 1 && test.reply[35] == 0xf6);
	Assert(test.scope.query_closed && test.grant.cancelled);
	Assert(!test.sends && !test.grant.issued.deliveries && test.closes == 1);
	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlStopped && !test.sends);
}

static void deadline_after_query_authorization(void) {
	struct fixture test;
	setup(&test);
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
		.earliest = 10, .latest = 17, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {7, 10, 20}};
	test.query.limit = &limit;
	test.clock_page = &page;
	test.disclosure_time = 20;

	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 28 && test.reply[25] == 1);
	Assert(test.reads == 1 && test.disclosures == 1 && !test.sends);
	Assert(test.grant.cancelled && !test.grant.issued.bytes && limit.closed);
	page.sequence++;
	page.latest = 17;
	const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	Assert(send(&test, IpmEa01Status, minimal, sizeof(minimal)) == 28 && test.reply[25] == 1);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 28 && !test.sends);
}

static void expiry_keeps_unconfirmed_disclosure(void) {
	struct fixture test;
	setup(&test);
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
		.earliest = 10, .latest = 17, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {7, 10, 20}};
	test.query.limit = &limit;
	test.clock_page = &page;
	test.disclosure_time = 18;
	test.lost = true;
	Assert(!send(&test, IpmEa01Submit, submit, sizeof(submit)));
	page.sequence++;
	page.latest = 20;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 28 && limit.closed);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 1);
	Assert(test.grant.cancelled && test.grant.uncertain);
	Assert(test.grant.issued.bytes == 3 && test.sends == 1);

	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && !test.control.closed);
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlDraining && test.record.serial == 7);
}

static void returns_only_the_bound_version(void) {
	struct fixture test;
	setup(&test);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	Assert(test.sends == 1 && test.current.version == 2);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(test.reads == 1 && test.sends == 1);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 0);
	Assert(!test.grant.value.size && !test.record.serial);

	uint8_t next[sizeof(submit)];
	memcpy(next, submit, sizeof(next));
	next[4]++;
	Assert(send(&test, IpmEa01Submit, next, sizeof(next)) == 36);
	Assert(test.reply[32] == IpmEa01NotIssued && test.reply[35] == 0xf6);
	Assert(test.reads == 2 && test.sends == 1);
}

static void repeat_within_both_limits(void) {
	const ipm_query_budget_t limits[] = {{2, UINT64_MAX}, {UINT64_MAX, 6}, {3, 8}};
	const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
		struct fixture test;
		setup(&test);
		test.current.budget = limits[i];
		Assert(!send(&test, IpmEa01Submit, submit, sizeof(submit)));
		Assert(send(&test, IpmEa01Status, minimal, sizeof(minimal)) == 36);
		Assert(!test.grant.spent && test.grant.issued.bytes == 3);
		Assert(!send(&test, IpmEa01Status, status, sizeof(status)));
		Assert(test.grant.spent && test.grant.issued.bytes == 6);
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
		Assert(test.reads == 1 && test.sends == 2 && test.disclosures == 2);
	}
}

static void repeat_requires_current_permission(void) {
	struct fixture test;
	setup(&test);
	test.current.budget = (ipm_query_budget_t){3, 9};
	Assert(!send(&test, IpmEa01Submit, submit, sizeof(submit)));
	test.revoked = true;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
	test.revoked = false;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36);
	Assert(test.grant.cancelled && test.sends == 1 && test.grant.issued.bytes == 3);

	setup(&test);
	test.current.budget = (ipm_query_budget_t){3, 9};
	test.lost = true;
	Assert(!send(&test, IpmEa01Submit, submit, sizeof(submit)));
	test.lost = false;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36);
	Assert(test.grant.uncertain && test.sends == 1 && test.grant.issued.bytes == 3);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.record.serial == 7);
}

static void status_cannot_mint_a_grant(void) {
	struct fixture test;
	setup(&test);
	test.hide = true;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) && test.reply[25] == 1);
	test.hide = false;
	test.source.reply_endpoint.generation++;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) && test.reply[25] == 1);
	test.source.reply_endpoint.generation--;

	const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	Assert(send(&test, IpmEa01Status, minimal, sizeof(minimal)) == 36 && test.reply[35] == 0xf6);
	Assert(!test.sends && !test.grant.spent);
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 0);
	Assert(test.sends == 1 && test.reads == 1 && test.grant.spent);
}

static void status_after_disclosure_denial_requires_current_permission(void) {
	struct fixture test;
	for (unsigned retry = 0; retry < 2; retry++) {
		setup(&test);
		test.current.budget = (ipm_query_budget_t){2, 6};
		if (retry) Assert(!send(&test, IpmEa01Submit, submit, sizeof(submit)));

		test.revoked = true;
		test.hide_on_denial = true;
		const size_t length = retry ? send(&test, IpmEa01Status, status, sizeof(status))
					    : send(&test, IpmEa01Submit, submit, sizeof(submit));
		Assert(length == 28 && test.reply[25] == 1);
		Assert(test.grant.cancelled && test.reads == 1 && test.sends == retry);
		Assert(test.grant.issued.deliveries == retry && test.grant.issued.bytes == 3 * retry);

		/* 状態照会だけを再許可しても、取り消した本文は送出しない。 */
		test.hide = false;
		Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36);
		Assert(test.sends == retry && test.reads == 1);
	}
}

static void cancellation_is_permanent(void) {
	struct fixture test;
	setup(&test);
	test.revoked = true;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
	Assert(test.grant.cancelled && !test.grant.spent);
	test.revoked = false;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(test.sends == 0 && test.reads == 1);
}

static void stop_cancels_before_confirmation(void) {
	struct fixture test;
	setup(&test);
	test.hide = true;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) && test.reply[25] == 1);
	test.hide = false;

	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	test.source.principal.generation++;
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.reply[25] == 1);
	Assert(!test.scope.query_closed && !test.grant.cancelled);
	test.source.principal.generation--;

	test.source.reply_endpoint.generation++;
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.reply[25] == 1);
	Assert(!test.scope.query_closed && !test.grant.cancelled && !test.closes);
	test.source.reply_endpoint.generation--;

	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.reply[25] == 1);
	Assert(!test.control.closed && test.grant.cancelled);
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlStopped && !test.sends);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 0);

	uint8_t next[sizeof(submit)];
	memcpy(next, submit, sizeof(next));
	next[4]++;
	Assert(send(&test, IpmEa01Submit, next, sizeof(next)) && test.reply[25] == 1);
	Assert(test.reads == 1 && !test.sends && test.closes == 2);
}

static void refused_delivery_cancels_without_refund(void) {
	struct fixture test;
	setup(&test);
	test.current.budget = (ipm_query_budget_t){2, 6};
	test.refused = true;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(!test.grant.uncertain && test.grant.cancelled && !test.grant.confirmed);
	Assert(test.grant.issued.deliveries == 1 && test.grant.issued.bytes == 3);

	test.refused = false;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(test.sends == 1 && test.reads == 1);
	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && !test.control.closed);
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlStopped);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 0);
	Assert(!test.record.serial && test.scope.retired_through == 7);
}

static void uncertain_delivery_requires_stop_evidence(void) {
	struct fixture test;
	setup(&test);
	test.lost = true;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && !test.control.closed);
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlDraining);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 1);
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(test.record.serial == 7 && test.grant.uncertain && test.sends == 1);

	test.drained = true;
	const uint8_t control[] = {0x81, 0x82, 12, 1};
	Assert(send(&test, IpmEa01ControlStatus, control, sizeof(control)));
	Assert(test.control.phase == IpmEa01ControlStopped && test.grant.spent);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 0);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) && test.reply[25] == 1);
	Assert(test.sends == 1 && !test.record.serial);
}

static void invalid_snapshot_is_never_disclosed(void) {
	struct fixture test;
	for (size_t size = 0; size <= 4; size++) {
		setup(&test);
		test.current.size = size;
		if (size == 3) test.current.bytes[0] = 0xf6;
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
		Assert(test.reply[32] == IpmEa01NotIssued && test.reply[35] == 0xf6);
		Assert(test.grant.cancelled && !test.sends);
	}
}

static void reply_depth_includes_the_envelope(void) {
	for (size_t depth = 30; depth <= 31; depth++) {
		struct fixture test;
		setup(&test);
		test.query.byte_limit = IpmQueryMaxBytes;
		test.current.size = depth + 1;
		memset(test.current.bytes, 0x81, depth);
		test.current.bytes[depth] = 1;
		test.hide = true;
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) && test.reply[25] == 1);
		Assert(test.record.result.phase == (depth == 30 ? IpmEa01Completed : IpmEa01NotIssued));
		Assert(!test.sends);
	}
}

static void setup_stream(struct fixture *test) {
	setup(test);
	test->current = (ipm_query_value_t){{9, 1}, 1, 10, {0x82, 1, 2, 0x82, 3, 0x18, 42, 0x82, 5, 6}, {0}};
	test->query.byte_limit = 10;
	test->query.chunk_limit = 3;
}

static void invalid_repeat_contract(void) {
	const ipm_query_budget_t limits[] = {{0, 3}, {2, 0}, {2, 2}};
	for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
		struct fixture test;
		setup(&test);
		test.current.budget = limits[i];
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
		Assert(test.grant.cancelled && !test.sends && !test.disclosures);
	}

	struct fixture stream;
	setup_stream(&stream);
	stream.current.budget = (ipm_query_budget_t){3, 30};
	Assert(send(&stream, IpmEa01Submit, submit, sizeof(submit)) == 36);
	Assert(stream.grant.cancelled && !stream.sends);
}

static void continuation_uses_only_the_remaining_range(void) {
	struct fixture test;
	setup_stream(&test);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	Assert(test.grant.confirmed == 3 && !test.grant.spent);
	const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	Assert(send(&test, IpmEa01Status, minimal, sizeof(minimal)) == 36 && test.reply[35] == 0xf6);

	test.source.reply_endpoint.generation++;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) && test.reply[25] == 1);
	test.source.reply_endpoint.generation--;
	Assert(test.grant.confirmed == 3 && test.disclosures == 1);

	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 0);
	Assert(test.grant.confirmed == 7 && !test.grant.spent);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	Assert(test.grant.confirmed == 10 && test.grant.spent);
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(test.reads == 1 && test.sends == 3 && test.disclosures == 3);
}

static void revoke_between_units(void) {
	struct fixture test;
	setup_stream(&test);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	test.revoked = true;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	test.revoked = false;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(test.grant.confirmed == 3 && test.grant.cancelled && !test.grant.uncertain);
	Assert(test.sends == 1 && test.disclosures == 2);
}

static void stop_between_units(void) {
	struct fixture test;
	setup_stream(&test);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && !test.control.closed);
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
	Assert(send(&test, IpmEa01ControlStop, stop, sizeof(stop)) && test.control.closed);
	Assert(test.control.phase == IpmEa01ControlStopped);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(test.grant.cancelled && test.grant.confirmed == 3 && test.sends == 1);
}

static void uncertain_middle_unit_stays_reserved(void) {
	struct fixture test;
	setup_stream(&test);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	test.lost = true;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 0);
	test.lost = false;
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) && test.reply[27] == 1);
	Assert(test.grant.uncertain && test.grant.confirmed == 3 && test.grant.end == 7);
	Assert(test.sends == 2 && test.disclosures == 2 && !test.grant.spent);
}

static void validate_tail_before_first_delivery(void) {
	for (unsigned i = 0; i < 4; i++) {
		struct fixture test;
		setup_stream(&test);
		if (i == 0) test.query.chunk_limit = 2;
		if (i == 1) test.current.size--;
		if (i == 2) test.current.bytes[7] = 0xf6;
		if (i == 3) test.query.byte_limit--;
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
		Assert(test.reply[32] == IpmEa01NotIssued && test.grant.cancelled);
		Assert(test.sends == 0 && test.disclosures == 0 && !test.grant.end);
	}
}

static ipm_query_delivery_t deliver_byte(void *context, ipm_ea01_source_t source, ipm_cbor_span_t frame) {
	struct fixture *test = context;
	Assert(source.reply_endpoint.id == 17 && source.reply_endpoint.generation == 5);
	Assert(frame.len == 36 && frame.data[35] == test->sends % 24);
	Assert(test->grant.confirmed == test->sends && test->grant.end == test->sends + 1);
	test->sends++;
	return IpmQueryDelivered;
}

static void cut_off_at_every_byte(void) {
	for (unsigned cut = 0; cut <= IpmQueryMaxBytes; cut++) {
		struct fixture test;
		setup(&test);
		test.query.deliver = deliver_byte;
		test.query.byte_limit = IpmQueryMaxBytes;
		test.query.chunk_limit = IpmQueryMaxBytes;
		test.current.size = IpmQueryMaxBytes;
		for (unsigned i = 0; i < IpmQueryMaxBytes; i++)
			test.current.bytes[i] = (uint8_t)(i % 24);

		test.hide = true;
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) && test.reply[25] == 1);
		test.hide = false;
		for (unsigned i = 0; i < cut; i++)
			Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 0);

		test.revoked = true;
		Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36 && test.reply[35] == 0xf6);
		test.revoked = false;
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
		Assert(test.grant.confirmed == cut && test.sends == cut && test.reads == 1);
	}
}

#ifdef IPM_TEST_CONCURRENCY
#include "query_stop.h"
#endif

#include "query_transport.h"
#include "query_reservation.h"

#include "query_disclosure.h"

int main(void) {
	RunTest(reserve_query_grant);
	RunTest(disclose_saved_version);
	RunTest(disclosure_binding);
	RunTest(disclose_range);
	RunTest(reject_range);
	RunTest(stop_range);
	RunTest(disclosure_loss);
	RunTest(disclosure_retirement);
	RunTest(disclosure_revoked);
	RunTest(materialize_once);
	RunTest(reservation_mismatch);
	RunTest(reservation_cutoff);
	RunTest(status_after_materialization_denial);
#ifdef IPM_TEST_CONCURRENCY
	RunTest(parallel_unit_cutoff);
	RunTest(parallel_query_stop);
	RunTest(parallel_materialization);
	RunTest(parallel_disclosure);
#endif
	RunTest(ack_waits_for_disclosure);
	RunTest(stop_preempts_disclosure);
	RunTest(deadline_after_query_authorization);
	RunTest(expiry_keeps_unconfirmed_disclosure);
	RunTest(returns_only_the_bound_version);
	RunTest(invalid_repeat_contract);
	RunTest(repeat_within_both_limits);
	RunTest(repeat_requires_current_permission);
	RunTest(status_cannot_mint_a_grant);
	RunTest(status_after_disclosure_denial_requires_current_permission);
	RunTest(cancellation_is_permanent);
	RunTest(stop_cancels_before_confirmation);
	RunTest(refused_delivery_cancels_without_refund);
	RunTest(uncertain_delivery_requires_stop_evidence);
	RunTest(invalid_snapshot_is_never_disclosed);
	RunTest(reply_depth_includes_the_envelope);
	RunTest(continuation_uses_only_the_remaining_range);
	RunTest(revoke_between_units);
	RunTest(stop_between_units);
	RunTest(uncertain_middle_unit_stays_reserved);
	RunTest(delayed_unit_identity);
	RunTest(delayed_unit_deadline);
	RunTest(delayed_unit_revocation);
	RunTest(delayed_repeat_identity);
	RunTest(delayed_unit_cutoff);
	RunTest(validate_tail_before_first_delivery);
	RunTest(cut_off_at_every_byte);
	return ipm_test_end();
}
