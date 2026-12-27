/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_QUERY_RESERVATION_H
#define IPM_QUERY_RESERVATION_H

static ipm_query_resolution_t resolve(void *context, const ipm_query_grant_t *slot,
				      ipm_query_value_t *result) {
	struct fixture *test = context;
	Assert(slot->request.serial == 7 && slot->scope.id == 11 && slot->scope.generation == 2);
	Assert(!slot->value.size && !slot->issued.deliveries && !slot->issued.bytes);
	test->polls++;
	if (test->waiting) return IpmQueryWaiting;
#ifdef IPM_TEST_CONCURRENCY
	if (test->pause) {
		pthread_barrier_wait(test->pause);
		pthread_barrier_wait(test->pause);
	}
#endif
	*result = test->result;
	return IpmQueryReady;
}

static void reserve_value(struct fixture *test) {
	setup(test);
	test->current.budget = (ipm_query_budget_t){1, 3};
	test->result = test->current;
	test->current.size = 0;
	memset(test->current.bytes, 0, sizeof(test->current.bytes));
	test->query.resolve = resolve;
	test->waiting = true;
	Assert(send(test, IpmEa01Submit, submit, sizeof(submit)) == 36);
	Assert(test->reply[32] == IpmEa01InProgress && test->reply[35] == 0xf6);
	Assert(!test->sends && test->polls == 1 && !test->materializations);
	test->waiting = false;
}

static void materialize_once(void) {
	struct fixture test;
	reserve_value(&test);
	const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	Assert(send(&test, IpmEa01Status, minimal, sizeof(minimal)) == 36);
	Assert(test.polls == 1 && test.reply[32] == IpmEa01InProgress);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) == 28 && test.reply[27] == 1);
	Assert(!send(&test, IpmEa01Status, status, sizeof(status)));
	Assert(test.sends == 1 && test.grant.spent && test.grant.issued.bytes == 3);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36 && test.reply[35] == 0xf6);
	Assert(test.reads == 1 && test.polls == 2 && test.materializations == 1);
	Assert(send(&test, IpmEa01Ack, ack, sizeof(ack)) == 28 && !test.reply[27]);
	Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 28 && test.reply[25] == 1);
	Assert(test.reads == 1 && test.sends == 1);
}

static void reservation_mismatch(void) {
	for (size_t i = 0; i < 6; i++) {
		struct fixture test;
		reserve_value(&test);
		if (i == 0) test.result.version++;
		if (i == 1) test.result.target.generation++;
		if (i == 2) test.result.target.id++;
		if (i == 3) test.result.budget.bytes++;
		if (i == 4) test.result.budget.deliveries++;
		if (i == 5) test.result.size--;

		Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36);
		Assert(test.grant.cancelled && !test.grant.value.size && !test.sends);
		Assert(test.reply[32] == IpmEa01Completed && test.reply[33] == IpmEa01OutcomeFailure);
		Assert(send(&test, IpmEa01Submit, submit, sizeof(submit)) == 36);
		Assert(test.reads == 1 && test.polls == 2 && !test.materializations);
		const uint8_t minimal[] = {0x83, 0x82, 11, 2, 7, 0xf4};
		Assert(send(&test, IpmEa01Status, minimal, sizeof(minimal)) == 36);
		Assert(test.reply[33] == IpmEa01OutcomeFailure && test.reply[34] == IpmEa01ReasonNone);
		Assert(test.record.result.reason == IpmEa01ReasonDenied && test.reply[35] == 0xf6);
	}
}

static void status_after_materialization_denial(void) {
	struct fixture test;
	reserve_value(&test);
	test.revoked = true;
	test.hide_on_denial = true;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 28 && test.reply[25] == 1);
	Assert(test.grant.cancelled && !test.grant.issued.bytes && !test.sends);
	Assert(test.materializations == 1 && test.record.result.outcome == IpmEa01OutcomeFailure);

	test.hide = false;
	Assert(send(&test, IpmEa01Status, status, sizeof(status)) == 36);
	Assert(test.reply[33] == IpmEa01OutcomeFailure && test.reply[34] == IpmEa01ReasonNone);
	Assert(test.materializations == 1 && test.polls == 2 && !test.sends);
}

static void reservation_cutoff(void) {
	for (size_t i = 0; i < 3; i++) {
		struct fixture test;
		reserve_value(&test);
		ipm_clock_page_t page = {
			.version = IpmClockVersion, .boot_epoch = 11, .epoch = 2, .sequence = 1, .guarantees = 1,
			.earliest = 10, .latest = 19, .boundary_delay = 1};
		ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {2, 10, 20}};
		if (i == 0) test.revoked = true;
		if (i == 1) test.query.limit = &limit;
		if (i == 2) {
			const uint8_t stop[] = {0x81, 0x82, 8, 1};
			send(&test, IpmEa01ControlStop, stop, sizeof(stop));
		}

		send(&test, IpmEa01Status, status, sizeof(status));
		Assert(test.grant.cancelled && !test.grant.issued.bytes && !test.sends);
		Assert(test.materializations == (i == 2 ? 0u : 1u));
		test.revoked = false;
		send(&test, IpmEa01Submit, submit, sizeof(submit));
		Assert(!test.sends && test.reads == 1);
	}
}

#ifdef IPM_TEST_CONCURRENCY
static void *resolve_first(void *context) {
	struct fixture *test = context;
	Assert(!send(test, IpmEa01Status, status, sizeof(status)));
	return NULL;
}

static void parallel_materialization(void) {
	struct fixture test;
	reserve_value(&test);
	pthread_barrier_t pause;
	if (pthread_barrier_init(&pause, NULL, 2)) {
		Assert(false);
		return;
	}
	test.pause = &pause;
	pthread_t worker;
	if (pthread_create(&worker, NULL, resolve_first, &test)) {
		pthread_barrier_destroy(&pause);
		Assert(false);
		return;
	}

	pthread_barrier_wait(&pause);
	uint8_t frame[IpmFrameHeaderSize + sizeof(submit)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01Submit, sizeof(submit), 19);
	memcpy(frame + IpmFrameHeaderSize, submit, sizeof(submit));
	const size_t length = ipm_ea01_receive(&test.scope, test.source, frame, sizeof(frame), reply, sizeof(reply));
	Assert(length == 28 && reply[25] == 1 && !test.sends);
	pthread_barrier_wait(&pause);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&pause));
	Assert(test.polls == 2 && test.sends == 1 && test.materializations == 1 && test.grant.spent);
}
#endif

#endif
