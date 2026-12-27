/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

enum { Capacity = 8 };

struct full_queue {
	struct fixture test;
	ipm_ea01_record_t records[Capacity];
	ipm_query_grant_t grants[Capacity];
	ipm_query_transfer_t units[Capacity];
	uint8_t envelopes[Capacity * 64];
	int cpu;
	bool settled;
};

static ipm_query_delivery_t queue_pending(void *context, const ipm_query_transfer_t *unit,
					  ipm_cbor_span_t frame) {
	struct full_queue *queue = context;
	Assert(frame.len == 38 && unit->serial == queue->test.sends + 1);
	if (queue->test.sends >= Capacity) return IpmQueryNotDelivered;
	queue->units[queue->test.sends++] = *unit;
	return IpmQueryUncertain;
}

static ipm_query_delivery_t confirm_pending(void *context, uint64_t serial, ipm_query_transfer_t *receipt) {
	struct full_queue *queue = context;
	if (!serial || serial > Capacity) return IpmQueryUncertain;
	if (queue->test.pause) pause_query(&queue->test);
	*receipt = queue->units[serial - 1];
	return serial % 2 ? IpmQueryDelivered : IpmQueryNotDelivered;
}

static bool close_full_queue(void *context, ipm_ea01_ref_t target) {
	struct full_queue *queue = context;
	Assert(target.id == 8 && queue->test.scope.query_closed);
	for (size_t i = 0; i < Capacity; i++) Assert(queue->grants[i].cancelled);
	queue->test.closes++;
	return true;
}

static ipm_ea01_control_phase_t observe_full_queue(void *context, ipm_ea01_ref_t target) {
	struct full_queue *queue = context;
	Assert(target.id == 8);
	for (size_t i = 0; i < Capacity; i++) {
		if (queue->grants[i].uncertain) return IpmEa01ControlDraining;
	}
	return IpmEa01ControlStopped;
}

static size_t submit_number(struct fixture *test, uint8_t serial) {
	uint8_t request[sizeof(submit)];
	memcpy(request, submit, sizeof(request));
	request[4] = serial;
	return send(test, IpmEa01Submit, request, sizeof(request));
}

static void fill_queue(struct full_queue *queue) {
	static const ipm_query_transport_t transport = {2, queue_pending, confirm_pending};
	struct fixture *test = &queue->test;
	setup(test);
	test->query.grants = queue->grants;
	test->query.count = Capacity;
	test->query.deliver = NULL;
	ipm_ea01_scope_config_t config = test->scope.config;
	config.records = queue->records;
	config.count = Capacity;
	config.envelopes = queue->envelopes;
	config.envelope_capacity = sizeof(queue->envelopes);
	config.controls.close = close_full_queue;
	config.controls.observe = observe_full_queue;
	config.transport = &transport;
	Assert(ipm_ea01_bind(&test->scope, &config));

	const ipm_query_value_t value = test->current;
	for (uint8_t serial = 1; serial <= Capacity; serial++) {
		test->current = value;
		Assert(!submit_number(test, serial));
		Assert(queue->grants[serial - 1].uncertain);
	}
	Assert(submit_number(test, Capacity + 1) == 28 && test->reply[25] == 1);
	Assert(test->reads == Capacity && test->sends == Capacity);
}

static void *poll_last(void *context) {
	struct full_queue *queue = context;
	pin_thread(queue->cpu);
	queue->settled = ipm_query_poll(&queue->test.scope, Capacity - 1);
	return NULL;
}

static void check_pending_stop(struct fixture *test) {
	const uint8_t observe[] = {0x81, 0x82, 12, 1};
	const uint8_t through[] = {0x82, 0x82, 11, 2, Capacity};
	Assert(send(test, IpmEa01ControlStatus, observe, sizeof(observe)));
	Assert(test->control.phase == IpmEa01ControlDraining);
	Assert(send(test, IpmEa01Ack, through, sizeof(through)) == 28 && test->reply[27] == 1);
	Assert(!test->scope.retired_through);
}

/* 到着順を逆にし、最後の1件には前の起動の確認を先に渡す。 */
static void drain_queue(struct full_queue *queue) {
	struct fixture *test = &queue->test;
	for (size_t i = Capacity - 1; i > 1; i--) {
		check_pending_stop(test);
		Assert(ipm_query_poll(&test->scope, i - 1));
	}

	queue->units[0].epoch--;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(queue->grants[0].uncertain && !queue->grants[0].confirmed);
	check_pending_stop(test);
	queue->units[0].epoch++;
	Assert(ipm_query_poll(&test->scope, 0));
}

static void check_deliveries(struct full_queue *queue) {
	for (size_t i = 0; i < Capacity; i++) {
		const ipm_query_grant_t *grant = &queue->grants[i];
		Assert(queue->records[i].serial == i + 1 && grant->cancelled && !grant->uncertain);
		Assert(grant->issued.deliveries == 1 && grant->issued.bytes == 3);
		Assert(grant->confirmed == (i % 2 ? 0u : 3u));
		Assert(!ipm_query_poll(&queue->test.scope, i));
	}
}

/* 最後の枠の完了処理を別 CPU に固定し、通常受付が使えない間に遮断を予約する。 */
static void stop_full_queue(int cpu) {
	struct full_queue queue = {.cpu = cpu};
	struct fixture *test = &queue.test;
	fill_queue(&queue);
	pthread_barrier_t pause;
	if (pthread_barrier_init(&pause, NULL, 2)) {
		Assert(false);
		return;
	}
	test->pause = &pause;
	pthread_t worker;
	if (pthread_create(&worker, NULL, poll_last, &queue)) {
		pthread_barrier_destroy(&pause);
		Assert(false);
		return;
	}

	pthread_barrier_wait(&pause);
	Assert(submit_number(test, Capacity + 1) == 28 && test->reply[25] == 1);
	request_stop(test, test->source);
	request_stop(test, test->source);
	Assert(!test->closes && !test->scope.query_closed);
	pthread_barrier_wait(&pause);
	Assert(!pthread_join(worker, NULL));
	test->pause = NULL;
	Assert(!pthread_barrier_destroy(&pause));
	Assert(queue.settled && test->control.closed && test->closes == 1);

	drain_queue(&queue);
	const uint8_t observe[] = {0x81, 0x82, 12, 1};
	const uint8_t through[] = {0x82, 0x82, 11, 2, Capacity};
	Assert(send(test, IpmEa01ControlStatus, observe, sizeof(observe)));
	Assert(test->control.phase == IpmEa01ControlStopped);
	check_deliveries(&queue);
	Assert(send(test, IpmEa01Ack, through, sizeof(through)) == 28 && !test->reply[27]);
	Assert(test->scope.retired_through == Capacity);
	for (size_t i = 0; i < Capacity; i++) Assert(!queue.records[i].serial && !queue.grants[i].issued.bytes);
	Assert(submit_number(test, Capacity + 1) == 28 && test->reply[25] == 1);
	Assert(test->reads == Capacity && test->sends == Capacity && test->closes == 1);
}
