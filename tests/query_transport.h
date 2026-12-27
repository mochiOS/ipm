/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

struct transfer_fixture {
	struct fixture test;
	ipm_query_transfer_t queued;
	ipm_query_transfer_t receipt;
	ipm_query_delivery_t result;
	uint8_t frame[IpmEa01ReplyCapacity + IpmQueryMaxBytes];
	size_t length;
	bool stop;
	bool cancel_requested;
};

static ipm_query_delivery_t enqueue_unit(void *context, const ipm_query_transfer_t *unit,
					ipm_cbor_span_t frame) {
	struct transfer_fixture *queue = context;
	Assert(!ipm_query_poll(&queue->test.scope, 0));
	Assert(frame.len <= sizeof(queue->frame));
	queue->queued = *unit;
	queue->length = frame.len;
	memcpy(queue->frame, frame.data, frame.len);
	return deliver(context, unit->source, frame);
}

static ipm_query_delivery_t poll_unit(void *context, uint64_t serial, ipm_query_transfer_t *receipt) {
	struct transfer_fixture *queue = context;
	Assert(serial == queue->queued.serial);
#ifdef IPM_TEST_CONCURRENCY
	if (queue->test.pause) pause_query(&queue->test);
#endif
	if (queue->stop) {
		const uint8_t stop[] = {0x81, 0x82, 8, 1};
		Assert(send(&queue->test, IpmEa01ControlStop, stop, sizeof(stop)));
	}
	queue->cancel_requested = queue->test.grant.cancelled;
	*receipt = queue->receipt;
	return queue->result;
}

static void setup_transfer(struct transfer_fixture *queue, bool repeat, ipm_time_limit_t *limit,
			   ipm_clock_page_t *page) {
	static const ipm_query_transport_t transport = {UINT64_MAX, enqueue_unit, poll_unit};
	*queue = (struct transfer_fixture){.result = IpmQueryUncertain};
	struct fixture *test = &queue->test;
	if (repeat) {
		setup(test);
		test->current.budget = (ipm_query_budget_t){2, 6};
	} else {
		setup_stream(test);
	}
	test->query.limit = limit;
	test->clock_page = page;
	test->disclosure_time = 17;
	ipm_ea01_scope_config_t config = test->scope.config;
	config.transport = &transport;
	Assert(!ipm_ea01_bind(&test->scope, &config));
	test->query.deliver = NULL;
	Assert(ipm_ea01_bind(&test->scope, &config));
	test->lost = true;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(send(test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	Assert(queue->length == 38 && queue->frame[37] == 2);
	Assert(queue->queued.first == 0 && queue->queued.end == 3 && queue->queued.ordinal == 1);
}

static void setup_transport(struct transfer_fixture *queue, bool repeat) {
	setup_transfer(queue, repeat, NULL, NULL);
}

/* 期限到達前に渡した一単位は、取消と受信のどちらが先かを確認してから確定する。 */
static void pending_deadline(bool received, uint64_t latest, bool clock_lost) {
	struct transfer_fixture queue;
	ipm_clock_page_t page = {
		.version = IpmClockVersion, .boot_epoch = 11, .sequence = 1, .epoch = 7, .guarantees = 1,
		.earliest = 10, .latest = 16, .boundary_delay = 1};
	ipm_time_limit_t limit = {.clock = {.page = &page}, .deadline = {7, 10, 20}};
	setup_transfer(&queue, false, &limit, &page);
	struct fixture *test = &queue.test;

	page.sequence++;
	page.latest = 18;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(!queue.cancel_requested && test->grant.uncertain);

	page.sequence++;
	page.latest = latest;
	if (clock_lost) page.guarantees = 0;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(queue.cancel_requested && test->grant.uncertain);
	Assert(limit.closed == (clock_lost || latest >= limit.deadline.expires_at));
	Assert(!test->grant.confirmed && test->record.serial == 7);

	queue.result = received ? IpmQueryDelivered : IpmQueryNotDelivered;
	queue.receipt = queue.queued;
	queue.receipt.ordinal++;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(test->grant.uncertain && !test->grant.confirmed);
	queue.receipt = queue.queued;
	Assert(ipm_query_poll(&test->scope, 0));
	Assert(test->grant.cancelled && !test->grant.uncertain);
	Assert(test->grant.confirmed == (received ? 3u : 0u));
	Assert(test->grant.issued.deliveries == 1 && test->grant.issued.bytes == 3);
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 28 && test->sends == 1);
}

static void delayed_unit_deadline(void) {
	/* 遅延上限を足して期限と等しい場合も、当該返却枠を再利用しない。 */
	for (unsigned received = 0; received < 2; received++) {
		pending_deadline(received, 19, false);
		pending_deadline(received, 20, false);
		pending_deadline(received, 18, true);
	}
}

static void pending_revocation(bool repeat, bool received) {
	struct transfer_fixture queue;
	setup_transport(&queue, repeat);
	struct fixture *test = &queue.test;

	/* 受信の有無が分からない間に開示権限だけを失効させる。 */
	test->revoked = true;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(queue.cancel_requested && test->grant.cancelled && test->grant.uncertain);
	Assert(test->record.serial == 7 && !test->grant.confirmed);
	Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) == 28 && test->reply[27] == 1);

	/* 権限が戻っても取消を継続し、以前の受領票では確定しない。 */
	test->revoked = false;
	queue.result = received ? IpmQueryDelivered : IpmQueryNotDelivered;
	queue.receipt = queue.queued;
	queue.receipt.epoch--;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(queue.cancel_requested && test->grant.uncertain);
	queue.receipt = queue.queued;
	Assert(ipm_query_poll(&test->scope, 0));
	Assert(!test->grant.uncertain && test->grant.cancelled);
	Assert(test->grant.confirmed == (received ? 3u : 0u));
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 36);
	Assert(test->sends == 1 && test->reads == 1 && test->disclosures == 1);
	Assert(test->grant.issued.deliveries == 1 && test->grant.issued.bytes == 3);
}

static void delayed_unit_revocation(void) {
	for (unsigned received = 0; received < 2; received++) {
		pending_revocation(false, received);
		pending_revocation(true, received);
	}
}

static void delayed_unit_identity(void) {
	struct transfer_fixture queue;
	setup_transport(&queue, false);
	struct fixture *test = &queue.test;
	queue.receipt = queue.queued;
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) && test->reply[27] == 1);
	queue.result = IpmQueryDelivered;
	Assert(!ipm_query_poll(&test->scope, 1));

	/* 各識別子を個別に変更し、確認位置と消費量が動かないことを検査する。 */
	ipm_query_transfer_t *r = &queue.receipt;
	uint64_t *fields[] = {&r->epoch, &r->scope.id, &r->scope.generation, &r->serial,
		&r->source.principal.id, &r->source.principal.generation, &r->source.reply_endpoint.id,
		&r->source.reply_endpoint.generation, &r->target.id, &r->target.generation,
		&r->version, &r->ordinal};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		*fields[i] ^= 2;
		Assert(!ipm_query_poll(&test->scope, 0));
		*fields[i] ^= 2;
	}
	r->first++;
	Assert(!ipm_query_poll(&test->scope, 0));
	r->first--;
	r->end++;
	Assert(!ipm_query_poll(&test->scope, 0));
	r->end--;
	Assert(test->grant.uncertain && !test->grant.confirmed && test->grant.issued.bytes == 3);

	Assert(ipm_query_poll(&test->scope, 0));
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(test->grant.confirmed == 3 && test->sends == 1);
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 0);
	Assert(queue.queued.first == 3 && queue.queued.end == 7 && queue.queued.ordinal == 2);
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(test->grant.confirmed == 3 && test->grant.uncertain);
	queue.receipt = queue.queued;
	Assert(ipm_query_poll(&test->scope, 0));
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 0);
	queue.receipt = queue.queued;
	Assert(ipm_query_poll(&test->scope, 0));
	Assert(test->grant.confirmed == 10 && test->grant.spent && test->reads == 1);
	Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) && !test->record.serial);
	Assert(!ipm_query_poll(&test->scope, 0));
}

/* 同じ版・同じ範囲の再送でも、一回目の確認を二回目に使えない。 */
static void delayed_repeat_identity(void) {
	struct transfer_fixture queue;
	setup_transport(&queue, true);
	struct fixture *test = &queue.test;
	queue.receipt = queue.queued;
	queue.result = IpmQueryDelivered;
	Assert(ipm_query_poll(&test->scope, 0));
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 0);
	Assert(queue.queued.ordinal == 2 && queue.queued.first == 0 && queue.queued.end == 3);
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(test->grant.uncertain && test->grant.spent);

	queue.receipt = queue.queued;
	Assert(ipm_query_poll(&test->scope, 0));
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 36 && test->reply[35] == 0xf6);
	Assert(test->grant.issued.bytes == 6 && test->sends == 2 && test->reads == 1);
}

static void delayed_unit_cutoff(void) {
	for (unsigned mode = 0; mode < 3; mode++) {
		struct transfer_fixture queue;
		setup_transport(&queue, false);
		struct fixture *test = &queue.test;
		const uint8_t stop[] = {0x81, 0x82, 8, 1};
		if (mode == 0) Assert(send(test, IpmEa01ControlStop, stop, sizeof(stop)));
		queue.stop = mode == 1;
		queue.result = mode == 2 ? IpmQueryNotDelivered : IpmQueryDelivered;
		queue.receipt = queue.queued;
		Assert(ipm_query_poll(&test->scope, 0));
		Assert(test->grant.confirmed == (mode == 2 ? 0u : 3u));
		Assert(test->grant.cancelled && !test->grant.uncertain);
		Assert(test->grant.issued.deliveries == 1 && test->grant.issued.bytes == 3);
		Assert(send(test, IpmEa01Status, status, sizeof(status)) == 36 && test->reply[35] == 0xf6);
		Assert(test->sends == 1 && test->disclosures == 1);
	}
}

#ifdef IPM_TEST_CONCURRENCY
static void *settle_delayed_unit(void *context) {
	struct transfer_fixture *queue = context;
	Assert(ipm_query_poll(&queue->test.scope, 0));
	return NULL;
}

/* 転送担当が確認中でも停止要求を受け付け、二重確認と ACK による回収を防ぐ。 */
static void parallel_unit_cutoff(void) {
	struct transfer_fixture queue;
	setup_transport(&queue, false);
	struct fixture *test = &queue.test;
	queue.result = IpmQueryDelivered;
	queue.receipt = queue.queued;

	pthread_barrier_t barrier;
	pthread_t worker;
	Assert(!pthread_barrier_init(&barrier, NULL, 2));
	test->pause = &barrier;
	if (pthread_create(&worker, NULL, settle_delayed_unit, &queue)) {
		Assert(false);
		pthread_barrier_destroy(&barrier);
		return;
	}

	pthread_barrier_wait(&barrier);
	request_stop(test, test->source);
	Assert(!ipm_query_poll(&test->scope, 0));
	Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) && test->reply[25] == 1);
	Assert(test->record.serial == 7 && test->grant.uncertain);
	pthread_barrier_wait(&barrier);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&barrier));

	Assert(test->scope.query_closed && test->grant.cancelled);
	Assert(test->grant.confirmed == 3 && !test->grant.uncertain);
	Assert(send(test, IpmEa01Status, status, sizeof(status)) == 36 && test->reply[35] == 0xf6);
	Assert(test->sends == 1 && test->grant.issued.bytes == 3);
}
#endif
