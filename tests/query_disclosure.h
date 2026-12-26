/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

static const uint8_t again[] = {
	0x8a, 0x82, 11, 2, 8, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 'r', 'e', 't', 'u', 'r', 'n',
	1, 0x82, 1, 2, 0x82, 16, 1, 0xf6, 0x82, 17, 5, 0x84, 0x82, 11, 2, 7, 0x82, 9, 1, 1};

struct disclosure_case {
	struct fixture test;
	ipm_ea01_record_t records[3];
	ipm_query_grant_t grants[3];
	uint8_t envelopes[192];
	ipm_query_disclosure_t rule;
};

static bool allow_saved(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	struct fixture *test = context;
	Assert(grant->origin == 7 && grant->request.authority.id == 16);
#ifdef IPM_TEST_CONCURRENCY
	if (boundary == IpmQueryAccept && test->pause) {
		pthread_barrier_wait(test->pause);
		pthread_barrier_wait(test->pause);
	}
#endif
	if (boundary == IpmQueryObserve && test->hide) test->revoked = true;
	return boundary == IpmQueryObserve || !test->revoked;
}

static ipm_query_delivery_t receive_saved(void *context, ipm_ea01_source_t destination, ipm_cbor_span_t frame) {
	struct fixture *test = context;
	Assert(destination.reply_endpoint.id == 17 && destination.reply_endpoint.generation == 5);
	Assert(frame.len == 38 && !memcmp(frame.data + 35, (uint8_t[]){0x82, 1, 2}, 3));
	test->sends++;
	return test->lost ? IpmQueryUncertain : IpmQueryDelivered;
}

static ipm_query_delivery_t receive_range(void *context, ipm_ea01_source_t destination, ipm_cbor_span_t frame) {
	struct fixture *test = context;
	const uint8_t expected[] = {1, 2, 3, 4, 2, 3};
	Assert(destination.reply_endpoint.id == 17 && destination.reply_endpoint.generation == 5);
	Assert(test->sends < sizeof(expected) && frame.len == 38 &&
	       !memcmp(frame.data + 35, (uint8_t[]){0x82, expected[test->sends], 0}, 3));
	test->sends++;
	return test->lost ? IpmQueryUncertain : IpmQueryDelivered;
}

static void bind_saved(struct disclosure_case *trial, bool lost, size_t first, size_t units, size_t bytes) {
	*trial = (struct disclosure_case){.rule = {
		.origin = 7, .target = {9, 1}, .version = 1, .authority = {16, 1},
		.first = first, .units = units, .budget = {units ? units : 1, bytes}, .authorize = allow_saved}};
	struct fixture *test = &trial->test;
	setup(test);
	test->lost = lost;
	test->query.count = 3;
	test->query.grants = trial->grants;
	test->query.deliver = units ? receive_range : receive_saved;
	if (units) {
		test->query.chunk_limit = 5;
		test->query.byte_limit = 15;
		test->current = (ipm_query_value_t){{9, 1}, 1, 12, {0x82, 1, 0, 0x82, 2, 0, 0x82, 3, 0, 0x82, 4, 0}, {0}};
	}

	ipm_ea01_scope_config_t config = test->scope.config;
	config.records = trial->records;
	config.count = 3;
	config.envelopes = trial->envelopes;
	config.envelope_capacity = sizeof(trial->envelopes);
	config.disclosure = &trial->rule;
	Assert(ipm_ea01_bind(&test->scope, &config));
	Assert(send(test, IpmEa01Submit, submit, sizeof(submit)) == 0);
	Assert(test->sends == 1 && test->current.version == 2);
}

static void prepare_saved(struct disclosure_case *trial, bool lost) {
	bind_saved(trial, lost, 0, 0, 3);
}

static const uint8_t portion[] = {
	0x8a, 0x82, 11, 2, 8, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 'r', 'e', 't', 'u', 'r', 'n',
	2, 0x82, 1, 2, 0x82, 16, 1, 0xf6, 0x82, 17, 5, 0x86, 0x82, 11, 2, 7, 0x82, 9, 1, 1, 1, 2};

static void finish_stream(struct fixture *test) {
	for (unsigned i = 1; i < 4; i++)
		Assert(send(test, IpmEa01Status, status, sizeof(status)) == 0);
	Assert(test->sends == 4 && test->reads == 1);
}

static void disclose_range(void) {
	struct disclosure_case trial;
	bind_saved(&trial, false, 1, 2, 6);
	struct fixture *test = &trial.test;
	finish_stream(test);

	Assert(send(test, IpmEa01Submit, portion, sizeof(portion)) == 0);
	const ipm_query_grant_t *slot = &trial.grants[1];
	Assert(trial.rule.consumed && slot->confirmed == 3 && slot->value.size == 6);
	Assert(!memcmp(slot->value.bytes, (uint8_t[IpmQueryMaxBytes]){0x82, 2, 0, 0x82, 3, 0}, IpmQueryMaxBytes));
	Assert(send(test, IpmEa01Submit, portion, sizeof(portion)) == 0);
	Assert(send(test, IpmEa01Submit, portion, sizeof(portion)) != 0);
	Assert(slot->spent && slot->issued.deliveries == 2 && slot->issued.bytes == 6);
	Assert(test->sends == 6 && test->reads == 1 && trial.grants[0].issued.bytes == 12);
}

static void reject_range(void) {
	struct disclosure_case trial;
	for (unsigned i = 0; i < 5; i++) {
		bind_saved(&trial, false, i == 3 ? 3 : 1, 2, i == 2 ? 5 : 6);
		if (i != 4) finish_stream(&trial.test);
		uint8_t changed[sizeof(portion)];
		memcpy(changed, portion, sizeof(changed));
		if (i == 0) changed[39] = 0;
		if (i == 1) changed[40] = 3;
		if (i == 3) changed[39] = 3;

		Assert(send(&trial.test, IpmEa01Submit, changed, sizeof(changed)) != 0);
		Assert(!trial.rule.consumed && !trial.grants[1].value.size && trial.test.reads == 1);
	}
}

static void stop_range(void) {
	struct disclosure_case trial;
	bind_saved(&trial, false, 1, 2, 6);
	finish_stream(&trial.test);
	trial.test.lost = true;
	Assert(send(&trial.test, IpmEa01Submit, portion, sizeof(portion)) == 0);
	Assert(send(&trial.test, IpmEa01Submit, portion, sizeof(portion)) != 0);
	Assert(trial.grants[1].uncertain && trial.grants[1].issued.bytes == 3 && trial.test.sends == 5);

	bind_saved(&trial, false, 1, 2, 6);
	finish_stream(&trial.test);
	Assert(send(&trial.test, IpmEa01Submit, portion, sizeof(portion)) == 0);
	trial.test.revoked = true;
	Assert(send(&trial.test, IpmEa01Submit, portion, sizeof(portion)) != 0);
	Assert(trial.grants[1].cancelled && trial.grants[1].issued.bytes == 3 && trial.test.sends == 5);
}

static void disclose_saved_version(void) {
	struct disclosure_case trial;
	prepare_saved(&trial, false);
	struct fixture *test = &trial.test;

	Assert(send(test, IpmEa01Submit, again, sizeof(again)) == 0);
	Assert(trial.rule.consumed && test->sends == 2 && test->reads == 1);
	Assert(send(test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(send(test, IpmEa01Status, status, sizeof(status)) != 0);

	uint8_t next[sizeof(again)];
	memcpy(next, again, sizeof(next));
	next[4]++;
	Assert(send(test, IpmEa01Submit, next, sizeof(next)) != 0);
	Assert(trial.records[2].result.phase == IpmEa01NotIssued);
	Assert(trial.grants[0].issued.deliveries == 1 && trial.grants[1].issued.deliveries == 1);
	Assert(test->reads == 1 && test->sends == 2);
}

static void disclosure_binding(void) {
	const size_t fields[] = {19, 24, 25, 32, 33, 34, 36, 37, 38};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		struct disclosure_case trial;
		prepare_saved(&trial, false);
		uint8_t changed[sizeof(again)];
		memcpy(changed, again, sizeof(again));
		changed[fields[i]]++;
		Assert(send(&trial.test, IpmEa01Submit, changed, sizeof(changed)) != 0);
		Assert(!trial.rule.consumed && trial.test.reads == 1 && trial.test.sends == 1);
	}
}

static void disclosure_retirement(void) {
	struct disclosure_case trial;
	prepare_saved(&trial, false);
	Assert(send(&trial.test, IpmEa01Ack, ack, sizeof(ack)) != 0);
	Assert(!trial.records[0].serial);
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(!trial.rule.consumed && trial.test.sends == 1 && trial.test.reads == 1);

	prepare_saved(&trial, false);
	const uint8_t retire[] = {0x82, 0x82, 11, 2, 8};
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) == 0);
	Assert(send(&trial.test, IpmEa01Ack, retire, sizeof(retire)) != 0);
	Assert(!trial.records[0].serial && !trial.records[1].serial);
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(trial.rule.consumed && trial.test.sends == 2 && trial.test.reads == 1);
}

static void disclosure_loss(void) {
	struct disclosure_case trial;
	prepare_saved(&trial, true);
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(!trial.rule.consumed && trial.test.sends == 1);

	prepare_saved(&trial, false);
	trial.test.lost = true;
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) == 0);
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(trial.rule.consumed && trial.grants[1].uncertain && trial.test.sends == 2);
}

static void disclosure_revoked(void) {
	struct disclosure_case trial;
	prepare_saved(&trial, false);
	trial.test.revoked = true;
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(!trial.rule.consumed && trial.test.sends == 1);

	prepare_saved(&trial, false);
	trial.test.hide = true;
	Assert(send(&trial.test, IpmEa01Submit, again, sizeof(again)) != 0);
	Assert(trial.rule.consumed && trial.grants[1].cancelled && trial.test.sends == 1);
}

#ifdef IPM_TEST_CONCURRENCY
static void *disclose_first(void *context) {
	struct fixture *test = context;
	Assert(!send(test, IpmEa01Submit, again, sizeof(again)));
	return NULL;
}

static void parallel_disclosure(void) {
	struct disclosure_case trial;
	prepare_saved(&trial, false);
	struct fixture *test = &trial.test;
	pthread_barrier_t pause;
	if (pthread_barrier_init(&pause, NULL, 2)) {
		Assert(false);
		return;
	}
	test->pause = &pause;
	pthread_t worker;
	if (pthread_create(&worker, NULL, disclose_first, test)) {
		pthread_barrier_destroy(&pause);
		Assert(false);
		return;
	}

	/* 追加枠の確定中は、別通番による消費も元の記録の回収も待たせる。 */
	pthread_barrier_wait(&pause);
	uint8_t next[sizeof(again)];
	memcpy(next, again, sizeof(next));
	next[4]++;
	Assert(send(test, IpmEa01Submit, next, sizeof(next)) == 28 && test->reply[25] == 1);
	Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) == 28 && test->reply[25] == 1);
	Assert(!trial.rule.consumed && !trial.records[2].serial && trial.records[0].serial == 7);
	pthread_barrier_wait(&pause);
	Assert(!pthread_join(worker, NULL));
	test->pause = NULL;
	Assert(!pthread_barrier_destroy(&pause));

	Assert(send(test, IpmEa01Submit, next, sizeof(next)) != 0);
	Assert(trial.rule.consumed && test->sends == 2 && test->reads == 1);
	Assert(trial.records[2].result.phase == IpmEa01NotIssued);
}
#endif
