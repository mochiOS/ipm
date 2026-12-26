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

static void prepare_saved(struct disclosure_case *trial, bool lost) {
	*trial = (struct disclosure_case){.rule = {
		.origin = 7, .target = {9, 1}, .version = 1, .authority = {16, 1},
		.budget = {1, 3}, .authorize = allow_saved}};
	struct fixture *test = &trial->test;
	setup(test);
	test->lost = lost;
	test->query.count = 3;
	test->query.grants = trial->grants;
	test->query.deliver = receive_saved;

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
