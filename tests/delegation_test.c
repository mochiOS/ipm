/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "delegation.h"
#include "ea01.h"
#include "framework/test.h"
#include "framework/invalid_cbor.h"
#include "../src/wire_write.h"

#include <string.h>
#ifdef IPM_TEST_CONCURRENCY
#include <pthread.h>
#endif

#define Reference(id) 0x82, id, 1
#define Operation 0x63, ':', ':', 'f', 1
#define Intended Reference(12), 7, 1, Operation, Reference(1), Reference(8)
#define Destination Reference(4), 0x81, 5

static const uint8_t create[] = {
	0x89, Reference(11), 2, Reference(8), Reference(3), Reference(4),
	0x89, Intended, Destination, 10, 20, 1};
static const uint8_t submit[] = {0x8a, Intended, Reference(9), Destination};
static const uint8_t self[] = {
	0x8a, Reference(12), 7, 0, Operation, Reference(3), Reference(8), 0xf6, Destination};

struct peer {
	ipm_ea01_source_t source;
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t records[2];
	uint8_t envelopes[160];
	uint8_t reply[IpmEa01DelegationReplyCapacity];
	uint64_t sequence;
};

struct fixture {
	struct peer issuer;
	struct peer agent;
	uint8_t storage[64];
	ipm_delegation_t grant;
	ipm_delegation_time_t time;
	bool deny_use;
	bool deny_issue;
	bool expire_at_issue;
	bool refused;
	unsigned checks;
	bool hide;
	bool deny_reference;
	bool clock_unavailable;
	unsigned issued;
	unsigned created;
	unsigned direct;
#ifdef IPM_TEST_CONCURRENCY
	pthread_barrier_t *pause;
	ipm_delegation_boundary_t boundary;
#endif
};

static bool authorize(void *context, const ipm_delegation_request_t *request,
		      ipm_delegation_boundary_t boundary) {
	struct fixture *test = context;
	if (boundary == IpmDelegateCreate) test->created++;
#ifdef IPM_TEST_CONCURRENCY
	if (test->pause && boundary == test->boundary) {
		pthread_barrier_t *pause = test->pause;
		test->pause = NULL;
		pthread_barrier_wait(pause);
		pthread_barrier_wait(pause);
	}
#endif
	if (boundary == IpmDelegateDisclose)
		return !test->deny_reference && request->issuer_serial == 2 &&
		       request->issuer_endpoint.id == 2 && request->issuer_endpoint.generation == 1;
	if (boundary == IpmDelegateUse && test->deny_use) return false;
	if (boundary == IpmDelegateIssue) {
		Assert(test->grant.consumed && test->agent.records[0].serial == 7);
		Assert(test->agent.records[0].result.phase == IpmEa01InProgress);
		test->checks++;
		if (test->expire_at_issue) test->time = (ipm_delegation_time_t){2, 19, 19, 1};
		if (test->deny_issue) return false;
	}
	if (boundary == IpmDelegateObserve && test->hide) return false;
	return request->principal.id == 1 && request->authority.id == 8 &&
	       request->agent.id == 3 && request->recipient.id == 4;
}

static bool sample(void *context, ipm_delegation_time_t *time) {
	struct fixture *test = context;
	if (test->clock_unavailable) return false;
	*time = test->time;
	return true;
}

static ipm_ea01_result_t direct(void *context, const ipm_ea01_submit_t *request) {
	struct fixture *test = context;
	(void)request;
	test->direct++;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

static ipm_ea01_result_t issue(void *context, const ipm_delegation_request_t *grant,
			       const ipm_ea01_submit_t *request) {
	struct fixture *test = context;
	Assert(test->grant.consumed && grant->epoch == 2);
	Assert(request->delegated && request->principal.id == 1 && request->serial == 7);
	Assert(request->principal.id == grant->principal.id && request->principal.id != grant->agent.id);
	Assert(request->principal.generation == grant->principal.generation);
	Assert(request->arguments.len == 2 && request->arguments.data[1] == 5);
	test->issued++;
	if (test->refused)
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonConflict};
	return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone,
				  IpmEa01ReasonResultUnavailable};
}

static void bind(struct fixture *test, struct peer *peer, ipm_ea01_ref_t scope) {
	const ipm_ea01_scope_config_t config = {
		.scope = scope, .owner = peer->source.principal, .recipient = peer->source.reply_endpoint,
		.records = peer->records, .count = 2, .envelopes = peer->envelopes,
		.envelope_capacity = sizeof(peer->envelopes), .issue = direct,
		.context = test, .delegation = &test->grant};
	Assert(ipm_ea01_bind(&peer->scope, &config));
}

static void setup(struct fixture *test) {
	*test = (struct fixture){
		.issuer.source = {{1, 1}, {2, 1}}, .agent.source = {{3, 1}, {4, 1}},
		.time = {2, 10, 11, 1},
		.grant = {.ref = {9, 1}, .issuer_scope = {11, 1}, .agent_scope = {12, 1},
			  .epoch = 2, .storage = test->storage, .capacity = sizeof(test->storage),
			  .authorize = authorize, .clock = sample, .issue = issue, .context = test}};
	bind(test, &test->issuer, test->grant.issuer_scope);
	bind(test, &test->agent, test->grant.agent_scope);
}

/* 本人と代理人は委任を共有するが、通常の要求でその内容を上書きできない。 */
static void separate_delegation_storage(void) {
	struct fixture test;
	setup(&test);
	ipm_ea01_scope_config_t config = test.agent.scope.config;
	test.agent.records[0].serial = 7;
	test.grant.storage = test.agent.envelopes;
	Assert(!ipm_ea01_bind(&test.agent.scope, &config));
	Assert(test.agent.records[0].serial == 7);

	test.grant.storage = test.storage;
	Assert(ipm_ea01_bind(&test.agent.scope, &config));
}

static void send(struct peer *peer, uint16_t kind, const uint8_t *payload, size_t length) {
	uint8_t frame[IpmFrameHeaderSize + 80];
	ipm_write_frame_header(frame, '0', kind, (uint32_t)length, ++peer->sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, length);
	const size_t n = ipm_ea01_receive(&peer->scope, peer->source, frame,
					  IpmFrameHeaderSize + length, peer->reply, sizeof(peer->reply));
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEa01Reply, peer->reply, n, &header) == IpmFrameOk);
}

static void malformed_delegation_preserves_authority(void) {
	struct fixture test;
	setup(&test);
	uint8_t before[sizeof(test)];
	memcpy(before, &test, sizeof(test));
	struct peer *issuer = &test.issuer;
	for (unsigned form = 0; form < InvalidForms; form++) {
		uint8_t frame[IpmFrameHeaderSize + sizeof(create) + 1];
		const size_t size = invalid_array(frame + IpmFrameHeaderSize, sizeof(create) + 1, create, sizeof(create), form);
		ipm_write_frame_header(frame, '0', IpmEa01Delegate, (uint32_t)size, 10 + form);
		Assert(!ipm_ea01_receive(&issuer->scope, issuer->source, frame, IpmFrameHeaderSize + size,
					 issuer->reply, sizeof(issuer->reply)));
		Assert(!memcmp(before, &test, sizeof(test)));
	}
	send(issuer, IpmEa01Delegate, create, sizeof(create));
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.created == 1 && test.issued == 1);
}

static void binds_every_byte_and_never_falls_back(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[26] == 4 && test.issuer.reply[37] == 0x82);
	Assert(test.issuer.reply[38] == 9 && test.issuer.reply[39] == 1);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.created == 1);

	send(&test.agent, IpmEa01Submit, self, sizeof(self));
	Assert(test.agent.reply[25] == 1 && test.direct == 0);
	const size_t offsets[] = {4, 9, 10, 12, 15, 18, 21, sizeof(submit) - 1};
	for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
		uint8_t modified[sizeof(submit)];
		memcpy(modified, submit, sizeof(modified));
		modified[offsets[i]]++;
		send(&test.agent, IpmEa01Submit, modified, sizeof(modified));
		Assert(test.agent.reply[25] == 1 && test.issued == 0 && test.direct == 0);
	}

	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01IssuedUnknown && test.issued == 1);
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01IssuedUnknown && test.issued == 1);
	test.grant.revoked = true;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[25] == 1 && test.grant.consumed && test.issued == 1);
}

static void one_reference_per_reservation(void) {
	struct fixture test;
	setup(&test);
	test.deny_reference = true;
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[37] == 0xf6 && !test.grant.reference_sent);

	test.deny_reference = false;
	test.issuer.scope.config.recipient.generation++;
	test.issuer.source.reply_endpoint.generation++;
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[25] == 1 && !test.grant.reference_sent);
	test.issuer.scope.config.recipient.generation--;
	test.issuer.source.reply_endpoint.generation--;

	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[37] == 0x82 && test.grant.reference_sent);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[37] == 0xf6 && test.created == 1);
	Assert(!test.grant.consumed);
}

static void status_does_not_disclose_delegation(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[26] == 4);

	uint8_t status[] = {0x83, Reference(11), 2, 0xf4};
	for (unsigned i = 0; i < 2; i++) {
		send(&test.issuer, IpmEa01Status, status, sizeof(status));
		Assert(test.issuer.reply[26] == 1 && test.issuer.reply[27] == 0x86);
		Assert(test.issuer.reply[32] == IpmEa01Completed);
		Assert(test.issuer.reply[35] == 0xf6);
		status[sizeof(status) - 1] = 0xf5;
	}

	test.hide = true;
	send(&test.issuer, IpmEa01Status, status, sizeof(status));
	Assert(test.issuer.reply[25] == 1);
	Assert(test.created == 1 && !test.grant.consumed);
}

static void checks_each_time_boundary(void) {
	const ipm_delegation_time_t bad[] = {
		{2, 9, 10, 0}, {2, 12, 11, 0}, {2, 19, 19, 1},
		{2, 20, 20, 0}, {3, 10, 11, 0}, {2, 10, 11, UINT64_MAX}};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		struct fixture test;
		setup(&test);
		send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
		test.time = bad[i];
		send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
		Assert(!test.grant.consumed && test.issued == 0 && test.direct == 0);
		Assert(test.agent.reply[25] == 1);
		send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
		Assert(test.issuer.reply[25] == 1 && test.created == 1);
	}
}

static void lost_reply_and_denial_do_not_reissue(void) {
	struct fixture test;
	setup(&test);
	test.hide = true;
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[25] == 1 && test.created == 1);
	test.hide = false;
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[26] == 4 && test.created == 1);

	test.deny_use = true;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01NotIssued);
	test.deny_use = false;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01NotIssued);
	Assert(!test.grant.consumed && test.issued == 0 && test.direct == 0);
}

static void accepted_denial_is_final(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	test.deny_issue = true;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01Completed && test.agent.reply[33] == IpmEa01OutcomeFailure);
	Assert(test.agent.reply[34] == IpmEa01ReasonDenied && test.grant.consumed);

	test.deny_issue = false;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01Completed && test.agent.reply[34] == IpmEa01ReasonDenied);
	Assert(test.checks == 1 && test.issued == 0 && test.direct == 0);
}

static void deadline_between_acceptance_and_issue(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	test.expire_at_issue = true;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));

	/* 開示も期限を保証できない。保護記録だけが中止を示す。 */
	Assert(test.agent.reply[25] == 1 && test.grant.consumed);
	Assert(test.agent.records[0].result.phase == IpmEa01Completed);
	Assert(test.agent.records[0].result.outcome == IpmEa01OutcomeFailure);
	Assert(test.checks == 1 && test.issued == 0);
}

static void rebinding_does_not_restore_consumed_delegation(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.grant.consumed && test.issued == 1);

	/* 空の要求記録に切り替えても委任自体は消費済み。 */
	struct peer replacement = {.source = test.agent.source};
	bind(&test, &replacement, test.grant.agent_scope);
	send(&replacement, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.grant.consumed && test.issued == 1 && !test.direct);
	Assert(replacement.records[0].result.phase == IpmEa01NotIssued);
	Assert(replacement.records[0].result.reason == IpmEa01ReasonDenied);
}

static void adapter_refusal_does_not_refund(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	test.refused = true;
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01Completed && test.agent.reply[33] == IpmEa01OutcomeFailure);
	Assert(test.agent.reply[34] == IpmEa01ReasonConflict && test.grant.consumed);

	const uint8_t status[] = {0x83, Reference(12), 7, 0xf4};
	send(&test.agent, IpmEa01Status, status, sizeof(status));
	Assert(test.agent.reply[32] == IpmEa01Completed && test.agent.reply[34] == IpmEa01ReasonNone);
	Assert(test.agent.records[0].result.reason == IpmEa01ReasonConflict);
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[34] == IpmEa01ReasonConflict);
	Assert(test.checks == 1 && test.issued == 1 && test.grant.consumed);
}

static void unreliable_time_cannot_restore_disclosure(void) {
	const ipm_delegation_time_t samples[] = {{2, 10, 11, 0}, {3, 13, 14, 0},
						 {2, 13, 14, 0}, {2, 13, 14, UINT64_MAX}};
	for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
		struct fixture test;
		setup(&test);
		send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
		test.time = (ipm_delegation_time_t){2, 12, 13, 0};
		send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
		Assert(test.issued == 1 && test.grant.consumed);

		test.time = samples[i];
		test.clock_unavailable = i == 2;
		send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
		Assert(test.agent.reply[25] == 1 && test.grant.clock_failed);

		test.clock_unavailable = false;
		test.time = (ipm_delegation_time_t){2, 15, 16, 0};
		send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
		Assert(test.issuer.reply[25] == 1 && test.grant.consumed);
		Assert(test.created == 1 && test.issued == 1);
	}
}

static void independent_status(void) {
	struct fixture test;
	setup(&test);
	ipm_delegation_status_t right = {
		.scope = test.grant.agent_scope, .source = test.agent.source,
		.serial = 7, .epoch = 2, .not_before = 10, .expires_at = 30};
	test.grant.agent_status = &right;
	test.refused = true;
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[34] == IpmEa01ReasonConflict);

	const uint8_t status[] = {0x83, Reference(12), 7, 0xf5};
	right.revoked = true;
	send(&test.agent, IpmEa01Status, status, sizeof(status));
	Assert(test.agent.reply[25] == 1);
	right.revoked = false;
	test.time = (ipm_delegation_time_t){2, 21, 22, 1};
	test.grant.revoked = true;
	send(&test.agent, IpmEa01Status, status, sizeof(status));
	Assert(test.agent.reply[25] == 0 && test.agent.reply[32] == IpmEa01Completed);
	Assert(test.agent.reply[33] == IpmEa01OutcomeFailure && test.agent.reply[34] == IpmEa01ReasonNone);
	Assert(test.agent.reply[35] == 0xf6 && test.agent.records[0].result.reason == IpmEa01ReasonConflict);
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[25] == 1 && test.issued == 1 && test.grant.consumed);

	const ipm_delegation_status_t saved = right;
	for (unsigned i = 0; i < 7; i++) {
		right = saved;
		if (i == 0) right.source.principal.generation++;
		if (i == 1) right.source.reply_endpoint.generation++;
		if (i == 2) right.scope.generation++;
		if (i == 3) right.serial++;
		if (i == 4) right.epoch++;
		if (i == 5) right.not_before = 22;
		if (i == 6) right.expires_at = 23;
		send(&test.agent, IpmEa01Status, status, sizeof(status));
		Assert(test.agent.reply[25] == 1);
	}

	right = saved;
	test.clock_unavailable = true;
	send(&test.agent, IpmEa01Status, status, sizeof(status));
	Assert(test.agent.reply[25] == 1 && test.grant.clock_failed);
	test.clock_unavailable = false;
	send(&test.agent, IpmEa01Status, status, sizeof(status));
	Assert(test.agent.reply[25] == 1 && test.issued == 1);
}

static void issuer_status_cannot_return_reference(void) {
	struct fixture test;
	setup(&test);
	const ipm_delegation_status_t right = {
		.scope = test.grant.issuer_scope, .source = test.issuer.source,
		.serial = 2, .epoch = 2, .not_before = 10, .expires_at = 30};
	test.grant.issuer_status = &right;
	test.deny_reference = true;
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	test.deny_reference = false;
	test.time = (ipm_delegation_time_t){2, 21, 22, 1};
	const uint8_t status[] = {0x83, Reference(11), 2, 0xf5};
	send(&test.issuer, IpmEa01Status, status, sizeof(status));
	Assert(test.issuer.reply[25] == 0 && test.issuer.reply[26] == 1);
	Assert(test.issuer.reply[33] == IpmEa01OutcomeSuccess && test.issuer.reply[35] == 0xf6);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[25] == 1 && !test.grant.reference_sent && test.created == 1);
}

static void retired_and_conflicting_creation(void) {
	struct fixture test;
	setup(&test);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.created == 1 && test.grant.reference_sent);

	uint8_t modified[sizeof(create)];
	memcpy(modified, create, sizeof(create));
	modified[sizeof(create) - 2]--;
	send(&test.issuer, IpmEa01Delegate, modified, sizeof(modified));
	Assert(test.issuer.reply[25] == 1 && test.grant.request.expires_at == 20);

	const uint8_t ack[] = {0x82, Reference(11), 2};
	send(&test.issuer, IpmEa01Ack, ack, sizeof(ack));
	Assert(test.issuer.scope.retired_through == 2);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[25] == 1);

	modified[4] = 3;
	send(&test.issuer, IpmEa01Delegate, modified, sizeof(modified));
	Assert(test.issuer.reply[26] == 4 && test.issuer.reply[33] == IpmEa01NotIssued);
	Assert(test.grant.request.issuer_serial == 2 && test.created == 1);

	/* 発行元が同じでも、旧世代の要求や ACK は受け付けない。 */
	test.grant.issuer_scope.generation++;
	bind(&test, &test.issuer, test.grant.issuer_scope);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[25] == 1 && !test.issuer.records[0].serial);
	send(&test.issuer, IpmEa01Ack, ack, sizeof(ack));
	Assert(test.issuer.reply[25] == 1 && !test.issuer.scope.retired_through);
	Assert(test.created == 1 && test.grant.reference_sent);
}

#ifdef IPM_TEST_CONCURRENCY
static void *receive_first(void *context) {
	struct fixture *test = context;
	if (test->boundary == IpmDelegateCreate)
		send(&test->issuer, IpmEa01Delegate, create, sizeof(create));
	else
		send(&test->agent, IpmEa01Submit, submit, sizeof(submit));

	/* 認可に到達しない退行でも、試験の待機を解除する。 */
	if (test->pause) {
		pthread_barrier_t *pause = test->pause;
		test->pause = NULL;
		Assert(false);
		pthread_barrier_wait(pause);
		pthread_barrier_wait(pause);
	}
	return NULL;
}

/* 先行する処理を認可の途中で止め、実際に同じ委任へ別の要求を重ねる。 */
static void compete(struct fixture *test, ipm_delegation_boundary_t boundary) {
	pthread_barrier_t barrier;
	pthread_t worker;
	if (pthread_barrier_init(&barrier, NULL, 2)) {
		Assert(false);
		return;
	}
	test->pause = &barrier;
	test->boundary = boundary;
	if (pthread_create(&worker, NULL, receive_first, test)) {
		test->pause = NULL;
		pthread_barrier_destroy(&barrier);
		Assert(false);
		return;
	}
	pthread_barrier_wait(&barrier);

	uint8_t other[sizeof(create)];
	memcpy(other, create, sizeof(create));
	other[4]++;
	send(&test->issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test->issuer.reply[25] == 1);
	send(&test->issuer, IpmEa01Delegate, other, sizeof(other));
	Assert(test->issuer.reply[25] == 1);
	send(&test->agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test->agent.reply[25] == 1);

	const uint8_t ack[] = {0x82, Reference(11), 2};
	send(&test->issuer, IpmEa01Ack, ack, sizeof(ack));
	Assert(test->issuer.reply[25] == 1 && test->issuer.scope.retired_through == 0);

	pthread_barrier_wait(&barrier);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&barrier));
}

static void concurrent_creation_and_issue(void) {
	struct fixture test;
	setup(&test);
	compete(&test, IpmDelegateCreate);
	Assert(test.created == 1 && test.grant.reference_sent && !test.grant.consumed);
	Assert(test.issuer.reply[37] == 0x82 && !test.issuer.records[1].serial);

	/* 成功応答を失っても参照の返却と実行は一度ずつに限る。 */
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[37] == 0xf6 && test.created == 1);
	compete(&test, IpmDelegateIssue);
	Assert(test.grant.consumed && test.issued == 1 && test.checks == 1);
	send(&test.agent, IpmEa01Submit, submit, sizeof(submit));
	Assert(test.agent.reply[32] == IpmEa01IssuedUnknown && test.issued == 1);

	const uint8_t ack[] = {0x82, Reference(11), 2};
	send(&test.issuer, IpmEa01Ack, ack, sizeof(ack));
	Assert(test.issuer.scope.retired_through == 2);
	send(&test.issuer, IpmEa01Delegate, create, sizeof(create));
	Assert(test.issuer.reply[25] == 1 && test.created == 1);
}
#endif

int main(void) {
#ifdef IPM_TEST_CONCURRENCY
	RunTest(concurrent_creation_and_issue);
#endif
	RunTest(separate_delegation_storage);
	RunTest(malformed_delegation_preserves_authority);
	RunTest(retired_and_conflicting_creation);
	RunTest(independent_status);
	RunTest(issuer_status_cannot_return_reference);
	RunTest(one_reference_per_reservation);
	RunTest(status_does_not_disclose_delegation);
	RunTest(binds_every_byte_and_never_falls_back);
	RunTest(checks_each_time_boundary);
	RunTest(lost_reply_and_denial_do_not_reissue);
	RunTest(accepted_denial_is_final);
	RunTest(deadline_between_acceptance_and_issue);
	RunTest(rebinding_does_not_restore_consumed_delegation);
	RunTest(adapter_refusal_does_not_refund);
	RunTest(unreliable_time_cannot_restore_disclosure);
	return ipm_test_end();
}
