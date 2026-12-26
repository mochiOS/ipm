/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_DELEGATION_CASES_H
#define IPM_BOOT_DELEGATION_CASES_H

#include "boot_delegation_fixture.h"
#include "boot_delegation_wire.h"

static void authenticated_mode(void) {
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk || rules.query_count != 3) {
		Assert(false);
		return;
	}

	uint8_t args[] = {0x81, 5};
	ipm_ea01_submit_t request = {
		.operation = rules.queries[0].name, .version = 1, .arguments = {args, sizeof(args)}};
	Assert(rules.queries[0].modes == BootDelegated && !ipm_boot_lookup(&rules, &request));
	ipm_effect_store_t store = {.current = initial};
	Assert(ipm_boot_apply(&rules, &store, &request, logical_bit(32)) == IpmPolicyInvalid);
	request.delegated = true;
	Assert(ipm_boot_lookup(&rules, &request) == &rules.queries[0]);
	Assert(ipm_boot_apply(&rules, &store, &request, logical_bit(32)) == IpmPolicyReject);
	Assert(!store.version && store.current.count == 1);

	request.operation = rules.queries[1].name;
	ipm_query_value_t out = {0};
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 1 && out.bytes[0] == 1);
	request.delegated = false;
	Assert(ipm_boot_query_read(&rules, &initial, &request, &out) == IpmEa01ReasonNone);
	Assert(out.size == 1 && out.bytes[0] == 0);
}

/* ホスト試験では各認可境界に新しい時計標本を届ける。 */
static bool next_document_sample(void *context, const ipm_delegation_request_t *request,
				 ipm_delegation_boundary_t boundary) {
	ipm_clock_page_t *clock = context;
	clock->sequence++;
	return document_authority(NULL, request, boundary);
}

static bool bind_test_document(struct delegated_document *doc, const ipm_certificates_t *registry,
			       ipm_clock_page_t *clock) {
	*clock = (ipm_clock_page_t){
		.version = IpmClockVersion, .epoch = 2, .sequence = 1, .guarantees = 1,
		.earliest = 10, .latest = 11, .boundary_delay = 1};
	if (!bind_document(doc, &rules, registry, clock)) return false;
	doc->grant.authorize = next_document_sample;
	doc->grant.context = clock;
	return true;
}

static uint8_t deliver_document(struct delegation_peer *peer, uint16_t kind,
				const uint8_t *body, size_t length) {
	uint8_t frame[IpmFrameHeaderSize + 96], reply[IpmEa01DelegationReplyCapacity];
	ipm_write_frame_header(frame, '0', kind, (uint32_t)length, 1);
	memcpy(frame + IpmFrameHeaderSize, body, length);
	const ipm_ea01_source_t source = {peer->scope.config.owner, peer->scope.config.recipient};
	const size_t n = ipm_ea01_receive(&peer->scope, source, frame, IpmFrameHeaderSize + length,
					  reply, sizeof(reply));
	if (!n) return UINT8_MAX;
	ipm_frame_header_t header;
	Assert(ipm_decode_frame(IpmFrameEa01Reply, reply, n, &header) == IpmFrameOk);
	return reply[IpmFrameHeaderSize + 2];
}

static void delegated_creation(void) {
	struct delegated_document doc = {0};
	ipm_clock_page_t time;
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(bind_test_document(&doc, &initial, &time));
	Assert(deliver_document(&doc.app, IpmEa01Delegate, delegate_create, sizeof(delegate_create)) == 4);
	Assert(doc.grant.reference_sent && !doc.grant.consumed);
	Assert(deliver_document(&doc.system, IpmEa01Submit, delegate_self, sizeof(delegate_self)) == 0);

	uint8_t changed[sizeof(delegate_submit)];
	memcpy(changed, delegate_submit, sizeof(changed));
	changed[sizeof(changed) - 1] = 4;
	Assert(deliver_document(&doc.system, IpmEa01Submit, changed, sizeof(changed)) == 0);
	Assert(!doc.grant.consumed && !doc.store.version && !doc.system.record.serial);

	for (size_t i = 0; i < 2; i++) {
		Assert(deliver_document(&doc.system, IpmEa01Submit, delegate_submit, sizeof(delegate_submit)) == 1);
		Assert(doc.system.record.result.phase == IpmEa01Completed);
		Assert(doc.system.record.result.outcome == IpmEa01OutcomeSuccess);
		Assert(doc.grant.consumed && doc.store.version == 1 && !doc.store.issued);
		const ipm_fact_t *item = &doc.store.current.facts[1];
		Assert(doc.store.current.count == 2 && item->kind == IpmLogical && item->state == 5);
		Assert(item->ref.id == 32 && item->ref.generation == 1);
	}

	const uint8_t ack[] = {0x82, 0x82, 15, 1, 7};
	Assert(deliver_document(&doc.system, IpmEa01Ack, ack, sizeof(ack)) == 3);
	Assert(deliver_document(&doc.system, IpmEa01Submit, delegate_submit, sizeof(delegate_submit)) == 0);
	Assert(doc.grant.consumed && doc.store.version == 1);
}

static void denied_delegated_creation(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (size_t i = 0; i < 5; i++) {
		struct delegated_document doc = {0};
		ipm_clock_page_t time;
		ipm_certificates_t registry = initial;
		Assert(bind_test_document(&doc, &registry, &time));
		uint8_t envelope[sizeof(delegate_create)], message[sizeof(delegate_submit)];
		memcpy(envelope, delegate_create, sizeof(envelope));
		memcpy(message, delegate_submit, sizeof(message));
		if (!i) envelope[sizeof(envelope) - 4] = message[sizeof(message) - 1] = 6;
		Assert(deliver_document(&doc.app, IpmEa01Delegate, envelope, sizeof(envelope)) == 4);
		Assert(doc.grant.reference_sent);

		if (i == 1) time.latest = 19;
		if (i == 2) registry.facts[0].exhausted = true;
		if (i == 3) doc.grant.authorize = document_authority;
		if (i == 4) ipm_boot_close_effect(&doc.store);
		deliver_document(&doc.system, IpmEa01Submit, message, sizeof(message));
		Assert(doc.system.record.serial == 7 && doc.system.record.result.phase == IpmEa01NotIssued);
		Assert(!doc.grant.consumed && !doc.store.version && !doc.store.issued);
		if (i == 3) Assert(doc.clock.failed && doc.grant.clock_failed);
		Assert(doc.store.current.count == 1);
	}
}

#ifdef IPM_TEST_CONCURRENCY
struct document_race {
	struct delegated_document doc;
	ipm_clock_page_t clock;
	pthread_barrier_t ready;
	uint8_t response;
};

/* 候補検査後、確定枠を取得する前に他方の要求を受信する。 */
static bool pause_document(void *context, const ipm_delegation_request_t *request,
			   ipm_delegation_boundary_t boundary) {
	struct document_race *race = context;
	if (boundary == IpmDelegateUse) {
		pthread_barrier_wait(&race->ready);
		pthread_barrier_wait(&race->ready);
	}
	return next_document_sample(&race->clock, request, boundary);
}

static void *submit_document(void *context) {
	struct document_race *race = context;
	race->response = deliver_document(&race->doc.system, IpmEa01Submit,
					  delegate_submit, sizeof(delegate_submit));
	return NULL;
}

static void compete_for_document(bool close) {
	struct document_race race = {0};
	struct delegated_document *doc = &race.doc;
	Assert(bind_test_document(doc, &initial, &race.clock));
	Assert(deliver_document(&doc->app, IpmEa01Delegate, delegate_create, sizeof(delegate_create)) == 4);
	if (!doc->grant.reference_sent || pthread_barrier_init(&race.ready, NULL, 2)) {
		Assert(false);
		return;
	}

	doc->grant.context = &race;
	doc->grant.authorize = pause_document;
	pthread_t worker;
	if (pthread_create(&worker, NULL, submit_document, &race)) {
		pthread_barrier_destroy(&race.ready);
		Assert(false);
		return;
	}

	pthread_barrier_wait(&race.ready);
	Assert(!doc->grant.consumed && !doc->store.version);
	Assert(deliver_document(&doc->system, IpmEa01Submit, delegate_submit, sizeof(delegate_submit)) == 0);
	uint8_t other[sizeof(delegate_submit)];
	memcpy(other, delegate_submit, sizeof(other));
	other[4] = 8;
	Assert(deliver_document(&doc->system, IpmEa01Submit, other, sizeof(other)) == 0);
	if (close) ipm_boot_close_effect(&doc->store);
	pthread_barrier_wait(&race.ready);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&race.ready));

	Assert(race.response == 1 && doc->grant.consumed == !close);
	Assert(doc->store.version == (close ? 0u : 1u));
	Assert(doc->store.current.count == (close ? 1u : 2u));
	Assert(doc->system.record.result.phase == (close ? IpmEa01NotIssued : IpmEa01Completed));
}

static void concurrent_delegated_creation(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	compete_for_document(false);
	compete_for_document(true);
}
#endif

#endif
