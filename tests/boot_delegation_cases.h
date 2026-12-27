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
	return document_authority(&clock->boot_epoch, request, boundary);
}

static ipm_clock_page_t document_clock(uint64_t epoch) {
	return (ipm_clock_page_t){
		.version = IpmClockVersion, .epoch = 2, .sequence = 1, .guarantees = 1,
		.earliest = 10, .latest = 11, .boundary_delay = 1, .boot_epoch = epoch};
}

static bool bind_test_epoch(struct delegated_document *doc, const ipm_certificates_t *registry,
			    ipm_clock_page_t *clock, uint64_t epoch) {
	*clock = document_clock(epoch);
	if (!bind_document(doc, &rules, registry, clock, epoch)) return false;
	doc->grant.authorize = next_document_sample;
	doc->grant.context = clock;
	return true;
}

static bool bind_test_document(struct delegated_document *doc, const ipm_certificates_t *registry,
			       ipm_clock_page_t *clock) {
	return bind_test_epoch(doc, registry, clock, 1);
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
	Assert(!bind_document(&doc, &rules, &initial, &time, 1));
	Assert(doc.grant.consumed && doc.store.version == 1);
}

static void delegated_registration(void) {
	const uint64_t epoch = 2;
	ipm_clock_page_t clock = {
		.version = IpmClockVersion, .epoch = 2, .sequence = 1, .boot_epoch = epoch};
	struct delegated_document doc = {0};

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	Assert(!bind_document(&doc, &rules, &initial, &clock, 1));
	const ipm_cbor_span_t add = rules.queries[0].name;
	const ipm_cbor_span_t see = rules.queries[2].name;
	Assert(!ipm_bind_delegated_effect(&doc, &rules, &initial, &clock, epoch, see, logical_bit(32)));
	Assert(!ipm_bind_delegated_effect(&doc, &rules, &initial, &clock, epoch, add, 0));
	const ipm_cbor_span_t missing = {(const uint8_t *)"unknown", 7};
	Assert(!ipm_bind_delegated_effect(&doc, &rules, &initial, &clock, epoch, missing, logical_bit(32)));
	Assert(!doc.boot_epoch && !doc.binding.operation);
	Assert(ipm_bind_delegated_effect(&doc, &rules, &initial, &clock, epoch, add, logical_bit(33)));
	Assert(doc.binding.targets == logical_bit(33));
	Assert(!bind_document(&doc, &rules, &initial, &clock, epoch));
	Assert(doc.binding.targets == logical_bit(33));
}

static void delegated_boot_epochs(void) {
	struct delegated_document doc = {0};
	ipm_clock_page_t clock;
	const uint64_t epoch = UINT64_MAX;
	const struct document_epochs current = document_epochs(epoch);

	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	const struct document_epochs first = document_epochs(1);
	const struct document_packet original = encode_document(DocumentCreate, first);
	const struct document_packet use = encode_document(DocumentSubmit, first);
	Assert(original.size == sizeof(delegate_create) && !memcmp(original.bytes, delegate_create, original.size));
	Assert(use.size == sizeof(delegate_submit) && !memcmp(use.bytes, delegate_submit, use.size));
	Assert(!bind_test_epoch(&doc, &initial, &clock, 0));
	Assert(bind_test_epoch(&doc, &initial, &clock, epoch));
	Assert(!bind_document(&doc, &rules, &initial, &clock, 1));
	Assert(deliver_document(&doc.app, IpmEa01Delegate, delegate_create, sizeof(delegate_create)) == 0);
	Assert(!doc.app.record.serial && !doc.grant.request.intended.len);

	const struct document_packet create = encode_document(DocumentCreate, current);
	Assert(create.size == sizeof(delegate_create) + 32);
	Assert(deliver_document(&doc.app, IpmEa01Delegate, create.bytes, create.size) == 4);
	Assert(doc.grant.reference_sent && !doc.grant.consumed);

	/* 委任先、元の権限、受領した委任参照のいずれか一つだけが過去の世代。 */
	for (unsigned i = 0; i < 3; i++) {
		struct document_epochs stale = current;
		if (!i) stale.agent = 1;
		if (i == 1) stale.authority = 1;
		if (i == 2) stale.grant = 1;
		const struct document_packet old = encode_document(DocumentSubmit, stale);
		Assert(old.size && deliver_document(&doc.system, IpmEa01Submit, old.bytes, old.size) == 0);
		Assert(!doc.grant.consumed && !doc.system.record.serial && !doc.store.version);
	}

	const struct document_packet submit = encode_document(DocumentSubmit, current);
	Assert(submit.size == sizeof(delegate_submit) + 24);
	for (unsigned i = 0; i < 2; i++) {
		Assert(deliver_document(&doc.system, IpmEa01Submit, submit.bytes, submit.size) == 1);
		Assert(doc.grant.consumed && doc.store.version == 1 && doc.store.current.count == 2);
	}
}

static void stale_document_creation(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (unsigned i = 0; i < 2; i++) {
		struct delegated_document doc = {0};
		ipm_clock_page_t clock;
		Assert(bind_test_epoch(&doc, &initial, &clock, 256));
		struct document_epochs stale = document_epochs(256);
		if (i) stale.agent = 1;
		else stale.authority = 1;
		const struct document_packet packet = encode_document(DocumentCreate, stale);
		Assert(deliver_document(&doc.app, IpmEa01Delegate, packet.bytes, packet.size) == 4);
		Assert(doc.app.record.result.phase == IpmEa01NotIssued && !doc.grant.reference_sent);
		Assert(!doc.grant.request.intended.len && !doc.grant.consumed && !doc.store.version);
	}
}

struct document_clock {
	ipm_clock_page_t page;
	uint64_t latest;
};

static bool advance_before_commit(void *context, const ipm_delegation_request_t *request,
				  ipm_delegation_boundary_t boundary) {
	struct document_clock *clock = context;
	if (boundary == IpmDelegateUse) clock->page.latest = clock->latest;
	return next_document_sample(&clock->page, request, boundary);
}

static void delegated_effect_deadline(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (uint64_t latest = 13; latest <= 15; latest++) {
		struct delegated_document doc = {0};
		struct document_clock clock = {.latest = latest};
		Assert(bind_test_document(&doc, &initial, &clock.page));
		Assert(deliver_document(&doc.app, IpmEa01Delegate, delegate_create, sizeof(delegate_create)) == 4);

		/* 委任自体が有効な間も、変更の期限と引き渡しの遅延を確定時に検査する。 */
		ipm_time_limit_t limit = {.clock = {.page = &clock.page}, .deadline = {2, 10, 15}};
		doc.store.limit = &limit;
		doc.grant.authorize = advance_before_commit;
		doc.grant.context = &clock;
		deliver_document(&doc.system, IpmEa01Submit, delegate_submit, sizeof(delegate_submit));
		Assert(clock.page.latest == latest && limit.clock.latest == latest);
		const bool accepted = latest == 13;
		Assert(doc.grant.consumed == accepted && doc.store.version == (uint64_t)accepted);
		Assert(doc.store.current.count == (accepted ? 2u : 1u));
		Assert(doc.system.record.result.phase == (accepted ? IpmEa01Completed : IpmEa01NotIssued));

		deliver_document(&doc.system, IpmEa01Submit, delegate_submit, sizeof(delegate_submit));
		Assert(doc.grant.consumed == accepted && doc.store.version == (uint64_t)accepted);
	}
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
		if (i == 3) {
			doc.grant.authorize = document_authority;
			doc.grant.context = &doc.boot_epoch;
		}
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

enum document_order { OriginalFirst, CloseFirst, ExpireFirst, RegistryFirst, OtherFirst, OtherTargetFirst };

/* 操作の対象表だけを共有し、委任と受付記録と時計の観測は別に持つ。 */
static bool bind_competing_document(struct delegated_document *other, struct document_race *race,
				    ipm_clock_page_t *clock, uint64_t target) {
	*clock = race->clock;
	other->clock.page = clock;
	if (!ipm_clock_read(&other->clock, NULL)) return false;
	other->binding = race->doc.binding;
	other->binding.clock = &other->clock;
	other->binding.targets = logical_bit(target);
	other->grant = (ipm_delegation_t){
		.ref = {21, 1}, .issuer_scope = {19, 1}, .agent_scope = {20, 1},
		.epoch = other->clock.epoch, .storage = other->storage, .capacity = sizeof(other->storage),
		.authorize = next_document_sample, .context = clock, .logical = &other->binding};
	return bind_document_peer(&other->app, &other->grant, other->grant.issuer_scope, 3, NULL) &&
	       bind_document_peer(&other->system, &other->grant, other->grant.agent_scope, 1, NULL);
}

static void compete_for_document(enum document_order order) {
	struct document_race race = {0};
	struct delegated_document *doc = &race.doc;
	ipm_certificates_t registry = initial;
	Assert(bind_test_document(doc, &registry, &race.clock));

	const bool competing = order == OtherFirst || order == OtherTargetFirst;
	const uint64_t target = order == OtherTargetFirst ? 33 : 32;
	struct delegated_document winner = {0};
	ipm_clock_page_t clock;
	if (competing) {
		Assert(bind_competing_document(&winner, &race, &clock, target));
		Assert(deliver_document(&winner.app, IpmEa01Delegate, other_create, sizeof(other_create)) == 4);
	}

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
	if (order == CloseFirst) ipm_boot_close_effect(&doc->store);
	if (order == ExpireFirst) race.clock.latest = 20;
	if (order == RegistryFirst) registry.facts[0].exhausted = true;
	if (competing) {
		Assert(deliver_document(&winner.system, IpmEa01Submit, other_submit, sizeof(other_submit)) == 1);
		Assert(winner.grant.consumed && winner.system.record.result.phase == IpmEa01Completed);
		Assert(winner.system.record.result.outcome == IpmEa01OutcomeSuccess);
	}
	pthread_barrier_wait(&race.ready);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&race.ready));

	const bool original = order == OriginalFirst;
	/* 期限後は拒否結果を観測する権限もない。内部の未発行記録は別に照合する。 */
	Assert(race.response == (order == ExpireFirst ? 0 : 1));
	Assert(doc->grant.consumed == original);
	Assert(doc->system.record.result.phase == (original ? IpmEa01Completed : IpmEa01NotIssued));
	Assert(doc->store.version == (original || competing ? 1u : 0u));
	Assert(doc->store.current.count == 1 + doc->store.version);
	if (!competing) return;

	/* 対象番号が異なっても、集合が空という観測は競合する。再送は記録を返すだけ。 */
	Assert(deliver_document(&doc->system, IpmEa01Submit, delegate_submit, sizeof(delegate_submit)) == 1);
	Assert(deliver_document(&winner.system, IpmEa01Submit, other_submit, sizeof(other_submit)) == 1);
	Assert(!doc->grant.consumed && doc->system.record.result.phase == IpmEa01NotIssued);
	Assert(winner.grant.consumed && winner.system.record.result.phase == IpmEa01Completed);
	Assert(doc->store.version == 1 && doc->store.current.count == 2);
	Assert(doc->store.current.facts[1].ref.id == target && doc->store.current.facts[1].state == 4);
}

static void concurrent_delegated_creation(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	compete_for_document(OriginalFirst);
	compete_for_document(CloseFirst);
	compete_for_document(ExpireFirst);
	compete_for_document(RegistryFirst);
	compete_for_document(OtherFirst);
	compete_for_document(OtherTargetFirst);
}
#endif

#endif
