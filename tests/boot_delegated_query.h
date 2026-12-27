/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_DELEGATED_QUERY_H
#define IPM_BOOT_DELEGATED_QUERY_H

struct document_read {
	struct delegated_document doc;
	ipm_clock_page_t clock;
	ipm_query_grant_t response;
	ipm_query_t query;
	ipm_ea01_control_record_t control;
	ipm_query_delivery_t delivery;
	ipm_query_transport_t receipts;
	ipm_query_transfer_t receipt;
	ipm_query_delivery_t result;
	size_t sends;
	bool deny_payload;
	bool deny_accept;
	bool expire_on_observe;
	ipm_delegation_boundary_t advance_at;
	uint64_t latest;
};

static bool read_authority(void *context, const ipm_delegation_request_t *request,
			   ipm_delegation_boundary_t boundary) {
	struct document_read *test = context;
	if (boundary == IpmDelegatePayload && test->deny_payload) return false;
	if (test->latest && boundary == test->advance_at) test->clock.latest = test->latest;
	return next_document_sample(&test->clock, request, boundary);
}

static bool allow_read(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	struct document_read *test = context;
	if (boundary == IpmQueryObserve && test->expire_on_observe) {
		test->clock.sequence++;
		test->clock.latest = 19;
	}
	return grant->request.delegated && !(boundary == IpmQueryAccept && test->deny_accept);
}

static ipm_query_delivery_t receive_value(void *context, ipm_ea01_source_t source, ipm_cbor_span_t frame) {
	struct document_read *test = context;
	Assert(source.principal.id == 1 && source.reply_endpoint.id == 1);
	Assert(frame.len == IpmFrameHeaderSize + 12 && frame.data[frame.len - 1] == 7);
	const ipm_query_grant_t *grant = &test->response;
	test->receipt = (ipm_query_transfer_t){
		.epoch = test->clock.boot_epoch, .scope = grant->scope, .source = source,
		.serial = grant->request.serial, .target = grant->value.target,
		.version = grant->value.version, .ordinal = grant->issued.deliveries,
		.first = 0, .end = grant->end};
	test->sends++;
	return test->delivery;
}

static ipm_query_delivery_t read_receipt(void *context, uint64_t serial, ipm_query_transfer_t *receipt) {
	struct document_read *test = context;
	Assert(serial == test->response.request.serial);
	*receipt = test->receipt;
	return test->result;
}

static bool close_read(void *context, ipm_ea01_ref_t target) {
	(void)context;
	return target.id == 16;
}

static ipm_ea01_control_phase_t observe_read(void *context, ipm_ea01_ref_t target) {
	const struct document_read *test = context;
	(void)target;
	return test->response.uncertain ? IpmEa01ControlDraining : IpmEa01ControlStopped;
}

static struct delegated_reply prepare_read(struct document_read *test) {
	test->clock = document_clock(1);
	test->query = (ipm_query_t){
		.grants = &test->response, .count = 1, .byte_limit = 2, .chunk_limit = 1,
		.authorize = allow_read, .deliver = receive_value};
	test->control = (ipm_ea01_control_record_t){
		.target = {16, 1}, .id = {17, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	return (struct delegated_reply){
		.query = &test->query, .context = test,
		.receipts = test->receipts.poll ? &test->receipts : NULL,
		.controls = {&test->control, 1, close_read, observe_read, test}};
}

static bool bind_read(struct document_read *test) {
	struct delegated_document *doc = &test->doc;
	const struct delegated_reply reply = prepare_read(test);
	if (ipm_check_boot_modules(image, size, &initial, &rules) != IpmBootOk ||
	    !ipm_bind_delegation(doc, &rules, &initial, &test->clock, 1, rules.queries[2].name, 0, &reply))
		return false;

	const ipm_fact_t item = {.ref = {32, 1}, .kind = IpmLogical, .state = 7};
	if (!ipm_certify(&doc->store.current, &item, 1, active)) return false;
	doc->store.version = 1;
	doc->grant.authorize = read_authority;
	doc->grant.context = test;

	return deliver_document(&doc->app, IpmEa01Delegate, delegate_read, sizeof(delegate_read)) == 4 &&
	       doc->grant.reference_sent;
}

static uint8_t read_document(struct document_read *test) {
	return deliver_document(&test->doc.system, IpmEa01Submit, delegated_read, sizeof(delegated_read));
}

static void delegated_query_registration(void) {
	Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
	for (unsigned i = 0; i < 7; i++) {
		struct document_read test = {0};
		struct delegated_reply reply = prepare_read(&test);
		ipm_cbor_span_t name = rules.queries[2].name;
		if (i == 0) name = rules.queries[0].name;
		if (i == 1) name = rules.queries[1].name;
		if (i == 2) test.control.target.id++;
		if (i == 3) test.control.target.generation++;
		if (i == 4) reply.controls.records = NULL;
		if (i == 5) test.query.deliver = NULL;

		const uint64_t targets = i == 6 ? logical_bit(32) : 0;
		Assert(!ipm_bind_delegation(&test.doc, &rules, &initial, &test.clock, 1, name, targets, &reply));
		Assert(!test.doc.app.scope.config.delegation && !test.sends);
	}
}

static ipm_query_delivery_t reject_queued_read(void *context, const ipm_query_transfer_t *unit,
					      ipm_cbor_span_t frame) {
	(void)context;
	(void)unit;
	(void)frame;
	Assert(false);
	return IpmQueryNotDelivered;
}

static void delegated_receipt_binding(void) {
	for (unsigned i = 0; i < 4; i++) {
		struct document_read test = {.receipts = {1, NULL, read_receipt}};
		struct delegated_reply reply = prepare_read(&test);
		Assert(ipm_check_boot_modules(image, size, &initial, &rules) == IpmBootOk);
		if (i == 0) test.receipts.epoch++;
		if (i == 1) test.receipts.poll = NULL;
		if (i == 2) test.receipts.handoff = reject_queued_read;
		if (i == 3) test.query.deliver = NULL;

		Assert(!ipm_bind_delegation(&test.doc, &rules, &initial, &test.clock, 1,
					    rules.queries[2].name, 0, &reply));
		Assert(!test.doc.app.scope.config.delegation && !test.sends);
	}
}

static void delegated_query_binding(void) {
	struct document_read test = {0};
	if (!bind_read(&test)) {
		Assert(false);
		return;
	}

	ipm_ea01_scope_t other;
	ipm_ea01_scope_config_t config = test.doc.system.scope.config;
	config.query = NULL;
	config.issue = no_direct_change;
	Assert(!ipm_ea01_bind(&other, &config));
	config = test.doc.system.scope.config;
	config.scope = test.doc.grant.issuer_scope;
	Assert(!ipm_ea01_bind(&other, &config));
	config = test.doc.system.scope.config;
	test.doc.binding.targets = logical_bit(32);
	Assert(!ipm_ea01_bind(&other, &config));
	test.doc.binding.targets = 0;
	test.doc.binding.operation = &rules.queries[1];
	Assert(!ipm_ea01_bind(&other, &config));
	Assert(!test.doc.grant.consumed && !test.sends);
}

static void delegated_query_budget(void) {
	struct document_read test = {0};
	if (!bind_read(&test)) {
		Assert(false);
		return;
	}

	Assert(read_document(&test) == UINT8_MAX);
	Assert(test.doc.grant.consumed && test.sends == 1 && !test.response.spent);
	Assert(test.response.value.version == 1 && test.response.value.bytes[0] == 7);

	const uint8_t status[] = {0x83, 0x82, 15, 1, 7, 0xf4};
	Assert(deliver_document(&test.doc.system, IpmEa01Status, status, sizeof(status)) == 1);
	Assert(test.sends == 1 && test.response.issued.bytes == 1);
	Assert(read_document(&test) == UINT8_MAX);
	Assert(read_document(&test) == 1);
	Assert(test.sends == 2 && test.response.issued.bytes == 2 && test.response.spent);
}

static void delegated_query_cutoff(void) {
	for (size_t i = 0; i < 7; i++) {
		struct document_read test = {0};
		if (!bind_read(&test)) {
			Assert(false);
			return;
		}

		test.deny_accept = i == 0;
		test.deny_payload = i == 1;
		read_document(&test);
		Assert(test.doc.grant.consumed == (i != 0));
		if (i == 2) test.doc.store.version++;
		if (i == 3) test.clock.latest = 19;
		if (i == 4) {
			const uint8_t stop[] = {0x81, 0x82, 16, 1};
			Assert(deliver_document(&test.doc.system, IpmEa01ControlStop, stop, sizeof(stop)) == 2);
		}

		if (i == 5) test.doc.grant.revoked = true;
		if (i == 6) test.doc.system.scope.config.recipient.generation++;
		test.deny_accept = test.deny_payload = false;
		read_document(&test);
		Assert(test.sends == (i < 2 ? 0u : 1u));
		Assert(test.response.issued.deliveries == test.sends);
		Assert(test.doc.grant.consumed == (i != 0));
	}
}

static void check_query_window(ipm_delegation_boundary_t stage, uint64_t latest) {
	struct document_read test = {0};
	if (!bind_read(&test)) {
		Assert(false);
		return;
	}

	/* 委任は20まで有効。照会だけが15で失効し、実際の境界までの遅延は1。 */
	ipm_time_limit_t limit = {.clock = {.page = &test.clock}, .deadline = {2, 10, 15}};
	test.query.limit = &limit;
	test.advance_at = stage;
	test.latest = latest;
	read_document(&test);

	const bool accepted = stage == IpmDelegatePayload || latest < 14;
	const bool delivered = latest < 14;
	Assert(test.clock.latest == latest);
	Assert(test.doc.grant.consumed == accepted);
	Assert(test.response.cancelled == !delivered);
	Assert(test.sends == (size_t)delivered);
	Assert(test.response.issued.deliveries == test.sends && test.response.issued.bytes == test.sends);
	if (delivered) return;

	/* 同じ要求の再送でも、消費済みの委任や取り消した開示は戻らない。 */
	read_document(&test);
	Assert(test.doc.grant.consumed == accepted && !test.sends);
}

static void delegated_query_deadline(void) {
	for (uint64_t latest = 13; latest <= 15; latest++) {
		check_query_window(IpmDelegateUse, latest);
		check_query_window(IpmDelegatePayload, latest);
	}
}

static void delegated_query_status_only(void) {
	struct document_read test = {0};
	if (!bind_read(&test)) {
		Assert(false);
		return;
	}

	struct delegation_peer *agent = &test.doc.system;
	ipm_delegation_status_t right = {
		.scope = test.doc.grant.agent_scope,
		.source = {agent->scope.config.owner, agent->scope.config.recipient},
		.serial = 7, .epoch = 2, .not_before = 10, .expires_at = 30};
	test.doc.grant.agent_status = &right;
	Assert(read_document(&test) == UINT8_MAX);
	Assert(test.sends == 1 && !test.response.spent);

	/* 状態照会権限が失効したときは、まだ有効な委任へ切り替えない。 */
	const uint8_t status[] = {0x83, 0x82, 15, 1, 7, 0xf5};
	right.revoked = true;
	Assert(deliver_document(agent, IpmEa01Status, status, sizeof(status)) == 0);

	/* 委任が終了しても、独立した照会権限で確認できるのは状態だけ。 */
	right.revoked = false;
	test.doc.grant.revoked = true;
	test.clock.sequence++;
	test.clock.latest = 21;
	Assert(deliver_document(agent, IpmEa01Status, status, sizeof(status)) == 1);
	Assert(test.doc.grant.consumed && test.sends == 1 && !test.response.spent);
	Assert(test.response.issued.deliveries == 1 && test.response.issued.bytes == 1);
}

static void delegated_query_status_deadline(void) {
	const uint8_t status[] = {0x83, 0x82, 15, 1, 7, 0xf4};
	for (unsigned i = 0; i < 2; i++) {
		struct document_read test = {0};
		if (!bind_read(&test)) {
			Assert(false);
			return;
		}

		Assert(read_document(&test) == UINT8_MAX);
		Assert(test.sends == 1 && test.doc.grant.consumed);
		if (i == 0) {
			test.expire_on_observe = true;
			Assert(deliver_document(&test.doc.system, IpmEa01Status, status, sizeof(status)) == 0);
		} else {
			test.advance_at = IpmDelegatePayload;
			test.latest = 19;
			Assert(read_document(&test) == 0);
		}
		Assert(test.clock.latest == 19 && test.sends == 1);
		Assert(test.response.issued.deliveries == 1 && test.response.issued.bytes == 1);
		Assert(test.doc.grant.consumed && test.doc.system.record.serial == 7);
	}
}

/* 代理照会では、応答が不明でも再発行せず消費済みの枠を維持する。 */
static void delegated_query_pending(void) {
	for (size_t i = 0; i < 4; i++) {
		struct document_read test = {.delivery = IpmQueryUncertain};
		if (!bind_read(&test)) {
			Assert(false);
			return;
		}

		Assert(read_document(&test) == UINT8_MAX && test.response.uncertain);
		if (i == 0) test.doc.grant.revoked = true;
		if (i == 1) test.clock.latest = 19;
		if (i == 2) test.doc.store.version++;
		if (i == 3) test.deny_payload = true;

		read_document(&test);
		Assert(test.doc.grant.consumed && test.response.uncertain);
		Assert(test.sends == 1 && test.response.issued.bytes == 1);
		Assert(!test.response.confirmed && test.doc.system.record.serial == 7);
	}
}

/* 受領記録は権限の失効後にも回収する。再送や残量の復元には使わない。 */
static void delegated_query_receipt(void) {
	for (unsigned i = 0; i < 4; i++) {
		struct document_read test = {
			.delivery = IpmQueryUncertain, .receipts = {1, NULL, read_receipt},
			.result = IpmQueryUncertain};
		Assert(bind_read(&test));
		ipm_ea01_scope_t *scope = &test.doc.system.scope;
		Assert(read_document(&test) == UINT8_MAX && test.response.uncertain);
		Assert(!ipm_query_poll(scope, 0));

		if (i & 1) test.doc.grant.revoked = true;
		else test.clock.latest = 19;
		test.result = i < 2 ? IpmQueryDelivered : IpmQueryNotDelivered;
		test.receipt.epoch++;
		Assert(!ipm_query_poll(scope, 0) && test.response.uncertain);
		test.receipt.epoch--;
		Assert(ipm_query_poll(scope, 0) && !test.response.uncertain);
		Assert(!ipm_query_poll(scope, 0));
		Assert(test.response.confirmed == (size_t)(i < 2));
		Assert(test.response.cancelled == (i >= 2));
		read_document(&test);
		Assert(test.doc.grant.consumed && test.sends == 1);
		Assert(test.response.issued.deliveries == 1 && test.response.issued.bytes == 1);
	}
}

static void delegated_query_repeated_receipt(void) {
	struct document_read test = {
		.delivery = IpmQueryUncertain, .receipts = {1, NULL, read_receipt},
		.result = IpmQueryDelivered};
	Assert(bind_read(&test));
	ipm_ea01_scope_t *scope = &test.doc.system.scope;
	Assert(read_document(&test) == UINT8_MAX && ipm_query_poll(scope, 0));
	const ipm_query_transfer_t first = test.receipt;
	Assert(read_document(&test) == UINT8_MAX && test.sends == 2);
	const ipm_query_transfer_t second = test.receipt;
	test.receipt = first;
	Assert(!ipm_query_poll(scope, 0) && test.response.uncertain);
	test.receipt = second;
	Assert(ipm_query_poll(scope, 0) && test.response.spent);
	Assert(read_document(&test) == 1 && test.sends == 2);
}

static void delegated_query_lost_reply(void) {
	struct document_read test = {.delivery = IpmQueryUncertain};
	if (!bind_read(&test)) {
		Assert(false);
		return;
	}

	Assert(read_document(&test) == UINT8_MAX);
	Assert(test.doc.grant.consumed && test.response.uncertain);
	const uint8_t ack[] = {0x82, 0x82, 15, 1, 7};
	Assert(deliver_document(&test.doc.system, IpmEa01Ack, ack, sizeof(ack)) == 3);
	Assert(!test.doc.system.scope.retired_through && test.doc.system.record.serial == 7);
	Assert(read_document(&test) == 1 && test.sends == 1 && test.response.issued.bytes == 1);
}

#endif
