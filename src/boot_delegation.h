/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_DELEGATION_H
#define IPM_BOOT_DELEGATION_H

#include "boot_query.h"
#include "clock_page.h"

enum { DocumentAuthority = 16 };

struct delegation_peer {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t record;
	uint8_t envelope[96];
};

struct delegated_document {
	struct delegation_peer app, system;
	uint64_t boot_epoch;
	ipm_clock_t clock;
	ipm_logical_delegation_t binding;
	ipm_effect_store_t store;
	ipm_delegation_t grant;
	uint8_t storage[64];
};

static bool document_authority(void *context, const ipm_delegation_request_t *request,
			       ipm_delegation_boundary_t boundary) {
	const uint64_t *boot_epoch = context;
	(void)boundary;
	return request->principal.id == 3 && request->principal.generation == 1 &&
	       request->issuer_endpoint.id == 3 && request->issuer_endpoint.generation == 1 &&
	       request->agent.id == 1 && request->agent.generation == 1 &&
	       request->recipient.id == 1 && request->recipient.generation == 1 &&
	       request->authority.id == DocumentAuthority && boot_epoch && *boot_epoch &&
	       request->authority.generation == *boot_epoch;
}

static ipm_ea01_result_t no_direct_change(void *context, const ipm_ea01_submit_t *request) {
	(void)context;
	(void)request;
	return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
}

struct delegated_reply {
	const ipm_query_t *query;
	const ipm_query_transport_t *receipts;
	ipm_ea01_controls_t controls;
	void *context;
};

static bool bind_document_peer(struct delegation_peer *peer, ipm_delegation_t *grant,
			       ipm_ea01_ref_t scope, uint64_t domain, const struct delegated_reply *reply) {
	ipm_ea01_scope_config_t config = {
		.scope = scope, .owner = {domain, 1}, .recipient = {domain, 1},
		.records = &peer->record, .count = 1, .envelopes = peer->envelope,
		.envelope_capacity = sizeof(peer->envelope), .issue = no_direct_change, .delegation = grant};
	if (reply) {
		config.issue = NULL;
		config.query = reply->query;
		config.transport = reply->receipts;
		config.controls = reply->controls;
		config.context = reply->context;
	}
	return ipm_ea01_bind(&peer->scope, &config);
}

/* 検証済みの操作と対象を起動世代ごとに一度だけ登録する。 */
static bool ipm_bind_delegation(struct delegated_document *doc, const ipm_boot_rules_t *program,
				 const ipm_certificates_t *registry, const volatile ipm_clock_page_t *clock,
				 uint64_t boot_epoch, ipm_cbor_span_t operation, uint64_t targets,
				 const struct delegated_reply *reply) {
	if (!doc || doc->boot_epoch || !clock || !boot_epoch) return false;

	/* 照会の停止対象は委任元の権限と同じ世代に限定する。 */
	if (reply && (!reply->query || reply->controls.count != 1 || !reply->controls.records ||
		      reply->controls.records->target.id != DocumentAuthority ||
		      reply->controls.records->target.generation != boot_epoch)) return false;

	const ipm_ea01_submit_t lookup = {.operation = operation, .version = 1, .delegated = true};
	const ipm_logical_delegation_t binding = {
		.rules = program, .operation = ipm_boot_lookup(program, &lookup),
		.clock = &doc->clock, .registry = registry, .store = &doc->store,
		.targets = targets, .query = reply ? reply->query : NULL};
	if (!ipm_boot_delegation_valid(&binding)) return false;

	ipm_clock_t observed = {.page = clock};
	if (!ipm_clock_read(&observed, NULL) || observed.boot_epoch != boot_epoch) return false;
	doc->clock = observed;

	doc->boot_epoch = boot_epoch;
	doc->store.current = program->initial;
	doc->binding = binding;
	doc->grant = (ipm_delegation_t){
		.ref = {18, boot_epoch}, .issuer_scope = {14, boot_epoch}, .agent_scope = {15, boot_epoch},
		.epoch = doc->clock.epoch, .storage = doc->storage, .capacity = sizeof(doc->storage),
		.authorize = document_authority, .context = &doc->boot_epoch, .logical = &doc->binding};

	/* 代理側が受け取れることを確認してから委任元を開く。 */
	return bind_document_peer(&doc->system, &doc->grant, doc->grant.agent_scope, 1, reply) &&
	       bind_document_peer(&doc->app, &doc->grant, doc->grant.issuer_scope, 3, NULL);
}

static bool ipm_bind_delegated_effect(struct delegated_document *doc, const ipm_boot_rules_t *program,
				      const ipm_certificates_t *registry, const volatile ipm_clock_page_t *clock,
				      uint64_t boot_epoch, ipm_cbor_span_t operation, uint64_t targets) {
	return ipm_bind_delegation(doc, program, registry, clock, boot_epoch, operation, targets, NULL);
}

#endif
