/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_DELEGATION_FIXTURE_H
#define IPM_BOOT_DELEGATION_FIXTURE_H

#include "../src/boot_query.h"
#include "../src/clock_page.h"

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
	       request->authority.id == 16 && boot_epoch && *boot_epoch &&
	       request->authority.generation == *boot_epoch;
}

static ipm_ea01_result_t no_direct_change(void *context, const ipm_ea01_submit_t *request) {
	(void)context;
	(void)request;
	return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
}

static bool bind_document_peer(struct delegation_peer *peer, ipm_delegation_t *grant,
			       ipm_ea01_ref_t scope, uint64_t domain) {
	const ipm_ea01_scope_config_t config = {
		.scope = scope, .owner = {domain, 1}, .recipient = {domain, 1},
		.records = &peer->record, .count = 1, .envelopes = peer->envelope,
		.envelope_capacity = sizeof(peer->envelope), .issue = no_direct_change, .delegation = grant};
	return ipm_ea01_bind(&peer->scope, &config);
}

static bool bind_document(struct delegated_document *doc, const ipm_boot_rules_t *program,
			  const ipm_certificates_t *registry, const volatile ipm_clock_page_t *clock,
			  uint64_t boot_epoch) {
	static const uint8_t add[] = "::ipm::Ops::add";
	const ipm_ea01_submit_t lookup = {
		.operation = {add, sizeof(add) - 1}, .version = 1, .delegated = true};
	if (!clock || !boot_epoch || clock->boot_epoch != boot_epoch) return false;
	doc->clock.page = clock;
	if (!ipm_clock_read(&doc->clock, NULL)) return false;
	doc->boot_epoch = boot_epoch;
	doc->store.current = program->initial;
	doc->binding = (ipm_logical_delegation_t){
		.rules = program, .operation = ipm_boot_lookup(program, &lookup),
		.clock = &doc->clock, .registry = registry, .store = &doc->store, .targets = logical_bit(32)};
	doc->grant = (ipm_delegation_t){
		.ref = {18, boot_epoch}, .issuer_scope = {14, boot_epoch}, .agent_scope = {15, boot_epoch},
		.epoch = doc->clock.epoch, .storage = doc->storage, .capacity = sizeof(doc->storage),
		.authorize = document_authority, .context = &doc->boot_epoch, .logical = &doc->binding};
	return doc->binding.operation && doc->binding.operation->modes == BootDelegated &&
	       bind_document_peer(&doc->app, &doc->grant, doc->grant.issuer_scope, 3) &&
	       bind_document_peer(&doc->system, &doc->grant, doc->grant.agent_scope, 1);
}

#endif
