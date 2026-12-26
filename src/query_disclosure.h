/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_QUERY_DISCLOSURE_H
#define IPM_QUERY_DISCLOSURE_H

#include "query.h"
#include "ea01_ref.h"

#include <string.h>

static bool disclosure_bound(const ipm_ea01_scope_config_t *config) {
	const ipm_query_disclosure_t *rule = config->disclosure;
	return !config->delegation && config->count >= 2 && rule->origin && rule->version &&
	       valid_ref(rule->target) && valid_ref(rule->authority) && rule->authorize &&
	       rule->budget.deliveries && rule->budget.bytes;
}

static bool disclosure_operation(const ipm_ea01_submit_t *request) {
	static const char name[] = "::ea::return";
	return request->operation.len == sizeof(name) - 1 &&
	       !memcmp(request->operation.data, name, sizeof(name) - 1);
}

/* 引数は元のスコープと通番、対象、版。別世代や別の版への読み替えを許さない。 */
static bool matches_origin(const ipm_query_grant_t *grant, const ipm_query_disclosure_t *rule) {
	const ipm_ea01_submit_t *request = &grant->request;
	ipm_cbor_reader_t reader = {request->arguments.data, request->arguments.len, 0};
	ipm_ea01_ref_t scope, target;
	uint64_t count, serial, version;

	return !request->delegated && request->version == 1 && request->serial > rule->origin &&
	       same_ref(request->authority, rule->authority) &&
	       ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 4 &&
	       read_ref(&reader, &scope) && same_ref(scope, grant->scope) &&
	       ipm_cbor_read_uint(&reader, &serial) == IpmCborOk && serial == rule->origin &&
	       read_ref(&reader, &target) && same_ref(target, rule->target) &&
	       ipm_cbor_read_uint(&reader, &version) == IpmCborOk && version == rule->version &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

static bool completed_origin(const ipm_ea01_scope_config_t *config, size_t index) {
	const ipm_query_disclosure_t *rule = config->disclosure;
	const ipm_query_grant_t *original = &config->query->grants[index];
	const ipm_ea01_record_t *record = &config->records[index];

	return record->serial == rule->origin && record->result.phase == IpmEa01Completed &&
	       record->result.outcome == IpmEa01OutcomeSuccess && !original->origin &&
	       original->spent && !original->cancelled && !original->uncertain &&
	       original->confirmed == original->value.size && original->request.serial == rule->origin &&
	       !same_ref(original->request.authority, rule->authority) &&
	       same_ref(original->scope, config->scope) && same_ref(original->source.principal, config->owner) &&
	       same_ref(original->source.reply_endpoint, config->recipient) &&
	       same_ref(original->value.target, rule->target) && original->value.version == rule->version;
}

static ipm_ea01_reason_t saved_value(const ipm_ea01_scope_config_t *config, ipm_query_grant_t *grant) {
	const ipm_query_disclosure_t *rule = config->disclosure;
	grant->origin = rule->origin;
	if (rule->consumed || !matches_origin(grant, rule)) return IpmEa01ReasonDenied;

	for (size_t i = 0; i < config->count; i++) {
		if (!completed_origin(config, i)) continue;
		grant->value = config->query->grants[i].value;
		grant->value.budget = rule->budget;
		return IpmEa01ReasonNone;
	}
	return IpmEa01ReasonDenied;
}

static bool permitted(const ipm_ea01_scope_config_t *config, const ipm_query_grant_t *grant,
		      ipm_query_boundary_t boundary) {
	if (!grant->origin) return config->query->authorize(config->context, grant, boundary);

	const ipm_query_disclosure_t *rule = config->disclosure;
	return rule && rule->origin == grant->origin && matches_origin(grant, rule) &&
	       rule->authorize(config->context, grant, boundary) && !config->controls.records[0].closed;
}

#endif
