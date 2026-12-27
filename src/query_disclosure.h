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
	if (!rule->units && rule->first) return false;
	if (rule->first >= config->query->chunk_limit ||
	    rule->units > config->query->chunk_limit - rule->first ||
	    rule->units > rule->budget.deliveries) return false;

	return !config->delegation && config->count >= 2 && rule->origin && rule->version &&
	       valid_ref(rule->target) && valid_ref(rule->authority) && rule->authorize &&
	       rule->budget.deliveries && rule->budget.bytes;
}

static bool disclosure_operation(const ipm_ea01_submit_t *request) {
	static const char name[] = "::ea::return";
	return request->operation.len == sizeof(name) - 1 &&
	       !memcmp(request->operation.data, name, sizeof(name) - 1);
}

static bool matches_range(ipm_cbor_reader_t *reader, const ipm_query_disclosure_t *rule) {
	if (!rule->units) return true;

	uint64_t first, units;
	return ipm_cbor_read_uint(reader, &first) == IpmCborOk && first == rule->first &&
	       ipm_cbor_read_uint(reader, &units) == IpmCborOk && units == rule->units;
}

/* 引数は元のスコープと通番、対象、版。別世代や別の版への読み替えを許さない。 */
static bool matches_origin(const ipm_query_grant_t *grant, const ipm_query_disclosure_t *rule,
			   uint64_t epoch) {
	const ipm_ea01_submit_t *request = &grant->request;
	ipm_cbor_reader_t reader = {request->arguments.data, request->arguments.len, 0};
	ipm_ea01_ref_t scope, target;
	uint64_t count, serial, version;

	return !request->delegated && request->version == (rule->units ? 2u : 1u) &&
	       request->serial > rule->origin &&
	       same_ref(request->authority, rule->authority) &&
	       ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == (rule->units ? 6u : 4u) &&
	       read_ref(&reader, &scope) && same_ref(scope, wire_ref(grant->scope, epoch)) &&
	       ipm_cbor_read_uint(&reader, &serial) == IpmCborOk && serial == rule->origin &&
	       read_ref(&reader, &target) && same_ref(target, rule->target) &&
	       ipm_cbor_read_uint(&reader, &version) == IpmCborOk && version == rule->version &&
	       matches_range(&reader, rule) && ipm_cbor_finish(&reader) == IpmCborOk;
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

/* CBOR 値の途中を切らず、対象外の単位を新しい枠にコピーしない。 */
static bool select_units(const ipm_query_disclosure_t *rule, const ipm_query_value_t *source,
			 ipm_query_value_t *out) {
	if (source->size > IpmQueryMaxBytes) return false;
	ipm_cbor_reader_t reader = {source->bytes, source->size, 0};
	for (size_t i = 0; i < rule->first; i++) {
		if (ipm_cbor_skip_nested(&reader, 2) != IpmCborOk) return false;
	}

	const size_t start = reader.offset;
	for (size_t i = 0; i < rule->units; i++) {
		if (ipm_cbor_skip_nested(&reader, 2) != IpmCborOk) return false;
	}
	const size_t size = reader.offset - start;
	if (!size || size > rule->budget.bytes) return false;

	/* 複数単位は既存の逐次送出に限定し、先頭への巻き戻しを許さない。 */
	*out = (ipm_query_value_t){.target = source->target, .version = source->version, .size = size};
	if (rule->units == 1) out->budget = rule->budget;
	memcpy(out->bytes, source->bytes + start, size);
	return true;
}

static ipm_ea01_reason_t saved_value(const ipm_ea01_scope_config_t *config, ipm_query_grant_t *grant) {
	const ipm_query_disclosure_t *rule = config->disclosure;
	grant->origin = rule->origin;
	if (rule->consumed || !matches_origin(grant, rule, config->reference_epoch)) return IpmEa01ReasonDenied;

	for (size_t i = 0; i < config->count; i++) {
		if (!completed_origin(config, i)) continue;
		const ipm_query_value_t *source = &config->query->grants[i].value;
		if (rule->units)
			return select_units(rule, source, &grant->value) ? IpmEa01ReasonNone : IpmEa01ReasonDenied;
		grant->value = *source;
		grant->value.budget = rule->budget;
		return IpmEa01ReasonNone;
	}
	return IpmEa01ReasonDenied;
}

static bool permitted(const ipm_ea01_scope_config_t *config, const ipm_query_grant_t *grant,
		      ipm_query_boundary_t boundary) {
	if (!grant->origin) return config->query->authorize(config->context, grant, boundary);

	const ipm_query_disclosure_t *rule = config->disclosure;
	return rule && rule->origin == grant->origin && matches_origin(grant, rule, config->reference_epoch) &&
	       rule->authorize(config->context, grant, boundary) && !config->controls.records[0].closed;
}

#endif
