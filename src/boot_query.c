/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_query.h"
#include "memory_claim.h"
#include "wire_write.h"

#include <string.h>

const ipm_boot_query_t *ipm_boot_lookup(const ipm_boot_rules_t *rules, const ipm_ea01_submit_t *request) {
	if (!rules || rules->query_count > MaxBootQueries || !request ||
	    request->version != 1 || !request->operation.data) return NULL;

	for (size_t i = 0; i < rules->query_count; i++) {
		const ipm_boot_query_t *query = &rules->queries[i];
		if (!(query->modes & (request->delegated ? BootDelegated : BootSelf))) continue;
		if (query->name.len == request->operation.len &&
		    !memcmp(query->name.data, request->operation.data, query->name.len)) return query;
	}
	return NULL;
}

/* 委任対象は操作表の一項目に固定する。照会には状態変更の対象を割り当てない。 */
bool ipm_boot_delegation_valid(const ipm_logical_delegation_t *binding) {
	if (!binding || !binding->rules || !binding->registry || !binding->store) return false;

	const ipm_boot_query_t *entry = binding->operation;
	if (!entry || entry->modes != BootDelegated ||
	    !ipm_same_projection(binding->registry, &binding->rules->initial)) return false;

	if (binding->query) return !entry->effect && !binding->targets;
	return entry->effect && binding->targets && entry->writes == (1u << IpmLogical);
}

bool ipm_boot_delegable(const ipm_logical_delegation_t *binding, const ipm_ea01_submit_t *request) {
	if (!binding || !request || !request->delegated) return false;

	const ipm_boot_query_t *entry = ipm_boot_lookup(binding->rules, request);
	if (entry != binding->operation || !ipm_boot_delegation_valid(binding)) return false;

	ipm_boot_value_t args = {0};
	return ipm_boot_arguments(binding->rules, entry, request, &args);
}

/* レコードの境界は CBOR の配列で検査し、VM には宣言順の値だけを渡す。 */
static bool read_value(const ipm_boot_rules_t *rules, uint8_t type, ipm_cbor_reader_t *reader,
		       ipm_boot_value_t *args, unsigned depth) {
	if (type < CoreTypes) {
		if (args->count >= MaxBootFields) return false;
		return ipm_boot_read_scalar(reader, type, &args->words[args->count++]);
	}
	if (type >= MaxBootTypes || !depth) return false;
	if (rules->enums[type].count) {
		uint64_t value;
		if (args->count >= MaxBootFields || ipm_cbor_read_uint(reader, &value) != IpmCborOk ||
		    !ipm_boot_enum_contains(&rules->enums[type], value)) return false;
		args->words[args->count++] = value;
		return true;
	}
	const ipm_boot_record_t *record = &rules->records[type];
	uint64_t count;
	if (!record->count || record->count > MaxBootFields ||
	    ipm_cbor_read_array(reader, &count) != IpmCborOk || count != record->count) return false;
	for (size_t i = 0; i < count; i++) {
		if (!read_value(rules, record->fields[i], reader, args, depth - 1)) return false;
	}
	return true;
}

bool ipm_boot_arguments(const ipm_boot_rules_t *rules, const ipm_boot_query_t *operation,
			const ipm_ea01_submit_t *request, ipm_boot_value_t *args) {
	ipm_cbor_reader_t reader = {request->arguments.data, request->arguments.len, 0};
	return reader.buf && read_value(rules, operation->request, &reader, args, MaxBootTypes - CoreTypes) &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

struct response {
	const ipm_boot_value_t *value;
	size_t next, size;
	uint8_t bytes[IpmQueryMaxBytes];
};

static bool append(struct response *response, uint8_t major, uint64_t number) {
	uint8_t bytes[9];
	const size_t size = ipm_write_cbor_uint(bytes, number);
	if (size > sizeof(response->bytes) - response->size) return false;
	bytes[0] |= major;
	memcpy(response->bytes + response->size, bytes, size);
	response->size += size;
	return true;
}

static bool write_value(const ipm_boot_rules_t *rules, uint8_t type, struct response *response,
			unsigned depth) {
	if (type < CoreTypes) {
		if (response->next >= response->value->count) return false;
		const uint64_t word = response->value->words[response->next++];
		if (type == Bool) return word <= 1 && append(response, 0xf4, word);
		if (type >= I16 && type <= I8 && (word >> 63)) return append(response, 0x20, ~word);
		return append(response, 0, word);
	}

	if (type >= MaxBootTypes || !depth) return false;
	if (rules->enums[type].count) {
		if (response->next >= response->value->count) return false;
		const uint64_t value = response->value->words[response->next++];
		return ipm_boot_enum_contains(&rules->enums[type], value) && append(response, 0, value);
	}
	const ipm_boot_record_t *record = &rules->records[type];
	if (!record->count || record->count > MaxBootFields ||
	    !append(response, 0x80, record->count)) return false;
	for (size_t i = 0; i < record->count; i++) {
		if (!write_value(rules, record->fields[i], response, depth - 1)) return false;
	}
	return true;
}

ipm_policy_result_t ipm_boot_check_operation(const ipm_boot_rules_t *rules,
					   const ipm_boot_query_t *query,
					   ipm_observation_t *view, const ipm_boot_value_t *args) {
	const size_t first = query->first_constraint;
	const size_t end = first + query->constraint_count;
	if (end > MaxBootRules) return IpmPolicyInvalid;
	for (size_t i = first; i < end; i++) {
		if (!rules->constraints[i]) return IpmPolicyInvalid;
		const ipm_policy_result_t result = ipm_boot_call(rules->constraints[i], view, args, NULL);
		if (result != IpmPolicyPass) return result;
	}
	return IpmPolicyPass;
}

/* 受付と返却の両方で確認する。論理状態の版だけでは登録の訂正を検出できない。 */
static bool registered_query(const ipm_boot_query_t *query, const ipm_memory_policy_t *policy) {
	if (!query || query->effect) return false;
	if (!(query->reads & BootLedgerDependency)) return true;
	return query->modes == BootSelf && ipm_registered_backings(policy);
}

bool ipm_boot_system_query_current(const ipm_memory_policy_t *policy, const ipm_ea01_submit_t *request) {
	if (!policy || !request || request->delegated) return false;
	return registered_query(ipm_boot_lookup(policy->rules, request), policy);
}

static ipm_policy_result_t evaluate(const ipm_boot_rules_t *rules, const ipm_certificates_t *state,
				    const ipm_ea01_submit_t *request, ipm_query_value_t *out,
				    const ipm_memory_policy_t *policy) {
	const ipm_boot_query_t *query = ipm_boot_lookup(rules, request);
	if (!state || !state->rule || !registered_query(query, policy)) return IpmPolicyInvalid;

	ipm_boot_value_t args = {0};
	if (!ipm_boot_arguments(rules, query, request, &args)) return IpmPolicyInvalid;

	/* 認可と全操作制約を毎回同じ状態で検査し、初回だけ本体も同じ燃料で実行する。 */
	ipm_observation_t view = {.candidate = state, .remaining = InitialFuel, .request = request};
	if (rules->ledger_required || (query->reads & BootLedgerDependency)) view.resources = policy;
	ipm_policy_result_t result = ipm_boot_check_request(rules, state, state, &view);
	if (result != IpmPolicyPass) return result;

	/* 不変条件への台帳の提供だけでは、照会本体に読取りを許可しない。 */
	if (!(query->reads & BootLedgerDependency)) view.resources = NULL;
	result = ipm_boot_call(query->authorize, &view, &args, NULL);
	if (result != IpmPolicyPass) return result;

	result = ipm_boot_check_operation(rules, query, &view, &args);
	if (result != IpmPolicyPass) return result;
	if (!out) return IpmPolicyPass;

	ipm_boot_value_t value = {0};
	result = ipm_boot_call(query->evaluate, &view, &args, &value);
	if (result != IpmPolicyPass) return result;

	struct response response = {.value = &value};
	if (!write_value(rules, query->output, &response, MaxBootTypes - CoreTypes) ||
	    !query->deliveries || response.size > query->bytes) return IpmPolicyLimit;
	if (response.next != value.count) return IpmPolicyInvalid;

	memcpy(out->bytes, response.bytes, response.size);
	out->size = response.size;
	out->budget = (ipm_query_budget_t){query->deliveries, query->bytes};
	return IpmPolicyPass;
}

static ipm_ea01_reason_t query_result(const ipm_boot_rules_t *rules, const ipm_certificates_t *state,
				       const ipm_ea01_submit_t *request, ipm_query_value_t *out,
				       const ipm_memory_policy_t *policy) {
	if (out) {
		out->size = 0;
		out->budget = (ipm_query_budget_t){0};
	}
	switch (evaluate(rules, state, request, out, policy)) {
	case IpmPolicyPass: return IpmEa01ReasonNone;
	case IpmPolicyReject: return IpmEa01ReasonDenied;
	case IpmPolicyLimit: return IpmEa01ReasonEvaluationLimit;
	case IpmPolicyInvalid: return IpmEa01ReasonInvalid;
	default: return IpmEa01ReasonEvaluationError;
	}
}

ipm_ea01_reason_t ipm_boot_query_read(const ipm_boot_rules_t *rules,
					const ipm_certificates_t *state,
					const ipm_ea01_submit_t *request, ipm_query_value_t *out) {
	if (!out) return IpmEa01ReasonInvalid;
	return query_result(rules, state, request, out, NULL);
}

ipm_ea01_reason_t ipm_boot_system_query(const ipm_memory_policy_t *policy,
					const ipm_certificates_t *state,
					const ipm_ea01_submit_t *request, ipm_query_value_t *out) {
	const ipm_boot_rules_t *rules = policy && request && !request->delegated ? policy->rules : NULL;
	return query_result(rules, state, request, out, policy);
}

bool ipm_boot_query_permits(const ipm_boot_rules_t *rules, const ipm_certificates_t *state,
			    const ipm_ea01_submit_t *request) {
	return evaluate(rules, state, request, NULL, NULL) == IpmPolicyPass;
}
