/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "delegation_internal.h"
#include "ea01_ref.h"
#include "ea01_result.h"
#include "boot_query.h"
#include "clock_page.h"

#include <string.h>

bool ipm_delegation_bound(const ipm_ea01_scope_config_t *config) {
	const ipm_delegation_t *grant = config->delegation;
	if (!grant) return false;
	const ipm_ea01_ref_t scope = config->scope;
	if (grant->logical && same_ref(scope, grant->agent_scope) &&
	    grant->logical->query != config->query) return false;

	return valid_ref(grant->ref) && valid_ref(grant->issuer_scope) &&
	       valid_ref(grant->agent_scope) && !same_ref(grant->issuer_scope, grant->agent_scope) &&
	       (same_ref(scope, grant->issuer_scope) || same_ref(scope, grant->agent_scope)) &&
	       grant->epoch != 0 && grant->authorize && grant->storage && grant->capacity &&
	       (grant->logical ? grant->logical->clock && !grant->issue && !grant->clock
			       : grant->issue && grant->clock);
}

static bool within_window(ipm_delegation_t *grant, uint64_t epoch,
			  uint64_t not_before, uint64_t expires_at) {
	if (grant->clock_failed || grant->epoch != epoch) return false;

	/* 信頼を失った時計は、元の値に戻ってもこの委任には使えない。 */
	ipm_delegation_time_t now = {0};
	const bool sampled = grant->logical ? ipm_clock_read(grant->logical->clock, &now)
					    : grant->clock(grant->context, &now);
	if (!sampled || epoch != now.epoch ||
	    now.earliest > now.latest || now.earliest < grant->last_earliest ||
	    now.latest < grant->last_latest || now.boundary_delay > UINT64_MAX - now.latest) {
		grant->clock_failed = true;
		return false;
	}
	grant->last_earliest = now.earliest;
	grant->last_latest = now.latest;

	/* 上限に境界までの遅延を加えても、期限と同時になる場合は許可しない。 */
	return not_before <= now.earliest &&
	       now.latest < expires_at &&
	       now.boundary_delay < expires_at - now.latest;
}

/* 論理変更の確定枠内では保護時計だけを読み、外部の認可処理は呼ばない。 */
bool ipm_delegation_commit_ready(ipm_delegation_t *grant) {
	const ipm_delegation_request_t *request = &grant->request;
	return grant->logical && !grant->consumed && !grant->revoked && request->intended.len &&
	       within_window(grant, request->epoch, request->not_before, request->expires_at);
}

bool ipm_delegation_status_current(ipm_delegation_t *grant, const ipm_delegation_status_t *status,
				   ipm_ea01_ref_t scope, ipm_ea01_source_t source, uint64_t serial) {
	if (status->revoked || status->serial != serial || !same_ref(status->scope, scope) ||
	    !same_ref(status->source.principal, source.principal) ||
	    !same_ref(status->source.reply_endpoint, source.reply_endpoint)) return false;

	return within_window(grant, status->epoch, status->not_before, status->expires_at) &&
	       !status->revoked;
}

static bool allowed(ipm_delegation_t *grant, const ipm_delegation_request_t *request,
		    ipm_delegation_boundary_t boundary) {
	if (grant->revoked || grant->clock_failed ||
	    !grant->authorize(grant->context, request, boundary)) return false;

	return within_window(grant, request->epoch, request->not_before, request->expires_at) &&
	       !grant->revoked;
}

bool ipm_delegation_permits(ipm_delegation_t *grant, ipm_delegation_boundary_t boundary) {
	return grant != NULL && grant->request.intended.len != 0 &&
	       allowed(grant, &grant->request, boundary);
}

/* フレーム検証済みの9要素から、外側の契約との一致を検査する。 */
static bool read_intended(ipm_cbor_reader_t *reader, ipm_delegation_request_t *request,
			  const ipm_logical_delegation_t *logical) {
	const size_t start = reader->offset;
	uint64_t count, serial, mode, version;
	ipm_cbor_span_t name;
	ipm_ea01_ref_t principal, authority, recipient;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk || count != 9 ||
	    !read_ref(reader, &request->scope) ||
	    ipm_cbor_read_uint(reader, &serial) != IpmCborOk || serial == 0 ||
	    ipm_cbor_read_uint(reader, &mode) != IpmCborOk || mode != 1 ||
	    ipm_cbor_read_text(reader, &name) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &version) != IpmCborOk || !version || version > UINT32_MAX ||
	    !read_ref(reader, &principal) || !same_ref(principal, request->principal) ||
	    !read_ref(reader, &authority) || !same_ref(authority, request->authority) ||
	    !read_ref(reader, &recipient) || !same_ref(recipient, request->recipient))
		return false;

	const size_t args = reader->offset;
	if (ipm_cbor_skip_value(reader) != IpmCborOk) return false;
	if (logical) {
		const ipm_ea01_submit_t intended = {
			.serial = serial, .principal = principal, .authority = authority, .delegated = true,
			.operation = name, .version = (uint32_t)version,
			.arguments = {reader->buf + args, reader->offset - args}};
		if (!ipm_boot_delegable(logical, &intended)) return false;
	}

	request->intended = (ipm_cbor_span_t){reader->buf + start, reader->offset - start};
	return true;
}

bool ipm_delegation_create(ipm_delegation_t *grant, ipm_ea01_source_t source,
			    uint64_t serial, ipm_cbor_reader_t reader) {
	if (grant == NULL || grant->request.intended.len != 0 || grant->revoked) return false;

	ipm_delegation_request_t request = {
		.principal = source.principal, .issuer_endpoint = source.reply_endpoint,
		.issuer_serial = serial, .epoch = grant->epoch};
	uint64_t budget;
	if (!read_ref(&reader, &request.authority) || !read_ref(&reader, &request.agent) ||
	    !read_ref(&reader, &request.recipient) || !read_intended(&reader, &request, grant->logical) ||
	    !same_ref(request.scope, grant->agent_scope) || request.intended.len > grant->capacity ||
	    ipm_cbor_read_uint(&reader, &request.not_before) != IpmCborOk ||
	    ipm_cbor_read_uint(&reader, &request.expires_at) != IpmCborOk ||
	    ipm_cbor_read_uint(&reader, &budget) != IpmCborOk || budget != 1 ||
	    ipm_cbor_finish(&reader) != IpmCborOk)
		return false;

	memcpy(grant->storage, request.intended.data, request.intended.len);
	request.intended.data = grant->storage;
	if (!allowed(grant, &request, IpmDelegateCreate)) return false;
	grant->request = request;
	return true;
}

bool ipm_delegation_matches(const ipm_delegation_t *grant, ipm_ea01_source_t source,
			     ipm_cbor_span_t prefix, ipm_cbor_span_t suffix) {
	const ipm_cbor_span_t saved = grant->request.intended;
	if (!same_ref(source.principal, grant->request.agent) ||
	    !same_ref(source.reply_endpoint, grant->request.recipient) ||
	    saved.len <= prefix.len || saved.len - prefix.len - 1 != suffix.len)
		return false;

	/* SUBMIT の配列長と委任参照を除き、正準表現をそのまま照合する。 */
	return saved.data[0] == 0x89 && memcmp(saved.data + 1, prefix.data, prefix.len) == 0 &&
	       memcmp(saved.data + 1 + prefix.len, suffix.data, suffix.len) == 0;
}

static ipm_ea01_result_t issue_external(ipm_delegation_t *grant, const ipm_ea01_submit_t *submit) {
	if (grant->consumed || !ipm_delegation_permits(grant, IpmDelegateUse))
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};

	/* 受理時に一回分を消費する。ここから先は同じ要求の発行だけを許す。 */
	grant->consumed = true;
	if (!ipm_delegation_permits(grant, IpmDelegateIssue))
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};

	return ipm_accepted_result(grant->issue(grant->context, &grant->request, submit));
}

void ipm_delegation_issue(ipm_delegation_t *grant, const ipm_ea01_submit_t *submit,
			  ipm_ea01_record_t *record) {
	if (grant->logical)
		ipm_boot_delegate_effect(grant, submit, record);
	else
		record->result = issue_external(grant, submit);
}
