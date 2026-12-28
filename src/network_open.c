/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "network_open.h"
#include "clock_page.h"
#include "ea01_gate.h"
#include "ea01_ref.h"
#include "ea01_pending.h"

#include <string.h>

/* 端点記述子にインターフェース番号はない。スコープが必要な宛先や
 * 同じ相手を別の形式で表す IPv4 射影アドレスを登録しない。 */
bool ipm_network_address_valid(const ipm_network_address_t *address) {
	static const uint8_t zero[16];
	const uint8_t *bytes = address->bytes;
	if (address->family == IpmIPv4)
		return bytes[0] && bytes[0] < 224 && !memcmp(bytes + 4, zero, 12);
	if (address->family != IpmIPv6 || bytes[0] == 0xff ||
	    (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)) return false;

	if (!memcmp(bytes, zero, 12)) return !memcmp(bytes, zero, 15) && bytes[15] == 1;
	return memcmp(bytes, zero, 10) || bytes[10] != 0xff || bytes[11] != 0xff;
}

bool ipm_network_address_equal(const ipm_network_address_t *a, const ipm_network_address_t *b) {
	return a->family == b->family && !memcmp(a->bytes, b->bytes, sizeof(a->bytes));
}

bool ipm_network_valid_open(const ipm_network_open_policy_t *policy, ipm_ea01_ref_t endpoint) {
	return !policy || (policy->authorize && valid_ref(policy->root) && !same_ref(policy->root, endpoint));
}

bool ipm_network_open_request(const ipm_ea01_submit_t *request) {
	static const char name[] = "::ea::core::network_open";
	return request->version == 1 && request->operation.len == sizeof(name) - 1 &&
	       !memcmp(request->operation.data, name, sizeof(name) - 1);
}

/* §32.2 の引数は記述子一つ。ここで扱うのは片方向の UDP だけ。 */
static bool descriptor(const ipm_network_route_t *route, ipm_cbor_span_t arguments) {
	ipm_cbor_reader_t reader = {arguments.data, arguments.len, 0};
	uint64_t count, family, port, protocol, direction;
	ipm_cbor_span_t address;
	return ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 1 &&
	       ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 5 &&
	       ipm_cbor_read_uint(&reader, &family) == IpmCborOk && family == route->address.family &&
	       ipm_cbor_read_bytes(&reader, &address) == IpmCborOk &&
	       address.len == (family == IpmIPv4 ? 4u : 16u) &&
	       !memcmp(address.data, route->address.bytes, address.len) &&
	       ipm_cbor_read_uint(&reader, &port) == IpmCborOk && port == route->port &&
	       ipm_cbor_read_uint(&reader, &protocol) == IpmCborOk && protocol == IpmUdp &&
	       ipm_cbor_read_uint(&reader, &direction) == IpmCborOk && direction == route->direction &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

static bool current(const ipm_network_registration_t *registration, const ipm_ea01_scope_t *scope) {
	const ipm_network_route_t *route = &registration->route;
	const ipm_ea01_scope_config_t *config = &scope->config;
	return same_ref(route->scope, config->scope) && same_ref(route->owner, config->owner) &&
	       same_ref(route->recipient, config->recipient) && route->reference_epoch == config->reference_epoch &&
	       !config->controls.records->closed && same_ref(config->controls.records->target, route->endpoint) &&
	       registration->current(config->context);
}

static bool permit(const ipm_network_registration_t *registration, const ipm_ea01_scope_t *scope,
		   const ipm_ea01_submit_t *request, ipm_network_boundary_t boundary) {
	const ipm_network_open_policy_t *policy = &registration->policy;
	return policy->authorize(policy->context, boundary, policy->root, request, &registration->route) &&
	       current(registration, scope);
}

ipm_ea01_result_t ipm_network_open(ipm_network_registration_t *registration, ipm_ea01_scope_t *scope,
				    const ipm_ea01_submit_t *request) {
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	const ipm_network_route_t *route = &registration->route;
	if (registration->active || !registration->policy.authorize || !ipm_network_open_request(request) ||
	    !ipm_ea01_pending(scope, request) || !same_ref(request->scope, route->scope) || !same_ref(request->principal, route->owner) ||
	    !descriptor(route, request->arguments) || !current(registration, scope) ||
	    !permit(registration, scope, request, IpmNetworkCreate) ||
	    !permit(registration, scope, request, IpmNetworkConfigure) ||
	    !ipm_time_permits(registration->policy.limit) || !ipm_ea01_begin_handoff(scope)) return denied;

	registration->active = true;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* 開設済みの端点を再生成せず、最初の応答に限って参照を開示する。 */
ipm_ea01_ref_t ipm_network_created(ipm_network_registration_t *registration, ipm_ea01_scope_t *scope,
				   const ipm_ea01_submit_t *request, ipm_ea01_source_t source) {
	const ipm_ea01_ref_t hidden = {0};
	const ipm_network_route_t *route = &registration->route;
	if (!ipm_network_open_request(request) || !registration->active || !registration->policy.authorize)
		return hidden;

	ipm_ea01_end_handoff(scope);
	if (!same_ref(source.principal, route->owner) || !same_ref(source.reply_endpoint, route->recipient) ||
	    !current(registration, scope) || !permit(registration, scope, request, IpmNetworkDisclose) ||
	    !ipm_time_permits(registration->policy.limit) || !ipm_ea01_begin_handoff(scope)) return hidden;
	return route->endpoint;
}
