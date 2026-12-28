/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "network.h"
#include "ea01_gate.h"
#include "clock_page.h"
#include "ea01_pending.h"
#include "network_route.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};

static bool valid_binding(const ipm_network_t *net, const ipm_ea01_scope_config_t *config) {
	if (!net || !net->scope || !net->authorize || !net->handoff ||
	    !valid_ref(net->endpoint) || !valid_ref(net->adapter) || !net->port ||
	    !ipm_network_address_valid(&net->address))
		return false;

	const ipm_ea01_controls_t *controls = &config->controls;
	return config->context == net && config->issue == ipm_network_issue &&
	       controls->count == 1 && controls->records && controls->context == net &&
	       controls->close == ipm_network_close && controls->observe == ipm_network_stop_status &&
	       same_ref(controls->records[0].target, net->endpoint);
}

static bool bound(const ipm_network_t *net) {
	return net && net->scope && net->scope->ordered_stop && valid_binding(net, &net->scope->config);
}

/* 旧経路の停止と完了通知は引き続き受ける。新しい発行だけを登録時の経路に限定する。 */
static bool registered_route(const ipm_network_t *net) {
	const ipm_network_route_t *route = &net->registration.route;
	const ipm_ea01_scope_config_t *config = &net->scope->config;
	return same_ref(net->registered_buffer, net->buffer) &&
	       net->registered_input.data == net->input.data && net->registered_input.len == net->input.len &&
	       route->direction == IpmOutbound && ipm_network_same_scope(route, config) &&
	       ipm_network_within_budget(&net->registration, net->packets, net->bytes) &&
	       same_ref(route->endpoint, net->endpoint) && same_ref(route->adapter, net->adapter) &&
	       route->port == net->port && ipm_network_address_equal(&route->address, &net->address);
}

static bool sender_current(const void *context) {
	const ipm_network_t *net = context;
	const ipm_network_route_t *route = &net->registration.route;
	return !net->closed && !net->uncertain && registered_route(net) &&
	       net->packets == route->packets && net->bytes == route->bytes;
}

static ipm_ea01_ref_t created(void *context, const ipm_ea01_submit_t *request, ipm_ea01_source_t source) {
	ipm_network_t *net = context;
	return ipm_network_created(&net->registration, net->scope, request, source);
}

/* 開設、送信、閉鎖の時計は共有できるが、送信状態や入力と同じ領域には置かない。 */
static bool separate_clock(const ipm_time_limit_t *limit, const ipm_region_t *regions, size_t count) {
	if (!limit) return true;
	if (!ipm_disjoint((ipm_region_t){limit, sizeof(*limit)}, regions, count)) return false;
	const void *page = (const void *)limit->clock.page;
	return !page || ipm_disjoint((ipm_region_t){page, sizeof(ipm_clock_page_t)}, regions, count);
}

static bool bind_sender(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config,
			 const ipm_network_open_policy_t *opening) {
	if (!config || config->query || config->issue != ipm_network_issue) return false;
	ipm_network_t *net = config->context;
	if (!valid_binding(net, config) || net->scope != scope || net->registration.route.endpoint.id ||
	    !ipm_network_valid_open(opening, net->endpoint) ||
	    (opening && (config->delegation || net->closed || net->uncertain || !net->packets || !net->bytes ||
			 config->controls.records->closed))) return false;

	const ipm_region_t regions[] = {{net, sizeof(*net)}, {net->input.data, net->input.len}};
	const size_t count = sizeof(regions) / sizeof(regions[0]);
	if (!valid_ref(net->buffer) || !net->input.len ||
	    !separate_clock(net->limit, regions, count) || !separate_clock(net->close_limit, regions, count) ||
	    (opening && !separate_clock(opening->limit, regions, count)) ||
	    !ipm_ea01_bind_separate(scope, config, regions, count)) return false;

	net->registered_buffer = net->buffer;
	net->registered_input = net->input;
	ipm_network_registration_t *registration = &net->registration;
	registration->route = (ipm_network_route_t){
		.scope = config->scope, .owner = config->owner, .recipient = config->recipient,
		.reference_epoch = config->reference_epoch, .endpoint = net->endpoint,
		.adapter = net->adapter, .port = net->port, .direction = IpmOutbound,
		.packets = net->packets, .bytes = net->bytes};
	registration->route.address = net->address;
	registration->charged_packets = registration->charged_bytes = 0;
	registration->active = !opening;
	registration->current = sender_current;
	if (opening) {
		registration->policy = *opening;
		scope->created = created;
	}
	scope->ordered_stop = true;
	return true;
}

bool ipm_network_bind(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config) {
	return bind_sender(scope, config, NULL);
}

bool ipm_network_reserve(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config,
			 const ipm_network_open_policy_t *opening) {
	return opening && bind_sender(scope, config, opening);
}

static bool prepare(const ipm_network_t *net, const ipm_ea01_submit_t *submit, ipm_send_ticket_t *ticket) {
	ipm_cbor_reader_t reader = {submit->arguments.data, submit->arguments.len, 0};
	uint64_t count;
	const uint64_t epoch = net->scope->config.reference_epoch;
	if (ipm_cbor_read_array(&reader, &count) != IpmCborOk || count != 4 ||
	    !read_ref(&reader, &ticket->endpoint) || !same_ref(ticket->endpoint, wire_ref(net->endpoint, epoch)) ||
	    !read_ref(&reader, &ticket->buffer) || !same_ref(ticket->buffer, wire_ref(net->buffer, epoch)) ||
	    ipm_cbor_read_uint(&reader, &ticket->offset) != IpmCborOk ||
	    ipm_cbor_read_uint(&reader, &ticket->length) != IpmCborOk || ipm_cbor_finish(&reader) != IpmCborOk)
		return false;
	if (!net->packets || !net->version || !net->input.data || !ticket->length ||
	    ticket->length > net->bytes || ticket->length > IpmDatagramLimit ||
	    ticket->length > net->input.len || ticket->offset > net->input.len - ticket->length)
		return false;

	ticket->endpoint = net->endpoint;
	ticket->buffer = net->buffer;
	ticket->adapter = net->adapter;
	ticket->scope = net->scope->config.scope;
	ticket->principal = submit->principal;
	ticket->recipient = net->scope->config.recipient;
	ticket->authority = submit->authority;
	ticket->reference_epoch = epoch;
	ticket->serial = submit->serial;
	ticket->version = net->version;
	ticket->protocol = IpmUdp;
	ticket->port = net->port;
	ticket->address = net->address;
	return true;
}

static bool same_route(const ipm_network_t *net, const ipm_send_ticket_t *ticket) {
	return same_ref(net->adapter, ticket->adapter) && same_ref(net->endpoint, ticket->endpoint) &&
	       net->port == ticket->port && ipm_network_address_equal(&net->address, &ticket->address);
}

/* 成功が意味するのはアダプターへの引き渡しだけで、相手先への到達は保証しない。 */
static ipm_ea01_result_t finish(ipm_network_t *net, ipm_network_result_t result) {
	if (result != IpmNetworkAccepted && result != IpmNetworkRefused)
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};

	/* 旧経路への引き渡し結果だけを確定し、新しい経路へ権限を持ち越さない。 */
	if (!same_route(net, &net->ticket)) net->closed = true;
	memset(net->snapshot, 0, (size_t)net->ticket.length);
	net->uncertain = false;
	if (result == IpmNetworkAccepted)
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
}

static ipm_ea01_result_t close_endpoint(ipm_network_t *net, const ipm_ea01_submit_t *submit) {
	ipm_cbor_reader_t reader = {submit->arguments.data, submit->arguments.len, 0};
	ipm_ea01_ref_t endpoint;
	uint64_t count;
	if (net->closed || !net->authorize_close || ipm_cbor_read_array(&reader, &count) != IpmCborOk || count != 1 ||
	    !read_ref(&reader, &endpoint) || !same_ref(endpoint, wire_ref(net->endpoint, net->scope->config.reference_epoch)) ||
	    ipm_cbor_finish(&reader) != IpmCborOk)
		return denied;

	endpoint = net->endpoint;
	ipm_ea01_control_record_t *control = net->scope->config.controls.records;
	ipm_ea01_scope_t *scope = net->scope;
	ipm_time_limit_t *limit = net->close_limit;
	if (control->closed || !ipm_network_close_target(&net->registration, &scope->config, endpoint, IpmOutbound) ||
	    !net->authorize_close(net->context, submit, endpoint) || scope != net->scope || !bound(net) ||
	    !ipm_network_close_target(&net->registration, &scope->config, net->endpoint, IpmOutbound) ||
	    !same_ref(submit->principal, scope->config.owner) || !same_ref(submit->scope, scope->config.scope) ||
	    !same_ref(endpoint, net->endpoint) || net->closed || control != scope->config.controls.records ||
	    control->closed || limit != net->close_limit || !ipm_time_permits(limit) ||
	    !ipm_ea01_begin_handoff(net->scope) || !ipm_network_close(net, endpoint))
		return denied;

	/* 閉鎖の確定と旧送信の停止確認は別。応答待ちの記録は元の要求に残す。 */
	control->closed = true;
	control->phase = ipm_network_stop_status(net, endpoint);
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

ipm_ea01_result_t ipm_network_issue(void *context, const ipm_ea01_submit_t *submit) {
	ipm_network_t *net = context;
	static const char close_name[] = "::ea::core::network_close";
	static const char send_name[] = "::ea::core::network_send";
	if (!bound(net) || !submit || !submit->serial || submit->version != 1 ||
	    !submit->arguments.data || !submit->operation.data ||
	    !same_ref(submit->principal, net->scope->config.owner) || !ipm_ea01_pending(net->scope, submit))
		return denied;

	if (!net->registration.active)
		return ipm_network_open(&net->registration, net->scope, submit);

	const ipm_cbor_span_t name = submit->operation;
	if (name.len == sizeof(close_name) - 1 && !memcmp(name.data, close_name, name.len))
		return close_endpoint(net, submit);

	ipm_send_ticket_t ticket = {0};
	if (name.len != sizeof(send_name) - 1 || memcmp(name.data, send_name, name.len) ||
	    net->closed || net->uncertain || net->scope->config.controls.records[0].closed ||
	    !registered_route(net) || !prepare(net, submit, &ticket))
		return denied;

	ipm_ea01_scope_t *scope = net->scope;
	ipm_time_limit_t *limit = net->limit;
	memcpy(net->snapshot, net->input.data + ticket.offset, (size_t)ticket.length);
	if (!net->authorize(net->context, submit, &ticket) || scope != net->scope ||
	    !bound(net) || net->closed || net->uncertain ||
	    net->scope->config.controls.records[0].closed || !registered_route(net) || !same_route(net, &ticket) ||
	    !same_ref(net->buffer, ticket.buffer) || net->version != ticket.version ||
	    !same_ref(ticket.scope, net->scope->config.scope) || !same_ref(ticket.principal, net->scope->config.owner) ||
	    !net->packets || net->bytes < ticket.length || limit != net->limit || !ipm_time_permits(limit) ||
	    !ipm_ea01_begin_handoff(net->scope)) {
		memset(net->snapshot, 0, (size_t)ticket.length);
		return denied;
	}

	/* 引き渡しの直前に両方の上限を消費する。応答喪失でも返却しない。 */
	ipm_network_charge(&net->registration, &net->packets, &net->bytes, ticket.length);
	net->ticket = ticket;
	net->request = *submit;
	net->uncertain = true;
	return finish(net, net->handoff(net->context, &net->ticket, net->snapshot));
}

static bool same_packet(const ipm_send_ticket_t *a, const ipm_send_ticket_t *b) {
	return same_ref(a->scope, b->scope) && same_ref(a->principal, b->principal) &&
	       same_ref(a->recipient, b->recipient) && same_ref(a->authority, b->authority) &&
	       a->reference_epoch == b->reference_epoch &&
	       same_ref(a->endpoint, b->endpoint) && same_ref(a->buffer, b->buffer) &&
	       same_ref(a->adapter, b->adapter) && a->serial == b->serial && a->version == b->version &&
	       a->offset == b->offset && a->length == b->length &&
	       a->protocol == b->protocol && a->port == b->port &&
	       ipm_network_address_equal(&a->address, &b->address);
}

static bool observe_packet(ipm_network_t *net, ipm_ea01_ref_t sender,
			 const ipm_send_ticket_t *ticket, ipm_network_result_t result) {
	if (!net->uncertain || !ticket || !same_ref(sender, net->ticket.adapter) ||
	    !same_packet(ticket, &net->ticket) || !same_ref(ticket->principal, net->scope->config.owner) ||
	    !same_ref(ticket->scope, net->scope->config.scope) ||
	    !same_ref(ticket->recipient, net->scope->config.recipient) ||
	    !same_ref(ticket->authority, net->request.authority) ||
	    ticket->reference_epoch != net->scope->config.reference_epoch ||
	    (result != IpmNetworkAccepted && result != IpmNetworkRefused))
		return false;

	ipm_ea01_record_t *record = ipm_ea01_pending(net->scope, &net->request);
	if (!record || record->result.phase != IpmEa01IssuedUnknown) return false;
	record->result = finish(net, result);
	return true;
}

bool ipm_network_observe(ipm_network_t *net, ipm_ea01_ref_t sender,
			 const ipm_send_ticket_t *ticket, ipm_network_result_t result) {
	if (!net || !net->scope || !ipm_ea01_begin_observation(net->scope)) return false;

	const bool observed = bound(net) && observe_packet(net, sender, ticket, result);
	ipm_ea01_finish_receive(net->scope);
	return observed;
}

bool ipm_network_close(void *context, ipm_ea01_ref_t endpoint) {
	ipm_network_t *net = context;
	if (!net || !same_ref(net->endpoint, endpoint)) return false;
	net->closed = true;
	return true;
}

ipm_ea01_control_phase_t ipm_network_stop_status(void *context, ipm_ea01_ref_t endpoint) {
	const ipm_network_t *net = context;
	if (!net || !net->closed || !same_ref(net->endpoint, endpoint)) return IpmEa01ControlBlocked;
	return net->uncertain ? IpmEa01ControlDraining : IpmEa01ControlStopped;
}
