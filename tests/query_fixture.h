/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "query.h"

/* 試験用の保護対象。公開版を固定した直後に非公開版へ置き換える。 */
static ipm_query_value_t sample = {{2, 1}, 1, 3, {0x82, 1, 2}, {0}};
static ipm_query_grant_t grants[2];
static bool closed;
static unsigned samples;

static ipm_query_resolution_t resolve_sample(void *context, const ipm_query_grant_t *slot,
					      ipm_query_value_t *out) {
	(void)context;
	if (slot->value.target.id != 5 || slot->request.serial != 5 || ++samples > 2) finish(53);
	if (samples == 1) return IpmQueryWaiting;
	*out = (ipm_query_value_t){{5, 1}, 1, 1, {7}, {1, 1}};
	return IpmQueryReady;
}


static ipm_ea01_reason_t read_sample(void *context, const ipm_ea01_submit_t *request, ipm_query_value_t *out) {
	(void)context;
	static const char name[] = "::ea::sample";
	static const char future[] = "::ea::future";
	static const char stream[] = "::ea::stream";
	if (request->version != 1 || request->arguments.len != 1 || request->arguments.data[0] != 0x80)
		return IpmEa01ReasonInvalid;

	if (request->operation.len == sizeof(name) - 1 &&
	    !memcmp(request->operation.data, name, sizeof(name) - 1))
		*out = sample;
	else if (request->operation.len == sizeof(future) - 1 &&
		 !memcmp(request->operation.data, future, sizeof(future) - 1))
		*out = (ipm_query_value_t){{5, 1}, 1, 0, {0}, {1, 1}};
	else if (request->operation.len == sizeof(stream) - 1 &&
		 !memcmp(request->operation.data, stream, sizeof(stream) - 1))
		*out = (ipm_query_value_t){{3, 1}, 1, 9, {0x82, 1, 5, 0x82, 2, 6, 0x82, 3, 7}, {0}};
	else
		return IpmEa01ReasonInvalid;
	return IpmEa01ReasonNone;
}

static bool allow_sample(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	(void)context;
	if (grant->request.authority.id != 8 || grant->request.authority.generation != 1)
		return false;
	if (boundary == IpmQueryObserve) return true;
	if (closed || grant->value.version != 1) return false;
	if (boundary == IpmQueryAccept && grant->value.target.id == 2)
		sample = (ipm_query_value_t){{2, 1}, 2, 3, {0x82, 3, 4}, {0}};
	return true;
}

static ipm_query_delivery_t send_sample(void *context, ipm_ea01_source_t source, ipm_cbor_span_t frame) {
	(void)context;
	if (source.reply_endpoint.id != 1 || source.reply_endpoint.generation != 1 ||
	    frame.len > MailboxLimit || closed || (grants[0].value.target.id == 2 && sample.version != 2))
		finish(51);

	memcpy(mailbox, frame.data, frame.len);
	return call(Send, 11, frame.len) == 0 ? IpmQueryDelivered : IpmQueryUncertain;
}

#ifdef IPM_TEST_QUERY_RANGE
/* 実際のキュー登録が成功した場合だけ、完了の反映を次の受信まで遅らせる。 */
static ipm_query_transfer_t pending_unit;

static ipm_query_delivery_t queue_sample(void *context, const ipm_query_transfer_t *unit,
					 ipm_cbor_span_t frame) {
	const ipm_query_delivery_t result = send_sample(context, unit->source, frame);
	if (unit->serial != 5 || result != IpmQueryDelivered) return result;
	if (pending_unit.serial) finish(54);
	pending_unit = *unit;
	return IpmQueryUncertain;
}

static ipm_query_delivery_t poll_sample(void *context, uint64_t serial, ipm_query_transfer_t *receipt) {
	(void)context;
	if (serial != 5 || !pending_unit.serial) return IpmQueryUncertain;
	*receipt = pending_unit;
	pending_unit = (ipm_query_transfer_t){0};
	return IpmQueryDelivered;
}

static void settle_sample(ipm_ea01_scope_t *scope) {
	if (!pending_unit.serial) return;
	const size_t end = pending_unit.end;
	if (!grants[0].uncertain || grants[0].confirmed != pending_unit.first ||
	    !ipm_query_poll(scope, 0) || grants[0].confirmed != end || ipm_query_poll(scope, 0))
		finish(54);
	if (end == 9) {
		static const char message[] = "IPM: three delayed stream units confirmed once\n";
		call(Console, (uintptr_t)message, sizeof(message) - 1);
	}
}
#endif

static bool close_sample(void *context, ipm_ea01_ref_t target) {
	(void)context;
	if (target.id != 8 || target.generation != 1) return false;
	if (grants[0].value.target.id == 3 &&
	    (!grants[0].cancelled || grants[0].confirmed != 6 || grants[0].uncertain))
		finish(52);
	closed = true;
	return true;
}

static ipm_ea01_control_phase_t observe_sample(void *context, ipm_ea01_ref_t target) {
	(void)context;
	(void)target;
	if (!closed || grants[0].uncertain) return IpmEa01ControlDraining;
	return IpmEa01ControlStopped;
}

static bool allow_return(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	(void)context;
	(void)boundary;
#ifndef IPM_TEST_QUERY_RANGE
	if (samples != 2) return false;
#endif
	return !closed && grant->origin == 5 && grant->request.authority.id == 16 &&
	       grant->request.authority.generation == 1 && grant->value.version == 1;
}

static void configure_sample(ipm_ea01_scope_config_t *config, uint64_t epoch) {
	static ipm_ea01_record_t records[2];
	static uint8_t envelopes[2 * MailboxLimit];
	static ipm_query_disclosure_t rule = {
		.origin = 5, .version = 1, .authority = {16, 1}, .authorize = allow_return,
#ifdef IPM_TEST_QUERY_RANGE
		.target = {3, 1}, .first = 1, .units = 1, .budget = {1, 3}
#else
		.target = {5, 1}, .budget = {1, 1}
#endif
	};
	static ipm_query_t query = {grants, 2, 9, 3, read_sample, allow_sample, send_sample, NULL, resolve_sample};
#ifdef IPM_TEST_QUERY_RANGE
	static ipm_query_transport_t transport;
	transport = (ipm_query_transport_t){epoch, queue_sample, poll_sample};
	config->transport = &transport;
	query.deliver = NULL;
#else
	(void)epoch;
#endif

	config->records = records;
	config->count = 2;
	config->envelopes = envelopes;
	config->envelope_capacity = sizeof(envelopes);
	config->disclosure = &rule;
	config->query = &query;
	config->issue = NULL;
	config->controls.records[0].target = (ipm_ea01_ref_t){8, 1};
	config->controls.close = close_sample;
	config->controls.observe = observe_sample;
}
