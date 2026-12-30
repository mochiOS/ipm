/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "protected.h"
#include "byte_range.h"
#include "ipm_endian.h"

enum { Open = 1, Call, Close, Header = 24, Contract = 34, InitFailed = 8 };

static bool zero(const uint8_t *data, size_t length) {
	for (size_t i = 0; i < length; i++) if (data[i]) return false;
	return true;
}

static bool same(const ipm_private_route_t *a, const ipm_private_route_t *b) {
	return b && a->boot == b->boot && a->system_generation == b->system_generation &&
	       a->guest_generation == b->guest_generation && a->monitor_generation == b->monitor_generation &&
	       a->system == b->system && a->guest == b->guest && a->source_port == b->source_port &&
	       a->destination_port == b->destination_port && !ipm_compare_bytes(a->image, b->image, 32);
}

/* One measured plan per boot. A retired ledger cannot mint another session. */
bool ipm_private_start(ipm_private_ledger_t *l, const ipm_private_plan_t *p, uint64_t now) {
	if (!l || l->state != PrivateEmpty || !p || !now || now >= p->expires || !p->session ||
	    !p->version || !p->count || p->count > IpmPrivateMethods || p->maximum < Header + Contract ||
	    p->maximum > 4096 || zero(p->contract, 32)) return false;
	const ipm_private_route_t *r = &p->route;
	if (!r->boot || !r->system_generation || !r->guest_generation || !r->monitor_generation ||
	    r->system != 1 || r->guest != 5 || r->source_port != IpmPrivateSystemPort ||
	    r->destination_port != IpmPrivateGuestPort || zero(r->image, 32)) return false;
	for (size_t i = 0; i < p->count; i++) {
		const ipm_private_method_t *m = &p->methods[i];
		if (!m->number || !m->remaining || m->input + Header > p->maximum ||
		    m->output + Header > p->maximum || (i && p->methods[i-1].number >= m->number)) return false;
	}
	l->plan = *p;
	l->last_tick = now;
	l->state = PrivateReady;
	return true;
}

void ipm_private_revoke(ipm_private_ledger_t *l) {
	if (l && l->state != PrivateRetired) l->state = PrivateBlocked;
}

bool ipm_private_live(ipm_private_ledger_t *l, uint64_t now) {
	if (!l || l->state == PrivateEmpty || l->state >= PrivateBlocked) return false;
	if (now < l->last_tick || now >= l->plan.expires) {
		ipm_private_revoke(l);
		return false;
	}
	l->last_tick = now;
	return true;
}

static size_t width(unsigned operation, size_t input, size_t output) {
	if (operation == Open) return Header + Contract;
	return Header + (input > output ? input : output);
}

/* The monitor pins exactly one immutable snapshot to each increasing ticket. */
ipm_private_result_t ipm_private_accept(ipm_private_ledger_t *l, const ipm_private_route_t *route,
	uint64_t now, uint64_t ticket, uint32_t op, const uint8_t *data, size_t size) {
	if (!ipm_private_live(l, now)) return IpmPrivateRevoked;
	ipm_private_plan_t *p = &l->plan;
	if (!same(&p->route, route) || !ticket || ticket <= l->ticket) return IpmPrivateDenied;
	if (l->state != PrivateReady && l->state != PrivateRunning) return IpmPrivateBusy;
	if (!data || size < Header || size > p->maximum || ipm_read_le16(data + 22)) return IpmPrivateInvalid;
	const uint64_t session = ipm_read_le64(data);
	const uint32_t method = ipm_read_le32(data + 16);
	const uint16_t input = ipm_read_le16(data + 20);
	if (input > size - Header || !zero(data + Header + input, size - Header - input)) return IpmPrivateInvalid;
	if (ipm_read_le64(data + 8) != l->next || l->next == UINT64_MAX) return IpmPrivateDenied;
	ipm_private_method_t *rule = NULL;
	if (op == Open) {
		if (session || method || l->state != PrivateReady) return IpmPrivateDenied;
		if (input != Contract || ipm_read_le16(data + Header) != p->version ||
		    ipm_compare_bytes(data + Header + 2, p->contract, 32)) return IpmPrivateIncompatible;
	} else {
		if (l->state != PrivateRunning || session != p->session) return IpmPrivateDenied;
		if (op == Call) {
			for (size_t i = 0; i < p->count; i++)
				if (p->methods[i].number == method) rule = &p->methods[i];
			if (!rule) return IpmPrivateDenied;
			if (input != rule->input) return IpmPrivateInvalid;
		} else if (op != Close || method || input) return IpmPrivateInvalid;
	}
	const uint16_t output = rule ? rule->output : 0;
	if (size != width(op, input, output)) return IpmPrivateInvalid;
	if (rule) {
		if (!rule->remaining || input > p->input_budget || output > p->output_budget) return IpmPrivateLimit;
		rule->remaining--;
		p->input_budget -= input;
		p->output_budget -= output;
	}
	l->ticket = ticket;
	l->operation = op;
	l->method = method;
	l->output = output;
	l->frame_size = (uint16_t)size;
	l->next++;
	l->state = PrivateAccepted;
	return IpmPrivateOk;
}

bool ipm_private_release(ipm_private_ledger_t *l, const ipm_private_route_t *route,
	uint64_t now, uint64_t ticket, const uint8_t *reply, size_t size) {
	if (!ipm_private_live(l, now) || l->state != PrivateAccepted) return false;
	const bool open = l->operation == Open;
	if (!same(&l->plan.route, route) || ticket != l->ticket || !reply || size != l->frame_size ||
	    ipm_read_le64(reply + 8) != l->next - 1 || ipm_read_le32(reply + 16) != l->method ||
	    ipm_read_le16(reply + 20) != l->output || !zero(reply + Header + l->output, size - Header - l->output))
		goto blocked;
	const uint16_t result = ipm_read_le16(reply + 22);
	const bool failed = open && result == InitFailed;
	if ((result && !failed) || ipm_read_le64(reply) != (failed ? 0 : l->plan.session)) goto blocked;
	l->state = failed || l->operation == Close ? PrivateClosing : PrivatePublishing;
	return true;
blocked:
	ipm_private_revoke(l);
	return false;
}

bool ipm_private_published(ipm_private_ledger_t *l, uint64_t ticket) {
	if (!l || l->ticket != ticket || (l->state != PrivatePublishing && l->state != PrivateClosing)) return false;
	l->state = l->state == PrivateClosing ? PrivateBlocked : PrivateRunning;
	return true;
}

bool ipm_private_retire(ipm_private_ledger_t *l, bool blocked, bool stopped, bool erased) {
	if (!l || l->state != PrivateBlocked || !blocked || !stopped || !erased) return false;
	l->state = PrivateRetired;
	return true;
}

bool ipm_private_decode(ipm_private_ledger_t *ledger, uint64_t epoch, uint64_t now, uint64_t expires,
			const uint8_t *bytes, size_t size) {
	enum { PrivatePlanHeader = 88 };
	if (!bytes || size > PrivatePlanHeader + 12 * IpmPrivateMethods) return false;
	if (!epoch || size < PrivatePlanHeader || ipm_read_le32(bytes + 68) != 1) return false;
	ipm_private_plan_t plan = {
		.route = {epoch, 1, 1, 1, 1, 5, IpmPrivateSystemPort, IpmPrivateGuestPort, {0}},
		.session = (epoch >> 1) | 1, .expires = expires,
		.version = ipm_read_le16(bytes + 64), .maximum = ipm_read_le16(bytes + 66),
		.input_budget = ipm_read_le64(bytes + 72), .output_budget = ipm_read_le64(bytes + 80),
		.count = (uint16_t)((size - PrivatePlanHeader) / 12)
	};
	if (plan.count > IpmPrivateMethods || size != PrivatePlanHeader + 12u * plan.count)
		return false;
	ipm_copy_bytes(plan.route.image, bytes, 32);
	ipm_copy_bytes(plan.contract, bytes + 32, 32);
	for (size_t i = 0; i < plan.count; i++) {
		const uint8_t *m = bytes + PrivatePlanHeader + 12 * i;
		plan.methods[i] = (ipm_private_method_t){
			ipm_read_le32(m), ipm_read_le32(m + 4), ipm_read_le16(m + 8), ipm_read_le16(m + 10)};
	}
	return ipm_private_start(ledger, &plan, now);
}
