/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/private_memory.h"
#include "protected.h"
#include "framework/test.h"

#include <string.h>

static const ipm_private_plan_t plan = {
	.route = {1, 2, 3, 4, 1, 5, 41, 42, {91}},
	.session = 73, .expires = 100, .output_budget = 4,
	.contract = {77}, .version = 1, .maximum = 58, .count = 2,
	.methods = {{1, 1, 0, 2}, {2, 2, 0, 1}}
};

static const uint8_t start[58] = {[20] = 34, [24] = 1, [26] = 77};
static const uint8_t opened[58] = {73};
static const uint8_t draw[26] = {73, [8] = 1, [16] = 1};
static const uint8_t card[26] = {73, [8] = 1, [16] = 1, [20] = 2, [24] = 1, 19};

static void begin(ipm_private_ledger_t *l) {
	Assert(ipm_private_start(l, &plan, 1));
	Assert(ipm_private_accept(l, &plan.route, 2, 1, 1, start, 58) == IpmPrivateOk);
	Assert(!ipm_private_start(l, &plan, 2));
	Assert(ipm_private_release(l, &plan.route, 3, 1, opened, 58));
	Assert(!ipm_private_release(l, &plan.route, 3, 1, opened, 58));
	Assert(ipm_private_published(l, 1));
}

static void binding(void) {
	ipm_private_ledger_t l = {0};
	Assert(ipm_private_start(&l, &plan, 1));
	for (size_t i = 0; i < 9; i++) {
		ipm_private_route_t route = plan.route;
		switch (i) {
		case 0: route.boot++; break;
		case 1: route.system_generation++; break;
		case 2: route.guest_generation++; break;
		case 3: route.monitor_generation++; break;
		case 4: route.system++; break;
		case 5: route.guest++; break;
		case 6: route.source_port++; break;
		case 7: route.destination_port++; break;
		case 8: route.image[31]++; break;
		}
		Assert(ipm_private_accept(&l, &route, 2, 1, 1, start, 58) == IpmPrivateDenied);
	}
	uint8_t bad[58];
	memcpy(bad, start, 58);
	bad[57]++;
	Assert(ipm_private_accept(&l, &plan.route, 2, 1, 1, bad, 58) == IpmPrivateIncompatible);
	Assert(l.next == 0);
}

static void quotas(void) {
	ipm_private_ledger_t l = {0};
	begin(&l);
	uint8_t call[26];
	memcpy(call, draw, 26);
	call[16] = 3;
	Assert(ipm_private_accept(&l, &plan.route, 4, 2, 2, call, 26) == IpmPrivateDenied);
	Assert(ipm_private_accept(&l, &plan.route, 4, 2, 2, draw, 26) == IpmPrivateOk);
	Assert(ipm_private_accept(&l, &plan.route, 4, 3, 2, draw, 26) == IpmPrivateBusy);
	Assert(ipm_private_release(&l, &plan.route, 5, 2, card, 26));
	Assert(ipm_private_published(&l, 2));
	Assert(!ipm_private_published(&l, 2));
	Assert(ipm_private_accept(&l, &plan.route, 6, 3, 2, draw, 26) == IpmPrivateDenied);
	call[16] = 1;
	call[8] = 2;
	Assert(ipm_private_accept(&l, &plan.route, 6, 3, 2, call, 26) == IpmPrivateLimit);
	Assert(l.next == 2 && l.plan.output_budget == 2);
	call[16] = 2;
	l.plan.output_budget = 0;
	Assert(ipm_private_accept(&l, &plan.route, 6, 3, 2, call, 25) == IpmPrivateLimit);
	call[16] = 0;
	Assert(ipm_private_accept(&l, &plan.route, 6, 3, 3, call, 24) == IpmPrivateOk);
	Assert(ipm_private_release(&l, &plan.route, 6, 3, call, 24));
	Assert(ipm_private_published(&l, 3));
	Assert(!ipm_private_live(&l, 7));
}

static void revoke(void) {
	for (int fault = 0; fault < 7; fault++) {
		ipm_private_ledger_t l = {0};
		begin(&l);
		Assert(ipm_private_accept(&l, &plan.route, 5, 2, 2, draw, 26) == IpmPrivateOk);
		if (fault == 0) ipm_private_revoke(&l);
		if (fault == 1) Assert(!ipm_private_live(&l, 100));
		if (fault == 2) Assert(!ipm_private_live(&l, 0));
		if (fault == 3) {
			Assert(ipm_private_release(&l, &plan.route, 6, 2, card, 26));
			ipm_private_revoke(&l);
		}
		ipm_private_route_t route = plan.route;
		if (fault == 4) route.monitor_generation++;
		Assert(!ipm_private_release(&l, &route, 6, fault == 5 ? 1 : 2, card, fault == 6 ? 25 : 26));
		Assert(!ipm_private_published(&l, 2));
		Assert(l.plan.methods[0].remaining == 0);
		Assert(!ipm_private_retire(&l, true, true, false));
		Assert(ipm_private_retire(&l, true, true, true));
		Assert(!ipm_private_start(&l, &plan, 7));
	}
}

static void ownership(void) {
	ipm_private_memory_t memory = {0};
	uint8_t ranges[72] = {0};
	for (size_t i = 0; i < 3; i++) {
		ranges[24 * i] = 1;
		ranges[24 * i + 11] = (uint8_t)(4 * (i + 1));
		ranges[24 * i + 19] = 2;
		ranges[24 * i + 18] = 128;
	}
	ranges[59] = 8;
	Assert(!ipm_private_memory_check(&memory, ranges));
	ranges[59] = 12;
	Assert(ipm_private_memory_check(&memory, ranges));
	Assert(ipm_private_memory_check(&memory, ranges));
	ranges[59] = 16;
	Assert(!ipm_private_memory_check(&memory, ranges));
}


int main(void) {
	RunTest(ownership);
	RunTest(binding);
	RunTest(quotas);
	RunTest(revoke);
	return ipm_test_end();
}
