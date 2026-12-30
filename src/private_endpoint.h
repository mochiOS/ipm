/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PRIVATE_ENDPOINT_H
#define IPM_PRIVATE_ENDPOINT_H

#include "private_memory.h"
#include "protected.h"
#include "ipm_endian.h"
#include "platform.h"

enum {
	PrivateReview = 0x45410153, PrivateInspect, PrivateDecide,
	PrivatePublish = 0x45410157, PrivateRevoke, PrivateErased
};

static ipm_private_ledger_t private_ledger;
static ipm_private_memory_t private_memory;

static bool private_load(uint64_t epoch) {
	static const uint8_t bytes[] = {
#include "private_plan.inc"
	};
	return ipm_private_decode(&private_ledger, epoch, ipm_read_le64(page + 16), ipm_read_le64(page + 8),
				  bytes, sizeof(bytes));
}

/* Only a monitor wake-up after the vCPU stop, invalidation and wipe is a receipt. */
static bool private_erased(void) {
	ipm_private_revoke(&private_ledger);
	return ipm_private_retire(&private_ledger, true, true, true);
}

static void private_stop(void) {
	ipm_private_revoke(&private_ledger);
	(void)call(PrivateRevoke, 0, 0);
}

/* One wake-up from mBoot covers both decisions. The IPM never lends its page. */
static bool private_review(uint64_t epoch) {
	ipm_private_ledger_t *l = &private_ledger;
	if (call(PrivateInspect, 0, 0) || ipm_read_le64(page) != epoch ||
	    !ipm_private_memory_check(&private_memory, page + 80)) return false;
	if (l->state == PrivateEmpty && !private_load(epoch)) return false;
	const uint64_t ticket = ipm_read_le64(page + 24);
	const uint64_t operation = ipm_read_le64(page + 32);
	const uint64_t length = ipm_read_le64(page + 40);
	const uint64_t now = ipm_read_le64(page + 16);
	const ipm_private_route_t *route = &l->plan.route;
	if (route->boot != epoch || ipm_read_le64(page + 8) != l->plan.expires ||
	    ipm_compare_bytes(page + 48, route->image, 32) || length > sizeof(page) ||
	    operation > UINT32_MAX || call(PrivateInspect, 1, 0)) return false;
	const ipm_private_result_t result =
		ipm_private_accept(l, route, now, ticket, (uint32_t)operation, page, length);
	const uint64_t completed = call3(PrivateDecide, ticket, (uint64_t)result, l->plan.session);
	if (result != IpmPrivateOk) return completed == 0 && result != IpmPrivateRevoked;
	if (completed != 1 || call(PrivateInspect, 0, 0) || ipm_read_le64(page) != epoch ||
	    !ipm_private_memory_check(&private_memory, page + 80) ||
	    ipm_read_le64(page + 24) != ticket || ipm_read_le64(page + 32) != operation ||
	    ipm_read_le64(page + 40) != length || ipm_compare_bytes(page + 48, route->image, 32))
		return false;
	const uint64_t finished = ipm_read_le64(page + 16);
	return !call(PrivateInspect, 1, 0) && ipm_private_release(l, route, finished, ticket, page, length) &&
	       !call(PrivatePublish, ticket, 0) && ipm_private_published(l, ticket);
}

#endif
