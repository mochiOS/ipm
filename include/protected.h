/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROTECTED_H
#define IPM_PROTECTED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { IpmPrivateMethods = 32, IpmPrivateSystemPort = 41, IpmPrivateGuestPort = 42 };

typedef enum {
	IpmPrivateOk, IpmPrivateDenied, IpmPrivateRevoked, IpmPrivateInvalid,
	IpmPrivateLimit, IpmPrivateIncompatible, IpmPrivateUnavailable, IpmPrivateBusy
} ipm_private_result_t;

/* Populated from the monitor's authenticated control path, never from a PID. */
typedef struct {
	uint64_t boot, system_generation, guest_generation, monitor_generation;
	uint32_t system, guest, source_port, destination_port;
	uint8_t image[32];
} ipm_private_route_t;

typedef struct {
	uint32_t number, remaining;
	uint16_t input, output;
} ipm_private_method_t;

typedef struct {
	ipm_private_route_t route;
	uint64_t session, expires, input_budget, output_budget;
	uint8_t contract[32];
	uint16_t version, maximum, count;
	ipm_private_method_t methods[IpmPrivateMethods];
} ipm_private_plan_t;

typedef struct {
	ipm_private_plan_t plan;
	uint64_t last_tick, ticket, next;
	uint32_t method, operation;
	uint16_t output, frame_size;
	enum { PrivateEmpty, PrivateReady, PrivateRunning, PrivateAccepted,
	       PrivatePublishing, PrivateClosing, PrivateBlocked, PrivateRetired } state;
} ipm_private_ledger_t;

bool ipm_private_decode(ipm_private_ledger_t *, uint64_t epoch, uint64_t now, uint64_t expires,
			const uint8_t *bytes, size_t size);
bool ipm_private_start(ipm_private_ledger_t *, const ipm_private_plan_t *, uint64_t now);
bool ipm_private_live(ipm_private_ledger_t *, uint64_t now);
ipm_private_result_t ipm_private_accept(ipm_private_ledger_t *, const ipm_private_route_t *,
	uint64_t now, uint64_t ticket, uint32_t operation, const uint8_t *snapshot, size_t size);
bool ipm_private_release(ipm_private_ledger_t *, const ipm_private_route_t *,
	uint64_t now, uint64_t ticket, const uint8_t *reply, size_t size);
bool ipm_private_published(ipm_private_ledger_t *, uint64_t ticket);
void ipm_private_revoke(ipm_private_ledger_t *);
bool ipm_private_retire(ipm_private_ledger_t *, bool blocked, bool stopped, bool erased);

#endif
