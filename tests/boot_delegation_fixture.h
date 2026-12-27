/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_DELEGATION_FIXTURE_H
#define IPM_BOOT_DELEGATION_FIXTURE_H

#include "../src/boot_delegation.h"

static bool bind_document(struct delegated_document *doc, const ipm_boot_rules_t *program,
			  const ipm_certificates_t *registry, const volatile ipm_clock_page_t *clock,
			  uint64_t boot_epoch) {
	static const uint8_t add[] = "::ipm::Ops::add";
	return ipm_bind_delegated_effect(doc, program, registry, clock, boot_epoch,
					 (ipm_cbor_span_t){add, sizeof(add) - 1}, logical_bit(32));
}

#endif
