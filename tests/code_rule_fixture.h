/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/code_source.h"

static bool test_code_rule(void) {
	static const uint8_t signed_rule[] = {
#include "test_rule.inc"
	};
	static uint8_t original[4096], candidate[4096];
	ipm_code_page_t target = {
		.guest_page = 0x10000, .domain = 1, .original = original, .candidate = candidate};

	if (call3(ReadCodeImage, 1, 0x10001, 0) != InvalidArgument ||
	    call3(ReadCodeImage, 1, 0x31000, 1) != InvalidArgument ||
	    !ipm_code_source(&target, original))
		return false;
	memcpy(candidate, original, sizeof(candidate));
	candidate[12] ^= 1;

	_Static_assert(sizeof(signed_rule) == 166, "unexpected rule size");
	memcpy(page, signed_rule, sizeof(signed_rule));
	page[101] ^= 1;
	if (call(VerifyCodeRule, sizeof(signed_rule), 0) != InvalidArgument) return false;
	switch (ipm_signed_code(&target, signed_rule, sizeof(signed_rule))) {
	case IpmCodeSignature: finish(51);
	case IpmCodeImage: finish(52);
	case IpmCodeProfile: finish(53);
	case IpmCodeValid: break;
	default: return false;
	}

	candidate[4095] ^= 1;
	if (ipm_signed_code(&target, signed_rule, sizeof(signed_rule)) != IpmCodeContent) return false;

	memset(page, 0, sizeof(page));
	static const char message[] = "IPM code rule checked\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
	return true;
}
