/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#include "test.h"
#include <stdio.h>

static unsigned long failed_asserts = 0;
static unsigned long passed_tests = 0;
static unsigned long failed_tests = 0;

void ipm_test_fail(const int line, const char *file, const char *condition) {
	fprintf(stderr, Red "[Fail]" Reset " %s: %d\n", file, line);
	fprintf(stderr, "      Condition: %s\t\n", condition);
	failed_asserts++;
}

void ipm_test_run(const ipm_test_fn_t fn, const char *name) {
	const unsigned long before = failed_asserts;

	fn();

	if (before == failed_asserts) {
		passed_tests++;
		fprintf(stderr, Green "[Pass]" Reset " %s\n", name);
	} else {
		failed_tests++;
		fprintf(stderr, Red "[Fail]" Reset " %s\n", name);
	}
}

int ipm_test_end(void) {
	fprintf(stderr, Blue "Test results:\n" Reset);
	fprintf(stderr, "\tTotal: %lu\n", passed_tests + failed_tests);
	fprintf(stderr, "\tPass:  %lu\n", passed_tests);
	fprintf(stderr, "\tFail:  %lu\n", failed_tests);

	return failed_asserts != 0 ? 1 : 0;
}
