/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#define _POSIX_C_SOURCE 200809L

#include "invariant.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { Rounds = 11, Steps = 100000, Selectors = 8, Targets = 8 };
static unsigned calls;

static bool valid_selection(ipm_observation_t *view, const ipm_fact_t *fact) {
	calls++;
	if (fact->kind == 2) return true;
	const ipm_fact_t *target = ipm_observe(view, fact->links[0]);
	return target != NULL && target->kind == 2 && target->state == 1;
}

static uint64_t now(void) {
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) exit(EXIT_FAILURE);
	return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static double measure(bool incremental) {
	ipm_certificates_t current = {0};
	ipm_fact_t facts[Selectors + Targets] = {0};
	for (unsigned i = 0; i < Selectors + Targets; i++) {
		facts[i].ref = (ipm_ea01_ref_t){i + 1, 1};
		facts[i].kind = i < Selectors ? 1 : 2;
		facts[i].state = 1;
		if (i < Selectors) facts[i].links[0] = (ipm_ea01_ref_t){Selectors + 1 + i, 1};
	}
	if (!ipm_certify(&current, facts, Selectors + Targets, valid_selection))
		exit(EXIT_FAILURE);

	/* 同じ候補列で毎回1件の参照先を切り替える。 */
	calls = 0;
	const uint64_t start = now();
	for (unsigned i = 0; i < Steps; i++) {
		facts[0].links[0].id = Selectors + 1 + (i + 1) % Targets;
		if (!incremental) current.rule = NULL;
		if (!ipm_certify(&current, facts, Selectors + Targets, valid_selection))
			exit(EXIT_FAILURE);
	}
	const uint64_t elapsed = now() - start;
	if (calls != Steps * (incremental ? 1u : Selectors + Targets)) exit(EXIT_FAILURE);
	return (double)elapsed / Steps;
}

int main(void) {
	measure(false);
	measure(true);
	puts("round,full_ns,incremental_ns");
	for (unsigned i = 0; i < Rounds; i++) {
		const bool first = i % 2 != 0;
		const double a = measure(first);
		const double b = measure(!first);
		printf("%u,%.2f,%.2f\n", i + 1, first ? b : a, first ? a : b);
	}
	return 0;
}
