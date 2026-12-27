/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#define _POSIX_C_SOURCE 200809L

#include "../src/boot_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { Rounds = 11, Steps = 200000, Edges = IpmInvariantCapacity - 2 };

struct sample {
	const char *name;
	uint8_t action;
	uint64_t source, target, position;
};

static const struct sample cases[] = {
	{"first", BootEdgeAt, 0, 0, 0},
	{"last", BootEdgeAt, 0, 0, Edges - 1},
	{"count", BootEdgeCount, 0, 0, 0},
	{"source_first", BootEdgeAt, 1, 0, 0},
	{"source_last", BootEdgeAt, 1, 0, Edges - 1},
	{"source_count", BootEdgeCount, 1, 0, 0},
	{"target_first", BootEdgeAt, 0, 2, 0},
	{"target_last", BootEdgeAt, 0, 2, Edges - 1},
	{"target_count", BootEdgeCount, 0, 2, 0},
	{"filtered_first", BootEdgeAt, 1, 2, 0},
	{"filtered_last", BootEdgeAt, 1, 2, Edges - 1},
	{"filtered_count", BootEdgeCount, 1, 2, 0},
};

static uint64_t now(void) {
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) exit(EXIT_FAILURE);
	return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

/* 入力の準備と呼出しを毎回含める。返却した位置と属性、集合全体の依存も照合する。 */
static double measure(const ipm_certificates_t *state, const struct sample *sample) {
	const ipm_instruction_t ins = {
		.arg = sample->action, .source = IpmEdge, .operand.endpoints = {IpmLogical, IpmLogical}};
	const bool at = ins.arg == BootEdgeAt;
	const uint64_t expected = at ? 3 + sample->position : Edges;
	const uint64_t begin = now();
	for (unsigned i = 0; i < Steps; i++) {
		ipm_observation_t view = {.candidate = state, .remaining = InitialFuel};
		uint64_t stack[5] = {0, sample->source, sample->target, sample->position};
		size_t depth = at ? 4 : 3;
		if (!ipm_boot_edge(&ins, &view, stack, &depth) || view.fault ||
		    view.reads != (1u << IpmInvariantCapacity) - 1 || depth != (at ? 5u : 2u) ||
		    stack[0] != IpmLookupOk || stack[1] != expected) exit(EXIT_FAILURE);
		if (at && (stack[2] != 1 || stack[3] != 2 || stack[4] != sample->position))
			exit(EXIT_FAILURE);
	}
	return (double)(now() - begin) / Steps;
}

int main(void) {
	ipm_certificates_t state = {.count = IpmInvariantCapacity, .facts = {
		{.ref = {32, 1}, .kind = IpmLogical}, {.ref = {95, 1}, .kind = IpmLogical}}};
	for (size_t i = 0; i < Edges; i++) {
		state.facts[i + 2] = (ipm_fact_t){
			.ref = {EdgeFirst + i, 1}, .kind = IpmEdge, .state = i, .links = {{32, 1}, {95, 1}}};
	}

	const size_t count = sizeof(cases) / sizeof(cases[0]);
	puts("round,case,steps,ns_per_call");
	for (unsigned round = 0; round <= Rounds; round++) {
		for (size_t i = 0; i < count; i++) {
			const struct sample *sample = &cases[(round + i) % count];
			const double ns = measure(&state, sample);
			if (round) printf("%u,%s,%u,%.3f\n", round, sample->name, Steps, ns);
		}
	}
	return 0;
}
