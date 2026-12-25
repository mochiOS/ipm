/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#define _GNU_SOURCE
#include "../src/boot_query.h"
#include "../src/frame_access.h"
#include "framework/test.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>

enum { Trials = 128, ClosingTrials = 64 };

struct competition {
	pthread_barrier_t barrier;
	const ipm_boot_rules_t *rules;
	ipm_effect_store_t store;
	ipm_policy_result_t prepared, committed;
	ipm_frame_table_t frames;
	bool reserved;
	int cpu;
};

static ipm_policy_result_t prepare(struct competition *run, ipm_effect_candidate_t *candidate,
				    uint64_t id, uint8_t value) {
	static const uint8_t name[] = "::ipm::Ops::add";
	uint8_t args[] = {0x82, 0, value};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)}};

	return ipm_boot_prepare_effect(run->rules, &run->store, &request, logical_bit(id), candidate);
}

/* 末尾の1バイトだけが別名からの書込みと重なる。 */
static uint8_t ram[4096] __attribute__((aligned(4096)));
static const ipm_memory_backing_t resources[] = {
	{{17, 1}, (uintptr_t)ram, sizeof(ram)}, {{18, 1}, (uintptr_t)(ram + 4095), 3}};
static const ipm_memory_object_t window = {
	{2, 1}, 1, IpmMemoryRegion, IpmActive, {.region = {{{17, 1}, 0, 4096}, {1, 1}, true}}};

static bool reserve_write(struct competition *run, unsigned i) {
	const ipm_memory_policy_t policy = {.backings = resources, .backing_count = 2};
	const ipm_frame_plan_t write = {
		{4, 1}, 1, i & 2 ? IpmDmaWrite : IpmMediatedWrite, {{18, 1}, i % 2, 2}};
	ipm_frame_ticket_t ticket;
	return ipm_frame_reserve(&run->frames, &policy, &write, 1, &ticket);
}

static void *compete(void *argument) {
	struct competition *run = argument;
	run->cpu = sched_getcpu();
	for (unsigned i = 0; i < Trials; i++) {
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		run->prepared = prepare(run, &candidate, i % 2 ? 32 : 33, 8);
		pthread_barrier_wait(&run->barrier);
		run->committed = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);
	}

	for (unsigned i = 0; i < ClosingTrials; i++) {
		pthread_barrier_wait(&run->barrier);
		ipm_boot_close_effect(&run->store);
		pthread_barrier_wait(&run->barrier);
	}
	for (unsigned i = 0; i < Trials; i++) {
		pthread_barrier_wait(&run->barrier);
		run->reserved = reserve_write(run, i);
		pthread_barrier_wait(&run->barrier);
	}
	return NULL;
}

/* 競合で破棄した側は最新の集合で再評価し、直列に追加した結果と照合する。 */
static void verify(struct competition *run, unsigned i, ipm_policy_result_t local) {
	ipm_effect_store_t *store = &run->store;
	Assert(run->prepared == IpmPolicyPass);
	Assert((local == IpmPolicyPass) != (run->committed == IpmPolicyPass));
	Assert(store->version == 1 && store->current.count == 2);
	const bool won = local == IpmPolicyPass;
	Assert(store->current.facts[1].state == (won ? 7u : 8u));

	ipm_effect_candidate_t fresh;
	const uint64_t id = won && !(i % 2) ? 33 : 32;
	const ipm_policy_result_t result = prepare(run, &fresh, id, won ? 8 : 7);
	if (i % 2) {
		Assert(result != IpmPolicyPass && store->version == 1);
		return;
	}

	Assert(result == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(store, &fresh) == IpmPolicyPass);
	Assert(store->version == 2 && store->current.count == 3);
	Assert(store->current.facts[1].ref.id == 32 && store->current.facts[1].state == 7);
	Assert(store->current.facts[2].ref.id == 33 && store->current.facts[2].state == 8);
}

static void run_trials(struct competition *run, const ipm_certificates_t *initial) {
	for (unsigned i = 0; i < Trials; i++) {
		run->store = (ipm_effect_store_t){.current = *initial};
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		Assert(prepare(run, &candidate, 32, 7) == IpmPolicyPass);
		pthread_barrier_wait(&run->barrier);
		const ipm_policy_result_t local = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);
		verify(run, i, local);
	}
}

/* 停止を先に受理した場合だけ確定を拒否する。停止後は照会による確認を許す。 */
static void race_close(struct competition *run, const ipm_certificates_t *initial) {
	for (unsigned i = 0; i < ClosingTrials; i++) {
		run->store = (ipm_effect_store_t){.current = *initial};
		ipm_effect_candidate_t candidate;
		Assert(prepare(run, &candidate, 32, 7) == IpmPolicyPass);
		pthread_barrier_wait(&run->barrier);
		const ipm_policy_result_t result = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);

		ipm_effect_store_t snapshot = {0};
		Assert(ipm_boot_effect_stopped(&run->store));
		Assert(ipm_boot_snapshot(&run->store, &snapshot));
		Assert(result == IpmPolicyPass || result == IpmPolicyReject);
		Assert(snapshot.version == (result == IpmPolicyPass ? 1u : 0u));
		Assert(snapshot.current.count == initial->count + snapshot.version);
		Assert(prepare(run, &candidate, 33, 8) == IpmPolicyReject);
	}
}

static void race_frames(struct competition *run) {
	for (unsigned i = 0; i < Trials; i++) {
		ipm_memory_policy_t policy = {.backings = resources, .backing_count = 2};
		run->frames = (ipm_frame_table_t){0};
		pthread_barrier_wait(&run->barrier);
		bool bound = ipm_frame_bind(&run->frames, &policy, &window, ram, sizeof(ram));
		pthread_barrier_wait(&run->barrier);
		Assert(bound || run->reserved);

		/* 短い競合で確定できなかった側だけを最新の表で再試行する。 */
		if (!bound) bound = ipm_frame_bind(&run->frames, &policy, &window, ram, sizeof(ram));
		if (!run->reserved) run->reserved = reserve_write(run, i);
		Assert((bound && run->reserved) == (i % 2 != 0));
		Assert(run->frames.sequence == 1 + i % 2);
	}
}

void check_parallel_effects(const ipm_boot_rules_t *rules, const ipm_certificates_t *initial) {
	struct competition run = {.rules = rules};
	cpu_set_t original, left, right;
	Assert(!sched_getaffinity(0, sizeof(original), &original));
	CPU_ZERO(&left);
	CPU_ZERO(&right);
	for (size_t i = 0; i < CPU_SETSIZE; i++) {
		if (!CPU_ISSET(i, &original)) continue;
		CPU_SET(i, CPU_COUNT(&left) ? &right : &left);
		if (CPU_COUNT(&right)) break;
	}
	if (!CPU_COUNT(&right)) right = left;

	pthread_attr_t attr;
	pthread_t worker;
	Assert(!pthread_attr_init(&attr));
	Assert(!pthread_attr_setaffinity_np(&attr, sizeof(right), &right));
	Assert(!pthread_barrier_init(&run.barrier, NULL, 2));
	Assert(!sched_setaffinity(0, sizeof(left), &left));
	const int started = pthread_create(&worker, &attr, compete, &run);
	Assert(!started);
	if (!started) {
		run_trials(&run, initial);
		race_close(&run, initial);
		race_frames(&run);
		Assert(!pthread_join(worker, NULL));
		Assert(CPU_COUNT(&original) == 1 || sched_getcpu() != run.cpu);
		printf("Effect commits: %u updates, %u stops, %u frame races, CPUs %d and %d\n",
		       Trials, ClosingTrials, Trials, sched_getcpu(), run.cpu);
	}
	Assert(!sched_setaffinity(0, sizeof(original), &original));
	Assert(!pthread_barrier_destroy(&run.barrier));
	Assert(!pthread_attr_destroy(&attr));
}
