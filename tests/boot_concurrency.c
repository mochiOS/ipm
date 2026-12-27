/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#define _GNU_SOURCE
#include "../src/boot_query.h"
#include "../src/ea01_ref.h"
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
	ipm_frame_ticket_t write;
	ipm_frame_stop_t previous;
	bool reserved, released, lifetime;
	int cpu;
};

static ipm_policy_result_t prepare_add(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
					ipm_effect_candidate_t *candidate, uint64_t id, uint8_t value) {
	static const uint8_t name[] = "::ipm::Ops::add";
	uint8_t args[] = {0x82, 0, value};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)}};

	return ipm_boot_prepare_effect(rules, store, &request, logical_bit(id), candidate);
}

static ipm_policy_result_t prepare(struct competition *run, ipm_effect_candidate_t *candidate,
				    uint64_t id, uint8_t value) {
	return prepare_add(run->rules, &run->store, candidate, id, value);
}

/* 末尾の1バイトだけが別名からの書込みと重なる。 */
static uint8_t ram[3 * 4096] __attribute__((aligned(4096)));
static const ipm_memory_backing_t resources[] = {
	{{17, 1}, (uintptr_t)ram, sizeof(ram)}, {{18, 1}, (uintptr_t)(ram + 4095), 3}};
static const ipm_memory_object_t window = {
	{2, 1}, 1, IpmMemoryRegion, IpmActive, {.region = {{{17, 1}, 0, 4096}, {1, 1}, true}}};

static bool reserve_writer(ipm_frame_table_t *frames, unsigned i, uint64_t epoch, ipm_frame_ticket_t *ticket) {
	const ipm_memory_policy_t policy = {.backings = resources, .backing_count = 2};
	const ipm_frame_plan_t write = {
		{4, 1}, epoch, i & 2 ? IpmDmaWrite : IpmMediatedWrite, {{18, 1}, i % 2, 2}};
	return ipm_frame_reserve(frames, &policy, &write, 1, ticket);
}

static bool reserve_alias(ipm_frame_table_t *frames, unsigned i, ipm_frame_ticket_t *ticket) {
	return reserve_writer(frames, i, 1, ticket);
}

static ipm_policy_result_t prepare_lifetime(struct competition *run, ipm_effect_candidate_t *candidate,
					    bool release) {
	static const uint8_t hold[] = "::ipm::Ops::use", drop[] = "::ipm::Ops::zap";
	const uint8_t args[] = {0x82, 0, 0};
	const ipm_ea01_submit_t request = {
		.operation = {release ? drop : hold, sizeof(hold) - 1}, .version = 1,
		.arguments = {args, sizeof(args)}};
	const uint64_t targets = logical_bit(32) | logical_bit(release ? 33 : 34);
	return ipm_boot_prepare_effect(run->rules, &run->store, &request, targets, candidate);
}

static ipm_policy_result_t prepare_private(struct competition *run, ipm_effect_candidate_t *candidate) {
	static const uint8_t name[] = "::ipm::Ops::set";
	const uint8_t args[] = {0x82, 0, 15};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)}};

	return ipm_boot_prepare_effect(run->rules, &run->store, &request, logical_bit(32), candidate);
}

static void replace_public_version(struct competition *run) {
	for (unsigned i = 0; i < Trials; i++) {
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		run->prepared = prepare_private(run, &candidate);
		pthread_barrier_wait(&run->barrier);
		run->committed = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);
	}
}

static void *compete(void *argument) {
	struct competition *run = argument;
	run->cpu = sched_getcpu();
	for (unsigned i = 0; i < Trials; i++) {
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		run->prepared = run->lifetime ? prepare_lifetime(run, &candidate, i % 2 != 0)
					      : prepare(run, &candidate, i % 2 ? 32 : 33, 8);
		pthread_barrier_wait(&run->barrier);
		run->committed = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);
	}
	if (run->lifetime) return NULL;

	for (unsigned i = 0; i < Trials; i++) {
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		run->prepared = prepare(run, &candidate, 32, 8);
		pthread_barrier_wait(&run->barrier);
		run->committed = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);
	}

	replace_public_version(run);
	for (unsigned i = 0; i < 2 * ClosingTrials; i++) {
		pthread_barrier_wait(&run->barrier);
		ipm_boot_close_effect(&run->store);
		pthread_barrier_wait(&run->barrier);
	}
	for (unsigned i = 0; i < 2 * Trials; i++) {
		pthread_barrier_wait(&run->barrier);
		run->reserved = reserve_alias(&run->frames, i % Trials, &run->write);
		pthread_barrier_wait(&run->barrier);
	}
	for (unsigned i = 0; i < Trials; i++) {
		pthread_barrier_wait(&run->barrier);
		run->released = ipm_frame_release(&run->frames, &run->previous);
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
	Assert(ipm_boot_query_current(store, 1));
	Assert(ipm_boot_commit_effect(store, &fresh) == IpmPolicyPass);
	Assert(!ipm_boot_query_current(store, 1));
	Assert(ipm_boot_query_current(store, 2));
	Assert(store->version == 2 && store->current.count == 3);
	Assert(store->current.facts[1].ref.id == 32 && store->current.facts[1].state == 7);
	Assert(store->current.facts[2].ref.id == 33 && store->current.facts[2].state == 8);
}

static void verify_lifetime(struct competition *run, bool release, ipm_policy_result_t local) {
	const ipm_effect_store_t *store = &run->store;
	Assert(run->prepared == IpmPolicyPass);
	Assert((local == IpmPolicyPass) != (run->committed == IpmPolicyPass));
	const bool retired = (local == IpmPolicyPass) == release;
	Assert(store->version == 1 && store->current.count == (retired ? 1u : 4u));
	Assert(store->retired == (retired ? logical_bit(32) | logical_bit(33) : 0));
	if (retired) return;

	Assert(store->current.facts[1].ref.id == 32);
	Assert(store->current.facts[2].ref.id == 33 && store->current.facts[2].links[0].id == 32);
	Assert(store->current.facts[3].ref.id == 34 && store->current.facts[3].links[0].id == 32);
}

static void run_trials(struct competition *run, const ipm_certificates_t *initial) {
	for (unsigned i = 0; i < Trials; i++) {
		run->store = (ipm_effect_store_t){.current = *initial};
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		const ipm_policy_result_t result = run->lifetime ? prepare_lifetime(run, &candidate, i % 2 == 0)
								: prepare(run, &candidate, 32, 7);
		Assert(result == IpmPolicyPass);
		pthread_barrier_wait(&run->barrier);
		const ipm_policy_result_t local = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);
		if (run->lifetime) verify_lifetime(run, i % 2 == 0, local);
		else verify(run, i, local);
	}
}

static void serial_add(const ipm_boot_rules_t *rules, ipm_effect_store_t *store, uint8_t value) {
	ipm_effect_candidate_t candidate;
	Assert(prepare_add(rules, store, &candidate, 32, value) == IpmPolicyPass);
	Assert(ipm_boot_commit_effect(store, &candidate) == IpmPolicyPass);
}

static void compare_store(const ipm_effect_store_t *store, const ipm_effect_store_t *serial) {
	Assert(store->version == serial->version && store->issued == serial->issued);
	Assert(store->retired == serial->retired && store->access == serial->access);
	Assert(ipm_same_projection(&store->current, &serial->current));
}

/* 同じ番号が両方で未登録でも、別の表の候補を取り違えず独立に確定する。 */
static void race_independent(struct competition *run, const ipm_certificates_t *initial) {
	const ipm_effect_store_t start = {.current = *initial, .version = 1};
	ipm_effect_store_t left = start, right = start;
	serial_add(run->rules, &left, 7);
	serial_add(run->rules, &right, 8);

	for (unsigned i = 0; i < Trials; i++) {
		run->store = start;
		ipm_effect_store_t local = start;
		ipm_effect_candidate_t candidate;
		pthread_barrier_wait(&run->barrier);
		Assert(prepare_add(run->rules, &local, &candidate, 32, 7) == IpmPolicyPass);
		Assert(ipm_boot_commit_effect(&run->store, &candidate) == IpmPolicyInvalid);
		pthread_barrier_wait(&run->barrier);
		Assert(ipm_boot_commit_effect(&local, &candidate) == IpmPolicyPass);
		pthread_barrier_wait(&run->barrier);

		Assert(run->prepared == IpmPolicyPass && run->committed == IpmPolicyPass);
		compare_store(&local, &left);
		compare_store(&run->store, &right);
	}
}

static void check_query_version(const ipm_boot_rules_t *rules, const ipm_effect_store_t *snapshot) {
	static const uint8_t name[] = "::ipm::Ops::get";
	const uint8_t args[] = {0x82, 0, 0};
	const ipm_ea01_submit_t request = {
		.operation = {name, sizeof(name) - 1}, .version = 1, .arguments = {args, sizeof(args)}};

	ipm_query_value_t value = {0};
	const ipm_ea01_reason_t result = ipm_boot_query_read(rules, &snapshot->current, &request, &value);
	const bool visible = snapshot->version == 1;
	Assert(ipm_boot_query_permits(rules, &snapshot->current, &request) == visible);
	if (visible) {
		Assert(result == IpmEa01ReasonNone && value.size == 1 && value.bytes[0] == 7);
		return;
	}
	Assert(snapshot->version == 2 && snapshot->current.facts[1].state == 15);
	Assert(result == IpmEa01ReasonDenied && !value.size && !value.budget.deliveries);
}

/* 更新の前後を固定し、その間に別 CPU の確定と同時に取得した版も照合する。 */
static void race_query(struct competition *run, const ipm_certificates_t *initial) {
	for (unsigned i = 0; i < Trials; i++) {
		run->store = (ipm_effect_store_t){.current = *initial};
		ipm_effect_candidate_t add;
		Assert(prepare(run, &add, 32, 7) == IpmPolicyPass);
		Assert(ipm_boot_commit_effect(&run->store, &add) == IpmPolicyPass);

		ipm_effect_store_t before = {0}, concurrent = {0}, after = {0};
		pthread_barrier_wait(&run->barrier);
		Assert(ipm_boot_snapshot(&run->store, &before) && before.version == 1);
		pthread_barrier_wait(&run->barrier);
		const bool captured = ipm_boot_snapshot(&run->store, &concurrent);
		pthread_barrier_wait(&run->barrier);

		Assert(run->prepared == IpmPolicyPass);
		/* 読取り中に試行上限に達した場合、確定していないことを確認して再評価する。 */
		if (run->committed == IpmPolicyLimit) {
			Assert(run->store.version == 1 && run->store.current.facts[1].state == 7);
			ipm_effect_candidate_t retry;
			Assert(prepare_private(run, &retry) == IpmPolicyPass);
			run->committed = ipm_boot_commit_effect(&run->store, &retry);
		}
		Assert(run->committed == IpmPolicyPass);
		Assert(ipm_boot_snapshot(&run->store, &after) && after.version == 2);
		Assert(!ipm_boot_query_current(&run->store, before.version));
		check_query_version(run->rules, &before);
		if (captured) check_query_version(run->rules, &concurrent);
		check_query_version(run->rules, &after);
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

/* 状態の最終版と停止通番の枯渇を競合させる。停止が後でも旧候補は再利用できない。 */
static void race_last_version(struct competition *run, const ipm_certificates_t *initial) {
	for (unsigned i = 0; i < ClosingTrials; i++) {
		run->store = (ipm_effect_store_t){.current = *initial, .version = UINT64_MAX - 1,
						  .access = (uint64_t)(UINT32_MAX - 1) << 32};
		ipm_effect_candidate_t candidate, pending;
		Assert(prepare(run, &candidate, 32, 7) == IpmPolicyPass);
		Assert(prepare(run, &pending, 33, 8) == IpmPolicyPass);
		pthread_barrier_wait(&run->barrier);
		const ipm_policy_result_t result = ipm_boot_commit_effect(&run->store, &candidate);
		pthread_barrier_wait(&run->barrier);

		const bool published = result == IpmPolicyPass;
		Assert(published || result == IpmPolicyReject);
		Assert(run->store.version == (published ? UINT64_MAX : UINT64_MAX - 1));
		Assert(run->store.current.count == initial->count + published);
		Assert(ipm_boot_effect_stopped(&run->store));
		Assert(!ipm_boot_query_current(&run->store, run->store.version));
		Assert(ipm_boot_commit_effect(&run->store, &pending) == IpmPolicyReject);
		const uint64_t closed = run->store.access;
		ipm_boot_close_effect(&run->store);
		Assert(run->store.access == closed && (closed >> 32) == UINT32_MAX);
	}
}

static void race_frames(struct competition *run) {
	for (unsigned i = 0; i < Trials; i++) {
		ipm_memory_policy_t policy = {.backings = resources, .backing_count = 2};
		run->frames = (ipm_frame_table_t){0};
		pthread_barrier_wait(&run->barrier);
		bool bound = ipm_frame_bind(&run->frames, &policy, &window, ram, 4096);
		pthread_barrier_wait(&run->barrier);
		Assert(bound || run->reserved);

		/* 短い競合で確定できなかった側だけを最新の表で再試行する。 */
		if (!bound) bound = ipm_frame_bind(&run->frames, &policy, &window, ram, 4096);
		if (!run->reserved) run->reserved = reserve_alias(&run->frames, i, &run->write);
		Assert((bound && run->reserved) == (i % 2 != 0));
		Assert(run->frames.sequence == 1 + i % 2);
	}
}

/* 2件目だけが別名の書込みと競合し得る。先頭だけの予約は認めない。 */
static bool reserve_code(ipm_frame_table_t *frames, ipm_frame_ticket_t tickets[2]) {
	const ipm_memory_policy_t policy = {.backings = resources, .backing_count = 2};
	const ipm_frame_plan_t code[] = {
		{{3, 1}, 2, IpmCpuExecute, {{17, 1}, 8192, 4096}},
		{{3, 1}, 2, IpmCpuExecute, {{17, 1}, 0, 4096}}};

	return ipm_frame_reserve(frames, &policy, code, 2, tickets);
}

static void compare_ticket(ipm_frame_ticket_t actual, ipm_frame_ticket_t expected) {
	Assert(actual.sequence == expected.sequence);
	Assert(actual.epoch == expected.epoch);
	Assert(same_ref(actual.domain, expected.domain));
}

static void compare_frames(const ipm_frame_table_t *frames, const ipm_frame_table_t *serial) {
	Assert(frames->sequence == serial->sequence);
	for (size_t i = 0; i < IpmFrameSlots; i++) {
		const ipm_frame_slot_t *a = &frames->slots[i], *b = &serial->slots[i];
		compare_ticket(a->ticket, b->ticket);
		Assert(a->first == b->first && a->last == b->last);
		Assert(a->mode == b->mode && a->closing == b->closing);
	}
}

/* 発行番号から確定順を復元し、呼出側の受領票と台帳の両方を照合する。 */
static void replay_batch(const struct competition *run, unsigned i, const ipm_frame_ticket_t code[2]) {
	ipm_frame_table_t serial = {0};
	ipm_frame_ticket_t write = {0}, pages[2] = {0};
	const bool write_first = run->write.sequence == 1;

	if (write_first) Assert(reserve_alias(&serial, i, &write));
	Assert(reserve_code(&serial, pages) == (i % 2 != 0 || !write_first));
	if (!write_first) Assert(reserve_alias(&serial, i, &write) == (i % 2 != 0));

	compare_ticket(run->write, write);
	compare_ticket(code[0], pages[0]);
	compare_ticket(code[1], pages[1]);
	compare_frames(&run->frames, &serial);
}

static void race_batches(struct competition *run) {
	for (unsigned i = 0; i < Trials; i++) {
		ipm_frame_ticket_t code[2] = {0};
		run->frames = (ipm_frame_table_t){0};
		run->write = (ipm_frame_ticket_t){0};
		pthread_barrier_wait(&run->barrier);
		bool executable = reserve_code(&run->frames, code);
		pthread_barrier_wait(&run->barrier);
		Assert(executable || run->reserved);

		if (!executable) executable = reserve_code(&run->frames, code);
		if (!run->reserved) run->reserved = reserve_alias(&run->frames, i, &run->write);
		Assert((executable && run->reserved) == (i % 2 != 0));
		Assert(run->reserved == (run->write.sequence != 0));
		Assert(executable == (code[0].sequence != 0 && code[1].sequence != 0));
		replay_batch(run, i, code);
	}
}

/* 同じ枠で次の世代も停止中にし、旧通知と実行予約を同時に届ける。 */
static void race_old_stop(struct competition *run) {
	const uint64_t first = (uintptr_t)ram >> 12;
	for (unsigned i = 0; i < Trials; i++) {
		ipm_frame_ticket_t code[2] = {0}, writer = {0};
		run->frames = (ipm_frame_table_t){0};
		Assert(reserve_alias(&run->frames, i, &writer));
		run->previous = (ipm_frame_stop_t){
			writer, i & 2 ? IpmDmaWrite : IpmMediatedWrite, first + i % 2, first + 1, true, true, true};
		Assert(ipm_frame_close(&run->frames, writer));
		Assert(ipm_frame_release(&run->frames, &run->previous));
		Assert(reserve_writer(&run->frames, i, 2, &writer));
		Assert(ipm_frame_close(&run->frames, writer));

		pthread_barrier_wait(&run->barrier);
		bool executable = reserve_code(&run->frames, code);
		pthread_barrier_wait(&run->barrier);
		Assert(!run->released);
		Assert(!ipm_frame_release(&run->frames, &run->previous));
		if (!executable) executable = reserve_code(&run->frames, code);
		Assert(executable == (i % 2 != 0));
		Assert(run->frames.sequence == 2 + 2 * (i % 2));

		ipm_frame_stop_t current = run->previous;
		current.ticket = writer;
		Assert(ipm_frame_release(&run->frames, &current));
		if (!executable) Assert(reserve_code(&run->frames, code));
		Assert(code[0].sequence == 3 && code[1].sequence == 4);
	}
}

static void race_resources(struct competition *run, const ipm_certificates_t *initial) {
	race_independent(run, initial);
	race_query(run, initial);
	race_close(run, initial);
	race_last_version(run, initial);
	race_frames(run);
	race_batches(run);
	race_old_stop(run);
}

void check_parallel_effects(const ipm_boot_rules_t *rules, const ipm_certificates_t *initial, bool lifetime) {
	struct competition run = {.rules = rules, .lifetime = lifetime};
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
		if (!lifetime) race_resources(&run, initial);
		Assert(!pthread_join(worker, NULL));
		Assert(CPU_COUNT(&original) == 1 || sched_getcpu() != run.cpu);
		if (lifetime) printf("Retirement races: %u trials, CPUs %d and %d\n", Trials, sched_getcpu(), run.cpu);
		else printf("Effect commits: %u updates, %u independent pairs, %u query races, "
			    "%u stops, %u final versions, %u frame races, %u batch races, %u stale stops, CPUs %d and %d\n",
			    Trials, Trials, Trials, ClosingTrials, ClosingTrials, Trials, Trials, Trials, sched_getcpu(), run.cpu);
	}
	Assert(!sched_setaffinity(0, sizeof(original), &original));
	Assert(!pthread_barrier_destroy(&run.barrier));
	Assert(!pthread_attr_destroy(&attr));
}

struct review_stop {
	ipm_effect_store_t *store;
	bool read;
	ipm_policy_result_t review;
};

static void *stop_during_review(void *arg) {
	struct review_stop *stop = arg;
	ipm_effect_store_t snapshot;
	stop->read = ipm_boot_snapshot(stop->store, &snapshot) ||
		     ipm_boot_query_current(stop->store, 1) || ipm_boot_query_current(stop->store, 3);
	stop->review = ipm_boot_review_repaired(stop->store, 7, 3);
	ipm_boot_quarantine(stop->store);
	return NULL;
}

/* 再検査の最終確認中に別スレッドから遮断する。時間待ちで順序を推測しない。 */
void interrupt_repair_review(ipm_effect_store_t *store) {
	struct review_stop stop = {.store = store};
	pthread_t worker;
	int result = pthread_create(&worker, NULL, stop_during_review, &stop);
	Assert(!result);
	if (result) return;
	Assert(!pthread_join(worker, NULL));
	Assert(!stop.read && stop.review == IpmPolicyReject);
}

/* EA-T33。実際の集合走査の入口で別スレッドを動かす。燃料や戻り値は変更しない。 */
static _Thread_local ipm_effect_store_t *scanning;
static _Thread_local bool isolate;
static _Thread_local unsigned scans;

void interrupt_next_scan(ipm_effect_store_t *store, bool quarantine) {
	scanning = store;
	isolate = quarantine;
	scans = 0;
}

unsigned finish_scan(void) {
	scanning = NULL;
	return scans;
}

static void *close_scan(void *arg) {
	ipm_boot_close_effect(arg);
	return NULL;
}

static void *isolate_scan(void *arg) {
	ipm_boot_quarantine(arg);
	return NULL;
}

ipm_lookup_status_t __real_ipm_count(ipm_observation_t *, uint64_t, uint64_t *);

ipm_lookup_status_t __wrap_ipm_count(ipm_observation_t *view, uint64_t kind, uint64_t *count) {
	/* 1 回目は通常どおり完了させ、2 回目の入口で停止を確定させる。 */
	if (scanning && view->change && view->change->created == logical_bit(32) && ++scans == 2) {
		ipm_effect_store_t *store = scanning;
		pthread_t worker;
		int result = pthread_create(&worker, NULL, isolate ? isolate_scan : close_scan, store);
		Assert(!result);
		if (!result) Assert(!pthread_join(worker, NULL));
		Assert(ipm_boot_effect_stopped(store));
	}
	return __real_ipm_count(view, kind, count);
}
