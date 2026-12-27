/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_DIRECTORY_STOP_H
#define IPM_TEST_DIRECTORY_STOP_H

struct name_trial {
	struct fixture parent;
	bool remove;
	unsigned result;
};

static unsigned change_name(struct name_trial *trial) {
	if (trial->remove) return submit(&trial->parent, 2, 9, 1, "x", 1, 0);
	return submit(&trial->parent, 1, 8, 1, "x", 1, 1);
}

static void *commit_name(void *context) {
	struct name_trial *trial = context;
	trial->result = change_name(trial);
	return NULL;
}

static void race_name_change(bool remove, bool stop_first) {
	struct name_trial trial = {.remove = remove};
	struct fixture *test = &trial.parent;
	prepare(test);
	Assert(bind_directory(test, 20, 1));
	if (remove) Assert(!submit(test, 1, 8, 1, "x", 1, 1));

	pthread_t worker;
	pthread_barrier_t pause;
	Assert(!pthread_barrier_init(&pause, NULL, 2));
	test->pause = &pause;
	Assert(!pthread_create(&worker, NULL, commit_name, &trial));
	pthread_barrier_wait(&pause);

	/* 作成の認可中または削除の依存確認中に、同じ親の停止を要求する。 */
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	if (!stop_first) pthread_barrier_wait(&pause);
	const unsigned result = control_request(test, IpmEa01ControlStop, 3, 1, source);
	if (stop_first) pthread_barrier_wait(&pause);
	Assert(!pthread_join(worker, NULL));
	test->pause = NULL;
	Assert(!pthread_barrier_destroy(&pause));

	Assert(result == NoRecord || result == 12);
	Assert(test->control.closed && test->directory.closed);
	Assert(control_request(test, IpmEa01ControlStatus, 12, 1, source) == 12);
	Assert(test->control.phase == IpmEa01ControlStopped);
	const bool changed = trial.result == IpmEa01ReasonNone;
	Assert(changed || trial.result == IpmEa01ReasonDenied);
	if (stop_first) Assert(!changed && result == NoRecord);
	Assert(test->directory.version == (uint64_t)remove + (uint64_t)changed);
	Assert(test->directory.count == (size_t)(remove || changed));
	Assert(test->entries[0].linked == (remove != changed));
	Assert(change_name(&trial) == trial.result && test->calls == 1u + (unsigned)remove);
}

static void stop_during_name_change(void) {
	race_name_change(false, true);
	race_name_change(true, true);
	for (unsigned i = 0; i < 64; i++) {
		race_name_change(false, false);
		race_name_change(true, false);
	}
}

#endif
