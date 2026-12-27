/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_FILE_UNLINK_H
#define IPM_TEST_FILE_UNLINK_H

enum change_order { Writing, Unlinking, Together };

struct unlink_trial {
	struct named_file test;
	pthread_barrier_t pause;
	enum change_order order;
	bool received, removed;
	ipm_ea01_result_t result;
};

static void request_write(struct unlink_trial *trial) {
	trial->received = try_submit_request(&trial->test.file, 2, 8, false, 512, 512, &trial->result);
}

static void *start_change(void *context) {
	struct unlink_trial *trial = context;
	if (trial->order == Together) pthread_barrier_wait(&trial->pause);
	if (trial->order == Unlinking) trial->removed = change_name(&trial->test, 2, false);
	else request_write(trial);
	return NULL;
}

static void check_unlink(struct unlink_trial *trial) {
	struct named_file *test = &trial->test;
	struct fixture *file = &test->file;
	ipm_storage_t *storage = &file->storage;
	Assert(test->entries[0].reservation == storage);
	Assert(test->entries[0].linked != trial->removed);
	Assert(change_name(test, 2, false) == trial->removed);

	if (trial->removed) {
		Assert(!trial->received || trial->result.phase == IpmEa01NotIssued);
		Assert(submit(file, 2, 8, false, 512, 512).phase == IpmEa01NotIssued);
		Assert(file->calls == 2 && storage->version == 1);
		Assert(!ipm_storage_visible(storage, storage->file, 1));
		return;
	}

	Assert(trial->received && trial->result.phase == IpmEa01InProgress);
	Assert(submit(file, 2, 8, false, 512, 512).phase == IpmEa01InProgress);
	Assert(file->calls == 3 && complete(file, 512, true));
	Assert(!change_name(test, 3, false));
	Assert(ipm_storage_publish(storage) && storage->version == 2);
	Assert(change_name(test, 4, false));
	Assert(!ipm_storage_visible(storage, storage->file, 2));
}

static void race_unlink(enum change_order order, bool stop) {
	struct unlink_trial trial = {.order = order};
	struct named_file *test = &trial.test;
	struct fixture *file = &test->file;
	prepare_named(test);
	register_file(file);
	Assert(bind_request(file, 1, 2, 20, 9).phase == IpmEa01InProgress);
	Assert(complete(file, 4096, true) && ipm_storage_initialize_next(&file->storage));
	Assert(complete(file, 512, true) && ipm_storage_publish(&file->storage));

	pthread_t worker;
	Assert(!pthread_barrier_init(&trial.pause, NULL, 2));
	if (order == Writing) test->during_write = &trial.pause;
	if (order == Unlinking) test->during_unlink = &trial.pause;
	Assert(!pthread_create(&worker, NULL, start_change, &trial));
	pthread_barrier_wait(&trial.pause);
	if (order == Unlinking) {
		request_write(&trial);
		if (stop) request_pending_stop(file);
	} else {
		trial.removed = change_name(test, 2, false);
	}
	if (order != Together) pthread_barrier_wait(&trial.pause);
	Assert(!pthread_join(worker, NULL));
	test->during_write = test->during_unlink = NULL;
	Assert(!pthread_barrier_destroy(&trial.pause));

	if (order == Writing) Assert(!trial.removed);
	if (order == Unlinking) Assert(trial.removed && !trial.received);
	if (stop) check_stopped_scope(file, IpmEa01ControlStopped);
	check_unlink(&trial);
}

static void write_and_unlink_are_exclusive(void) {
	race_unlink(Writing, false);
	race_unlink(Unlinking, false);
	race_unlink(Unlinking, true);
	for (unsigned i = 0; i < 128; ++i) race_unlink(Together, false);
}

#endif
