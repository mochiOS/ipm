/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_STORAGE_STOP_H
#define IPM_TEST_STORAGE_STOP_H

#include <pthread.h>

enum stop_order { BeforeWrite, DuringWrite, BeforePublish, BeforeSeal, ConcurrentWrite };

struct write_trial {
	struct fixture file;
	pthread_barrier_t pause;
	enum stop_order order;
	ipm_ea01_result_t result;
};

static void pause_writer(struct write_trial *trial) {
	pthread_barrier_wait(&trial->pause);
	pthread_barrier_wait(&trial->pause);
}

static bool pause_authorization(void *context, ipm_storage_boundary_t action,
				const ipm_ea01_submit_t *request, const ipm_storage_ticket_t *ticket) {
	struct write_trial *trial = context;
	const bool allowed = authorize(&trial->file, action, request, ticket);
	if (trial->order == DuringWrite) return allowed;
	if (trial->order != BeforePublish || action == IpmStoragePublish) pause_writer(trial);
	return allowed;
}

static bool pause_handoff(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct write_trial *trial = context;
	const bool result = handoff(&trial->file, ticket, bytes, size);
	if (trial->order == DuringWrite) pause_writer(trial);
	return result;
}

static void *write_once(void *context) {
	struct write_trial *trial = context;
	const bool seal = trial->order == BeforeSeal;
	trial->result = submit(&trial->file, 1, seal ? 9 : 8, seal, 512, 512);
	if (trial->order == BeforePublish) {
		Assert(complete(&trial->file, 512, true));
		Assert(!ipm_storage_publish(&trial->file.storage));
	}
	return NULL;
}

/* 送信側の通番や台帳に触れず、独立したフレームで停止を申請する。 */
static void cross_write(struct write_trial *trial) {
	const uint8_t payload[] = {0x81, 0x82, 3, 1};
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	uint8_t frame[IpmFrameHeaderSize + sizeof(payload)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(payload), 19);
	memcpy(frame + IpmFrameHeaderSize, payload, sizeof(payload));

	pthread_barrier_wait(&trial->pause);
	if (trial->order == ConcurrentWrite) pthread_barrier_wait(&trial->pause);
	const size_t size = ipm_ea01_receive(&trial->file.scope, source, frame, sizeof(frame), reply, sizeof(reply));
	if (trial->order == ConcurrentWrite) return;

	Assert(size == 28 && reply[25] == 1 && !trial->file.control.closed);
	if (trial->order == DuringWrite) Assert(!complete(&trial->file, 512, true));
	pthread_barrier_wait(&trial->pause);
}

static void race_write(enum stop_order order) {
	struct write_trial trial = {.order = order};
	struct fixture *file = &trial.file;
	prepare(file, 11, 3);
	file->lost = order == DuringWrite;
	file->storage.context = &trial;
	file->storage.authorize = pause_authorization;
	file->storage.handoff = pause_handoff;
	register_file(file);

	pthread_t writer;
	Assert(!pthread_barrier_init(&trial.pause, NULL, 2));
	Assert(!pthread_create(&writer, NULL, write_once, &trial));
	cross_write(&trial);
	Assert(!pthread_join(writer, NULL));
	Assert(!pthread_barrier_destroy(&trial.pause));

	Assert(!file->storage.sealed && file->storage.version == 1 && file->calls <= 1);
	if (order != ConcurrentWrite) Assert(file->calls == (unsigned)(order == DuringWrite || order == BeforePublish));
	if (!file->calls) {
		Assert(trial.result.phase == IpmEa01NotIssued);
		Assert(snapshot_empty(&file->storage));
		check_stopped_scope(file, IpmEa01ControlStopped);
		return;
	}

	if (order != BeforePublish) {
		check_stopped_scope(file, IpmEa01ControlDraining);
		Assert(trial.result.phase == (file->lost ? IpmEa01IssuedUnknown : IpmEa01InProgress));
		acknowledge(file, 1, false);
		Assert(submit(file, 1, 8, false, 512, 512).phase == trial.result.phase);
		Assert(complete(file, 512, true) && !ipm_storage_publish(&file->storage));
	}
	check_stopped_scope(file, IpmEa01ControlQuarantined);
	Assert(file->calls == 1 && file->storage.version == 1);
	Assert(snapshot_empty(&file->storage));
	Assert(!ipm_storage_visible(&file->storage, file->storage.file, 1));
}

static void stop_at_write_boundary(void) {
	race_write(BeforeWrite);
	race_write(DuringWrite);
	race_write(BeforePublish);
	race_write(BeforeSeal);
	for (unsigned i = 0; i < 128; i++) race_write(ConcurrentWrite);
}

#endif
