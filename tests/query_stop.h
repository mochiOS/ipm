/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_QUERY_STOP_H
#define IPM_TEST_QUERY_STOP_H

struct stop_trial {
	struct fixture test;
	int worker_cpu;
	size_t length;
};

static void pin_thread(int cpu) {
	if (cpu < 0) return;
	cpu_set_t only;
	CPU_ZERO(&only);
	CPU_SET((size_t)cpu, &only);
	Assert(!sched_setaffinity(0, sizeof(only), &only));
	Assert(sched_getcpu() == cpu);
}

static void pause_query(struct fixture *test) {
	pthread_barrier_wait(test->pause);
	pthread_barrier_wait(test->pause);
}

static bool pause_before_send(void *context, const ipm_query_grant_t *grant, ipm_query_boundary_t boundary) {
	if (!authorize(context, grant, boundary)) return false;
	if (boundary == IpmQueryDisclose) pause_query(context);
	return true;
}

static ipm_query_delivery_t pause_after_send(void *context, ipm_ea01_source_t source, ipm_cbor_span_t frame) {
	const ipm_query_delivery_t result = deliver(context, source, frame);
	pause_query(context);
	return result;
}

static void *issue_query(void *context) {
	struct stop_trial *trial = context;
	pin_thread(trial->worker_cpu);
	trial->length = send(&trial->test, IpmEa01Submit, submit, sizeof(submit));
	return NULL;
}

/* 返信領域は CPU ごとに分け、送出側が戻るまでは停止完了を認めない。 */
static void request_stop(struct fixture *test, ipm_ea01_source_t source) {
	const uint8_t target[] = {0x81, 0x82, 8, 1};
	uint8_t frame[IpmFrameHeaderSize + sizeof(target)], reply[IpmEa01ReplyCapacity];
	ipm_write_frame_header(frame, '0', IpmEa01ControlStop, sizeof(target), 19);
	memcpy(frame + IpmFrameHeaderSize, target, sizeof(target));
	const size_t length = ipm_ea01_receive(&test->scope, source, frame, sizeof(frame), reply, sizeof(reply));
	Assert(length == 28 && reply[16] == 19 && reply[25] == 1);
}

enum stop_order { BeforeSend, AfterSend, LostConfirmation, ConcurrentStop, StaleEndpoint };

static void cross_stop(struct fixture *test, enum stop_order order) {
	pthread_barrier_wait(test->pause);
	ipm_ea01_source_t source = test->source;
	if (order == ConcurrentStop) {
		/* 双方を同時に解放する。どちらが先に確定するかは固定しない。 */
		pthread_barrier_wait(test->pause);
		request_stop(test, source);
		return;
	}

	if (order == StaleEndpoint) source.reply_endpoint.generation++;
	request_stop(test, source);
	request_stop(test, source);
	Assert(!test->closes && !test->control.closed && !test->grant.cancelled);
	pthread_barrier_wait(test->pause);
}

static void run_stop_trial(int cpu, enum stop_order order) {
	struct stop_trial trial = {.worker_cpu = cpu};
	struct fixture *test = &trial.test;
	setup(test);
	const bool lost = order == LostConfirmation;
	test->lost = lost;
	if (order == AfterSend || lost) test->query.deliver = pause_after_send;
	else test->query.authorize = pause_before_send;

	pthread_barrier_t pause;
	if (pthread_barrier_init(&pause, NULL, 2)) {
		Assert(false);
		return;
	}
	test->pause = &pause;
	pthread_t worker;
	if (pthread_create(&worker, NULL, issue_query, &trial)) {
		pthread_barrier_destroy(&pause);
		Assert(false);
		return;
	}

	cross_stop(test, order);
	Assert(!pthread_join(worker, NULL));
	Assert(!pthread_barrier_destroy(&pause));

	if (order == StaleEndpoint) {
		Assert(!test->scope.query_closed && !test->closes && !test->grant.cancelled);
		Assert(test->sends == 1 && !trial.length && test->grant.issued.deliveries == 1);
		return;
	}

	const bool sent = order == ConcurrentStop ? test->sends != 0 : order != BeforeSend;
	Assert(test->scope.query_closed && test->closes == 1 && test->grant.cancelled);
	Assert(trial.length == (sent ? 0u : 36u));
	Assert(test->grant.issued.deliveries == (unsigned)sent && test->sends == (unsigned)sent);
	Assert(test->grant.uncertain == lost);
	Assert(send(test, IpmEa01Submit, submit, sizeof(submit)) == 36);
	Assert(test->sends == (unsigned)sent && test->reads == 1);
	const uint8_t stop[] = {0x81, 0x82, 8, 1};
	Assert(send(test, IpmEa01ControlStop, stop, sizeof(stop)) && test->control.closed);
	if (lost) {
		Assert(test->control.phase == IpmEa01ControlDraining);
		Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) == 28 && test->reply[27] == 1);
		Assert(test->record.serial == 7 && test->grant.uncertain);
		test->drained = true;
		Assert(send(test, IpmEa01ControlStop, stop, sizeof(stop)));
	}
	Assert(test->control.phase == IpmEa01ControlStopped);
	Assert(send(test, IpmEa01Ack, ack, sizeof(ack)) == 28 && !test->reply[27]);
}

#include "query_capacity.h"

static void parallel_query_stop(void) {
	cpu_set_t allowed;
	if (sched_getaffinity(0, sizeof(allowed), &allowed)) {
		Assert(false);
		return;
	}

	int first = -1, second = -1;
	for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET((size_t)cpu, &allowed)) continue;
		if (first < 0) first = cpu;
		else {
			second = cpu;
			break;
		}
	}

	/* 1 CPU の環境でも同じ境界で二つのスレッドを交差させる。 */
	pin_thread(first);
	stop_full_queue(second);
	run_stop_trial(second, BeforeSend);
	run_stop_trial(second, AfterSend);
	run_stop_trial(second, LostConfirmation);
	run_stop_trial(second, StaleEndpoint);
	for (unsigned i = 0; i < 16; i++) run_stop_trial(second, ConcurrentStop);
	Assert(!sched_setaffinity(0, sizeof(allowed), &allowed));
}

#endif
