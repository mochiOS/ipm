/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ea01_stream.h"
#include "../src/status_stream.h"
#include "../src/wire_write.h"
#include "framework/test.h"
#include "ipm_endian.h"

#include <string.h>

static void checks_ticket_ranges(void) {
	uint8_t notice[IpmStreamNotice];
	Assert(!ipm_stream_notice(notice, 0, 1));
	Assert(!ipm_stream_notice(notice, 1, 0));
	Assert(!ipm_stream_notice(notice, 1, IpmStreamBurst + 1));
	Assert(!ipm_stream_notice(notice, UINT64_MAX, 2));
	Assert(ipm_stream_notice(notice, UINT64_MAX - 1, 2));
	Assert(!memcmp(notice, "EAS1", 4));
	Assert(ipm_read_le32(notice + 4) == 2);
	Assert(ipm_read_le64(notice + 8) == UINT64_MAX - 1);
}

static void checks_private_copy_and_slot_reuse(void) {
	ipm_stream_slot_t slots[IpmStreamSlots] = {0};
	const ipm_stream_t stream = {slots, slots};
	uint8_t frame[IpmStreamBytes] = {1, 2, 3};
	uint8_t copy[IpmStreamBytes] = {0};
	unsigned budget = 1;

	Assert(!ipm_stream_publish(stream, 0, frame, 3));
	Assert(!ipm_stream_publish(stream, 1, frame, sizeof(frame) + 1));
	Assert(ipm_stream_publish(stream, 1, frame, 3));
	Assert(ipm_stream_read(stream, 1, copy, &budget) == 3);
	slots[1].frame[1] = 4;
	Assert(!memcmp(copy, frame, 3));

	slots[1].size = UINT64_MAX;
	Assert(!ipm_stream_read(stream, 1, copy, &budget));
	Assert(ipm_stream_publish(stream, 1 + IpmStreamSlots, frame, 3));
	Assert(!ipm_stream_read(stream, 1, copy, &budget));
	Assert(budget == 0);
	Assert(ipm_stream_read(stream, 1 + IpmStreamSlots, copy, &budget) == 3);
}

static void checks_wait_budget(void) {
	ipm_stream_slot_t slot = {.ticket = 1};
	for (unsigned limit = 0; limit <= 128; limit++) {
		unsigned budget = limit;
		Assert(ipm_stream_wait(&slot, 1, &budget));
		Assert(budget == limit);

		Assert(!ipm_stream_wait(&slot, 2, &budget));
		Assert(budget == 0);
		Assert(ipm_stream_wait(&slot, 1, &budget));
	}
}

static void checks_all_frame_lengths(void) {
	ipm_stream_slot_t slots[IpmStreamSlots] = {0};
	const ipm_stream_t stream = {slots, slots};
	uint8_t frame[IpmStreamBytes + 1], copy[IpmStreamBytes + 1];
	unsigned budget = 0;
	for (size_t i = 0; i < sizeof(frame); i++) frame[i] = (uint8_t)i;

	for (size_t n = 1; n <= IpmStreamBytes; n++) {
		memset(copy, 0xff, sizeof(copy));
		Assert(ipm_stream_publish(stream, n, frame + 1, n));
		Assert(ipm_stream_read(stream, n, copy + 1, &budget) == n);
		Assert(!memcmp(copy + 1, frame + 1, n));
		Assert(copy[0] == 0xff);
		if (n < IpmStreamBytes) Assert(copy[n + 1] == 0xff);
	}
}

static void checks_repeated_frames(void) {
	ipm_stream_slot_t slots[IpmStreamSlots] = {0};
	const ipm_stream_t stream = {slots, slots};
	uint8_t original[IpmStreamBytes], frame[IpmStreamBytes];
	unsigned budget = 0;

	for (size_t i = 0; i < sizeof(original); i++) original[i] = (uint8_t)i;
	Assert(!ipm_stream_repeat(stream, 0, original, sizeof(original)));
	Assert(!ipm_stream_repeat(stream, 1, original, IpmFrameHeaderSize - 1));
	Assert(!ipm_stream_repeat(stream, 1, original, sizeof(original) + 1));
	for (size_t n = IpmFrameHeaderSize; n <= sizeof(original); n++) {
		const uint64_t ticket = UINT64_MAX - n;
		volatile ipm_stream_slot_t *slot = &slots[ticket % IpmStreamSlots];
		Assert(ipm_stream_repeat(stream, ticket, original, n));
		Assert(ipm_stream_expect(stream, ticket, original, n, &budget));
		Assert(!ipm_stream_expect(stream, ticket, original, n - 1, &budget));
		Assert(!ipm_stream_expect(stream, ticket - IpmStreamSlots, original, n, &budget));
		Assert(ipm_stream_read(stream, ticket, frame, &budget) == n);
		Assert(ipm_stream_matches(frame, n, original, n, ticket));
		Assert(ipm_read_le64(frame + 16) == ticket);
		for (size_t i = 0; i < n; i++) {
			slot->frame[i] ^= 1;
			Assert(!ipm_stream_expect(stream, ticket, original, n, &budget));
			slot->frame[i] ^= 1;
		}
		slot->size = UINT64_MAX;
		Assert(!ipm_stream_expect(stream, ticket, original, n, &budget));
	}
	for (size_t i = 0; i < sizeof(original); i++) Assert(original[i] == i);
}

static bool matches_status(const ipm_status_template_t *status, ipm_ea01_source_t source,
			   const uint8_t *request, size_t size, uint64_t ticket) {
	ipm_stream_slot_t slots[IpmStreamSlots] = {0};
	const ipm_stream_t stream = {slots, slots};
	unsigned budget = 0;
	return ipm_stream_publish(stream, ticket, request, size) &&
	       status_is_current(status, source) &&
	       ipm_stream_expect(stream, ticket, status->request, status->size, &budget);
}

static void check_stopped_template(uint8_t epoch) {
	ipm_ea01_control_record_t record = {
		.target = {10, 1}, .id = {9, 1}, .observer = {1, 1},
		.closed = true, .phase = IpmEa01ControlStopped};
	ipm_ea01_scope_t scope = {.config = {
		.scope = {11, 1}, .recipient = {1, 1}, .reference_epoch = epoch,
		.controls = {.records = &record, .count = 1}}};
	ipm_ea01_source_t source = {{1, 1}, {1, 1}};
	ipm_status_template_t status = {0};
	uint8_t request[IpmFrameHeaderSize + 4], reply[IpmEa01ReplyCapacity];
	const uint8_t body[] = {0x81, 0x82, 9, epoch ? epoch : 1};
	ipm_write_frame_header(request, '0', IpmEa01ControlStatus, sizeof(body), 1);
	memcpy(request + IpmFrameHeaderSize, body, sizeof(body));

	const size_t n = ipm_ea01_receive(&scope, source, request, sizeof(request), reply, sizeof(reply));
	Assert(!matches_status(&status, source, request, sizeof(request), 1));
	remember_status(&status, &scope, source, request, sizeof(request), reply, n);
	Assert(n == IpmFrameHeaderSize + 8);
	for (size_t i = 0; i < n; i++) {
		reply[i] ^= 1;
		Assert(!ipm_stream_matches(reply, n, status.reply, status.length, 1));
		reply[i] ^= 1;
	}

	ipm_write_frame_header(request, '0', IpmEa01ControlStatus, sizeof(body), UINT64_MAX);
	Assert(matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	Assert(!matches_status(&status, source, request, sizeof(request), 1));
	Assert(!matches_status(&status, source, request, sizeof(request) - 1, UINT64_MAX));

	for (size_t i = 0; i < sizeof(request); i++) {
		request[i] ^= 1;
		Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
		request[i] ^= 1;
	}

	scope.config.reference_epoch = 2;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	scope.config.reference_epoch = epoch;

	scope.config.scope.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	scope.config.scope.generation--;

	scope.config.controls.count = 0;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	scope.config.controls.count = 1;
	ipm_ea01_control_record_t replacement = record;
	replacement.phase = IpmEa01ControlDraining;
	scope.config.controls.records = &replacement;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	scope.config.controls.records = &record;
	Assert(matches_status(&status, source, request, sizeof(request), UINT64_MAX));

	scope.config.recipient.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	ipm_status_template_t stale = {0};
	remember_status(&stale, &scope, source, request, sizeof(request), reply, n);
	Assert(!stale.scope);
	scope.config.recipient.generation--;

	source.reply_endpoint.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	source.reply_endpoint.generation--;
	record.target.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	record.target.generation--;

	source.principal.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	record.observer.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	record.observer.generation--;
	source.principal.generation--;
	record.observer.id++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	record.observer.id--;
	record.id.generation++;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	record.id.generation--;
	record.closed = false;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	record.closed = true;
	record.phase = IpmEa01ControlDraining;
	Assert(!matches_status(&status, source, request, sizeof(request), UINT64_MAX));
	ipm_status_template_t pending = {0};
	remember_status(&pending, &scope, source, request, sizeof(request), reply, n);
	Assert(pending.scope == NULL);
}

static void checks_stopped_template(void) {
	check_stopped_template(0);
	check_stopped_template(23);
}

int main(void) {
	RunTest(checks_ticket_ranges);
	RunTest(checks_private_copy_and_slot_reuse);
	RunTest(checks_wait_budget);
	RunTest(checks_all_frame_lengths);
	RunTest(checks_repeated_frames);
	RunTest(checks_stopped_template);
	return ipm_test_end();
}
