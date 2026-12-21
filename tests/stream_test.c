/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ea01_stream.h"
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

int main(void) {
	RunTest(checks_ticket_ranges);
	RunTest(checks_private_copy_and_slot_reuse);
	return ipm_test_end();
}
