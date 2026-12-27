/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/clock_page.h"
#include "framework/test.h"

static const ipm_clock_page_t valid = {
	.version = IpmClockVersion, .boot_epoch = 11, .epoch = 3, .sequence = 1, .ticks = 12345,
	.recovery_epoch = 13, .guarantees = 1, .earliest = 17, .latest = 19, .boundary_delay = 2};

static void clock_requires_guarantees(void) {
	ipm_clock_page_t page = valid;
	ipm_clock_t clock = {.page = &page};
	ipm_delegation_time_t time = {0};
	Assert(sizeof(page) == 4096);
	page.guarantees = 0;
	Assert(ipm_clock_read(&clock, NULL));
	Assert(clock.sequence == 1 && clock.epoch == 3);
	Assert(!ipm_clock_read(&clock, &time));
	Assert(!time.epoch && clock.failed);
	page = valid;
	page.sequence++;
	Assert(!ipm_clock_read(&clock, &time));
}

static void pins_boot_identity(void) {
	ipm_clock_page_t page = valid;
	ipm_clock_t clock = {.page = &page};
	page.boot_epoch = 0;
	Assert(!ipm_clock_read(&clock, NULL) && clock.failed);

	for (unsigned i = 0; i < 4; i++) {
		page = valid;
		clock = (ipm_clock_t){.page = &page};
		ipm_delegation_time_t time = {0};
		Assert(ipm_clock_read(&clock, NULL));
		Assert(clock.boot_epoch == 11 && clock.recovery_epoch == 13);
		page.sequence++;
		if (i & 1) page.boot_epoch++;
		else page.recovery_epoch++;
		Assert(!ipm_clock_read(&clock, i < 2 ? &time : NULL));
		Assert(clock.failed && !time.epoch && clock.sequence == 1);
		page = valid;
		page.sequence = 3;
		Assert(!ipm_clock_read(&clock, &time));
	}
}

static void accepts_only_fresh_samples(void) {
	ipm_clock_page_t page = valid;
	ipm_clock_t clock = {.page = &page};
	ipm_delegation_time_t time = {0};
	Assert(ipm_clock_read(&clock, &time));
	Assert(time.epoch == 3 && time.earliest == 17 && time.latest == 19);
	Assert(time.boundary_delay == 2);
	page.sequence++;
	page.latest++;
	Assert(ipm_clock_read(&clock, &time));
	Assert(time.latest == 20);
	Assert(!ipm_clock_read(&clock, &time));
}

static void rejects_broken_continuity(void) {
	for (unsigned i = 0; i < 8; i++) {
		ipm_clock_page_t page = valid;
		ipm_clock_t clock = {.page = &page};
		ipm_delegation_time_t time = {0};
		Assert(ipm_clock_read(&clock, &time));
		page.sequence++;
		switch (i) {
		case 0: page.version = IpmClockRequest; break;
		case 1: page.epoch++; break;
		case 2: page.sequence = 0; break;
		case 3: page.earliest--; break;
		case 4: page.latest--; break;
		case 5: page.earliest = 20; break;
		case 6: page.boundary_delay = UINT64_MAX; break;
		case 7: page.guarantees = 3; break;
		}
		Assert(!ipm_clock_read(&clock, &time));
		Assert(clock.failed && time.epoch == 3 && time.latest == 19);
	}
}

int main(void) {
	RunTest(clock_requires_guarantees);
	RunTest(pins_boot_identity);
	RunTest(accepts_only_fresh_samples);
	RunTest(rejects_broken_continuity);
	return ipm_test_end();
}
