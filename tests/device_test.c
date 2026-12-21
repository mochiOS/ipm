/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device.h"
#include "framework/test.h"

static const ipm_device_contract_t disk = {
	.group = {1, 1},
	.driver = {5, 1},
	.profile = {9, 1},
	.members = {{3, 0, 0, UINT64_C(1) << 63}},
	.expires = 100,
};

static void test_exact_contract(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t observed = disk;
	observed.members.words[3] = 0;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	observed = disk;
	observed.members.words[0] |= 4;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	observed = disk;
	observed.driver.generation++;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	observed = disk;
	observed.profile.id++;
	Assert(!ipm_device_issue(&table, &disk, &observed, 1));
	Assert(!ipm_device_issue(&table, &disk, &disk, 100));
	observed = disk;
	observed.members = (ipm_device_set_t){0};
	Assert(!ipm_device_issue(&table, &observed, &observed, 1));
	Assert(ipm_device_issue(&table, &disk, &disk, 99));
}

static void test_exclusive_owner(void) {
	ipm_device_table_t table = {0};
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(!ipm_device_issue(&table, &disk, &disk, 1));

	ipm_device_contract_t next = disk;
	next.group.id++;
	next.driver.id++;
	next.members.words[0] = 4;
	Assert(!ipm_device_issue(&table, &next, &next, 1));
	next.members.words[3] = 0;
	next.driver.id = disk.driver.id;
	Assert(!ipm_device_issue(&table, &next, &next, 1));
	next.driver.id++;
	Assert(ipm_device_issue(&table, &next, &next, 1));
}

static void test_retirement(void) {
	ipm_device_table_t table = {0};
	ipm_device_contract_t next = disk;
	next.group.generation++;
	Assert(ipm_device_issue(&table, &disk, &disk, 1));
	Assert(!ipm_device_stop(&table, next.group, 1));
	Assert(!ipm_device_retire(&table, disk.group, 1, true, true, true));
	Assert(ipm_device_stop(&table, disk.group, 1));
	Assert(!ipm_device_issue(&table, &next, &next, 2));
	Assert(!ipm_device_retire(&table, disk.group, 2, true, true, true));
	Assert(ipm_device_retire(&table, disk.group, 1, true, true, true));
	Assert(!ipm_device_issue(&table, &disk, &disk, 2));
	Assert(ipm_device_issue(&table, &next, &next, 2));
	Assert(!ipm_device_stop(&table, next.group, 1));
	Assert(ipm_device_stop(&table, next.group, 2));
}

static void test_quarantine(void) {
	for (unsigned missing = 0; missing < 3; ++missing) {
		ipm_device_table_t table = {0};
		Assert(ipm_device_issue(&table, &disk, &disk, 1));
		Assert(ipm_device_stop(&table, disk.group, 1));
		Assert(!ipm_device_retire(&table, disk.group, 1,
					  missing != 0, missing != 1, missing != 2));
		Assert(!ipm_device_retire(&table, disk.group, 1, true, true, true));
		Assert(table.leases[0].phase == IpmDeviceQuarantined);
		ipm_device_contract_t next = disk;
		next.group.id++;
		next.driver.id++;
		Assert(!ipm_device_issue(&table, &next, &next, 2));
	}
}

int main(void) {
	RunTest(test_exact_contract);
	RunTest(test_exclusive_owner);
	RunTest(test_retirement);
	RunTest(test_quarantine);
	return ipm_test_end();
}
