/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device.h"

#include <stddef.h>

static bool matches(ipm_resource_ref_t expected, ipm_resource_ref_t actual) {
	return expected.id != 0 && expected.generation != 0 &&
	       expected.id == actual.id && expected.generation == actual.generation;
}

static ipm_device_lease_t *lookup(ipm_device_table_t *table, ipm_resource_ref_t group) {
	if (!table || !group.id || group.id > IpmDeviceGroups) return NULL;
	return &table->leases[group.id - 1];
}

const ipm_device_lease_t *ipm_device_issue(ipm_device_table_t *table,
		const ipm_device_contract_t *registered, const ipm_device_contract_t *observed,
		uint64_t now) {
	if (!registered || !observed) return NULL;

	ipm_device_lease_t *lease = lookup(table, registered->group);
	if (!lease || lease->phase != IpmDeviceIdle || lease->sequence == UINT64_MAX ||
	    !matches(registered->group, observed->group) ||
	    !matches(registered->driver, observed->driver) ||
	    !matches(registered->profile, observed->profile) ||
	    registered->expires != observed->expires || registered->expires <= now ||
	    registered->group.generation <= lease->contract.group.generation)
		return NULL;

	uint64_t present = 0;
	for (unsigned i = 0; i < IpmDeviceWords; ++i) {
		const uint64_t members = registered->members.words[i];
		if (members != observed->members.words[i] || (members & table->occupied.words[i]))
			return NULL;
		present |= members;
	}
	if (!present) return NULL;

	/* One isolated driver VM per group. Never reuse a live VM identity. */
	for (unsigned i = 0; i < table->high_water; ++i) {
		const ipm_device_lease_t *other = &table->leases[i];
		if (other->phase != IpmDeviceIdle && other->contract.driver.id == registered->driver.id)
			return NULL;
	}

	if (registered->group.id > table->high_water)
		table->high_water = (unsigned)registered->group.id;
	lease->contract = *registered;
	lease->sequence++;
	lease->phase = IpmDeviceIssued;
	for (unsigned i = 0; i < IpmDeviceWords; ++i)
		table->occupied.words[i] |= lease->contract.members.words[i];
	return lease;
}

static ipm_device_lease_t *current(ipm_device_table_t *table, ipm_resource_ref_t group,
				   uint64_t sequence) {
	ipm_device_lease_t *lease = lookup(table, group);
	if (!lease || !matches(lease->contract.group, group) || lease->sequence != sequence)
		return NULL;
	return lease;
}

bool ipm_device_stop(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence) {
	ipm_device_lease_t *lease = current(table, group, sequence);
	if (!lease || lease->phase != IpmDeviceIssued) return false;

	lease->phase = IpmDeviceStopping;
	return true;
}

bool ipm_device_retire(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence,
		       bool stopped, bool reset, bool cleared) {
	ipm_device_lease_t *lease = current(table, group, sequence);
	if (!lease || lease->phase != IpmDeviceStopping) return false;

	if (!stopped || !reset || !cleared) {
		lease->phase = IpmDeviceQuarantined;
		return false;
	}

	for (unsigned i = 0; i < IpmDeviceWords; ++i)
		table->occupied.words[i] &= ~lease->contract.members.words[i];
	lease->phase = IpmDeviceIdle;
	return true;
}
