/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device.h"
#include "ipm_endian.h"

#include <stddef.h>

static bool matches(ipm_resource_ref_t expected, ipm_resource_ref_t actual) {
	return expected.id != 0 && expected.generation != 0 &&
	       expected.id == actual.id && expected.generation == actual.generation;
}

static bool same_access(const ipm_device_access_t *a, const ipm_device_access_t *b) {
	return a->dma_bytes == b->dma_bytes && a->mmio_bytes == b->mmio_bytes &&
	       a->mmio_offset == b->mmio_offset && a->bar == b->bar &&
	       a->interrupts == b->interrupts && a->dma_permissions == b->dma_permissions &&
	       a->reset == b->reset;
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
	    !same_access(&registered->access, &observed->access) ||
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

/* Inventory positions and generations come only from the mBoot control page.
 * Policy supplies the expected owner and rights independently of the frame. */
static const ipm_device_lease_t *bind_function(ipm_device_table_t *table, const uint8_t *frame,
		ipm_device_contract_t registered, ipm_device_access_t access, uint64_t expires) {
	const unsigned index = frame[2];
	registered.members.words[index / 64] = UINT64_C(1) << (index % 64);

	ipm_device_contract_t observed = registered;
	observed.driver.id = ipm_read_le32(frame + 12);
	observed.driver.generation = ipm_read_le64(frame + 16);
	observed.access = access;
	observed.expires = expires;
	return ipm_device_issue(table, &registered, &observed, 0);
}

const ipm_device_lease_t *ipm_device_bind_block(ipm_device_table_t *table,
					       const uint8_t *frame, size_t size) {
	if (!frame || size != 24 || frame[0] != 1 || frame[1] != 1 || frame[3] != 1 ||
	    ipm_read_le16(frame + 4) != 0x18 || ipm_read_le16(frame + 6) != 0x1af4 ||
	    ipm_read_le16(frame + 10) != 0)
		return NULL;

	const uint16_t device = ipm_read_le16(frame + 8);
	if (device != 0x1001 && device != 0x1042) return NULL;

	const ipm_device_contract_t registered = {
		.group = {1, 1}, .driver = {2, 1}, .profile = {1, 1}, .expires = UINT64_MAX,
	};
	return bind_function(table, frame, registered, (ipm_device_access_t){0}, UINT64_MAX);
}

/* Only the disposable controller may access this VM's private RAM.
 * Neither the MSI-X table nor the pending bits belong to the driver. */
static const ipm_device_lease_t *bind_nvme(ipm_device_table_t *table, uint32_t owner,
					  const uint8_t *frame, size_t size) {
	if (!frame || size != IpmNvmeFrame || frame[0] != 3 || frame[1] != 2 || frame[3] != 1 ||
	    ipm_read_le16(frame + 6) != 0x1b36 || ipm_read_le16(frame + 8) != 0x10)
		return NULL;

	/* mBoot matches the exact requester to the manifest. Q35 slots 3..30
	 * form distinct groups, with only function zero eligible for this profile. */
	const uint16_t requester = ipm_read_le16(frame + 4);
	if (requester < 0x18 || requester > 0xf0 || (requester & 7)) return NULL;

	const ipm_device_contract_t registered = {
		.group = {(requester >> 3) - 2, 1},
		.driver = {owner, 1}, .profile = {2, 1}, .expires = 10000,
		.access = {
			.dma_bytes = 512 * 1024 * 1024, .mmio_bytes = 8192,
			.interrupts = 2, .dma_permissions = 3, .reset = 1,
		},
	};
	const ipm_device_access_t observed = {
		.dma_bytes = ipm_read_le64(frame + 24),
		.mmio_bytes = ipm_read_le64(frame + 32),
		.bar = frame[40],
		.interrupts = frame[41],
		.dma_permissions = frame[42],
		.reset = frame[43],
		.mmio_offset = ipm_read_le32(frame + 44),
	};
	return bind_function(table, frame, registered, observed, ipm_read_le16(frame + 10));
}

const ipm_device_lease_t *ipm_device_bind_nvme(ipm_device_table_t *table,
					      const uint8_t *frame, size_t size) {
	return bind_nvme(table, 5, frame, size);
}

bool ipm_device_bind_inventory(ipm_device_table_t *table, ipm_nvme_batch_t *batch,
			       const uint8_t *frames, size_t size) {
	if (!table || table->high_water || !batch || batch->count || !frames ||
	    !size || size % IpmNvmeFrame || size / IpmNvmeFrame > IpmNvmeOwners)
		return false;

	/* The boot gate is still closed. Publish only a complete inventory. */
	const size_t count = size / IpmNvmeFrame;
	for (size_t i = 0; i < count; ++i) {
		batch->leases[i] = bind_nvme(table, 5 + (uint32_t)i,
					    frames + i * IpmNvmeFrame, IpmNvmeFrame);
		if (!batch->leases[i]) {
			*table = (ipm_device_table_t){0};
			*batch = (ipm_nvme_batch_t){0};
			return false;
		}
	}
	batch->count = count;
	return true;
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

bool ipm_device_quarantine(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence) {
	ipm_device_lease_t *lease = current(table, group, sequence);
	if (!lease || lease->phase != IpmDeviceStopping) return false;

	lease->phase = IpmDeviceQuarantined;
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
