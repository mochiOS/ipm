/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BLOCK_H
#define IPM_BLOCK_H

#include <stdbool.h>

#include "device.h"
#include "code_source.h"
#include "ipm_endian.h"
#include "platform.h"

enum { BlockClient = 14, BlockAdapter = 15 };
enum { BlockRead = 1, BlockCompleted, BlockDenied, BlockAck };
enum block_phase { BlockAvailable, BlockIssued, BlockConsumed };

static ipm_device_table_t devices;
static const ipm_device_lease_t *block_lease;
static ipm_nvme_batch_t isolated;

static bool bind_devices(void) {
	const uint64_t size = call(DeviceInventory, 0, 0);
	if (size == 0) return true;
	if (size < 2 || size > sizeof(page)) return false;
	if (page[1] == 2)
		return ipm_device_bind_inventory(&devices, &isolated, page, (size_t)size);

	block_lease = ipm_device_bind_block(&devices, page, (size_t)size);
	return block_lease != NULL;
}

static bool quarantine_device(const ipm_device_lease_t *lease) {
	if (!lease) return false;

	const ipm_resource_ref_t group = lease->contract.group;
	const uint64_t sequence = lease->sequence;
	return ipm_device_stop(&devices, group, sequence) &&
	       ipm_device_quarantine(&devices, group, sequence);
}

static bool code_owner(uint32_t domain) {
	for (size_t i = 0; i < isolated.count; i++) {
		const ipm_device_lease_t *lease = isolated.leases[i];
		if (lease->phase == IpmDeviceIssued && lease->contract.driver.id == domain &&
		    lease->contract.driver.generation == 1)
			return true;
	}
	return false;
}

static bool check_code_member(uint32_t index, uint32_t count, uint64_t *previous,
			      const uint8_t *rule, size_t size) {
	uint8_t original[4096], candidate[4096];
	if (call(CodeFetch, 0, index) != 16 || ipm_read_le32(page + 12) != count)
		return false;

	ipm_code_page_t target = {
		.domain = ipm_read_le32(page), .guest_page = ipm_read_le64(page + 4),
		.candidate = candidate};
	if (target.guest_page <= *previous || !code_owner(target.domain) ||
	    !ipm_code_source(&target, original))
		return false;

	if (call(CodeFetch, 1, index) != sizeof(candidate)) return false;
	memcpy(candidate, page, sizeof(candidate));
	*previous = target.guest_page;
	return ipm_code_matches(&target, rule, size);
}

static bool check_driver_code(void) {
	uint8_t rules[4096];
	uint64_t size = call(CodeFetch, 2, 0);
	if (size < 166 || size > sizeof(rules) || call(VerifyCodeRule, size, 0) != size - 64)
		return false;

	/* 署名された全体を制御ページから退避し、順序と件数も照合する。 */
	size -= 64;
	memcpy(rules, page, size);
	uint64_t previous = 0;
	if (!memcmp(rules, "mBoot-CodeRule-1", 16))
		return check_code_member(0, 1, &previous, rules, size);
	if (memcmp(rules, "mBoot-CodeList-1", 16)) return false;

	uint32_t count = ipm_read_le32(rules + 16);
	if (count < 2 || count > 31) return false;
	size_t cursor = 20;
	for (uint32_t i = 0; i < count; i++) {
		if (size - cursor < 4) return false;
		size_t length = ipm_read_le32(rules + cursor);
		cursor += 4;
		if (length > size - cursor ||
		    !check_code_member(i, count, &previous, rules + cursor, length))
			return false;
		cursor += length;
	}
	return cursor == size;
}

static bool accept_devices(void) {
	if (!bind_devices()) return false;

	/* 専用 VM の初回コード申請か、DMA 回収後の機器隔離通知だけで再開する。 */
	uint64_t result = call(Ready, 0, 0);
	if (!isolated.count) return result == 0;
	if (result == CodeSubmit) {
		bool approved = check_driver_code();
		result = call(CodeDecide, approved ? 1 : 0, 0);
	}

	for (size_t i = 0; i < isolated.count; ++i) {
		const ipm_device_lease_t *lease = isolated.leases[i];
		if (result != lease->sequence || !quarantine_device(lease)) return false;

		const ipm_resource_ref_t group = lease->contract.group;
		result = call3(DeviceQuarantined, group.id, group.generation, result);
	}
	return false; /* The single-use domain must never be resumed again. */
}

static void block_send(unsigned port, uint8_t message) {
	mailbox[0] = message;
	if (call(Send, port, 1) != 0) finish(43);
}

/* Only the disposable disk's first sector read is registered.
 * No caller-provided sector, buffer address or device command crosses this boundary. */
static bool block_receive(unsigned port, enum block_phase *phase) {
	const uint64_t size = call(Receive, port, 0);
	if (size == InvalidArgument) return false;
	if (size == 0) return true;

	const uint64_t sender = ipm_read_le64(mailbox);
	const uint64_t generation = ipm_read_le64(mailbox + 8);
	const uint8_t message = mailbox[MailboxPrefix];
	if (port == BlockClient) {
		if (sender != 5 || generation != 1 || size != 1 || message != BlockRead ||
		    *phase != BlockAvailable || !block_lease || block_lease->phase != IpmDeviceIssued) {
			/* A busy or disconnected client must not take down IPM. */
			mailbox[0] = BlockDenied;
			call(Send, BlockClient, 1);
			return true;
		}

		/* Consume before handoff. An uncertain result must never reissue the read. */
		*phase = BlockIssued;
		block_send(BlockAdapter, BlockRead);
	} else {
		if (sender != 2 || generation != 1 || size != 1 || message != BlockCompleted ||
		    *phase != BlockIssued)
			finish(44);

		/* mBoot only delivers this report after DMA denial. No proof of
		 * reset or erasure exists, so keep the device reserved until reboot. */
		if (!quarantine_device(block_lease)) finish(44);
		*phase = BlockConsumed;
		block_send(BlockAdapter, BlockAck);
		mailbox[0] = BlockCompleted;
		call(Send, BlockClient, 1);
	}
	return true;
}

#endif
