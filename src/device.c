/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "device.h"
#include "ipm_endian.h"
#include "pci_group.h"

#include <stddef.h>

bool ipm_pci_members(ipm_device_set_t *members, uint16_t group,
		     const uint16_t *expected, size_t expected_count,
		     const ipm_pci_member_t *observed, size_t observed_count) {
	if (!members || !expected || !observed || !group || group > IpmDeviceGroups ||
	    !expected_count || expected_count > IpmDeviceGroups || expected_count != observed_count)
		return false;

	ipm_device_set_t result = {0};
	for (size_t i = 0; i < observed_count; ++i) {
		const ipm_pci_member_t *member = &observed[i];
		if (!member->requester || member->requester == UINT16_MAX ||
		    member->reset_group != group || !member->aliases_resolved)
			return false;

		/* 署名側と実測側の両方で、同じ要求元が一度だけ現れること。 */
		unsigned matches = 0;
		for (size_t j = 0; j < expected_count; ++j)
			matches += expected[j] == member->requester;
		if (matches != 1) return false;
		for (size_t j = 0; j < i; ++j)
			if (observed[j].requester == member->requester) return false;

		uint64_t *word = &result.words[member->index / 64];
		const uint64_t bit = UINT64_C(1) << (member->index % 64);
		if (*word & bit) return false;
		*word |= bit;
	}
	*members = result;
	return true;
}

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

static void link_group(ipm_device_table_t *table, const ipm_device_set_t *members);

static bool same_contract(const ipm_device_contract_t *a, const ipm_device_contract_t *b) {
	for (size_t i = 0; i < sizeof(a->bar_digest); ++i)
		if (a->bar_digest[i] != b->bar_digest[i]) return false;
	return matches(a->group, b->group) && matches(a->driver, b->driver) &&
	       matches(a->profile, b->profile) && same_access(&a->access, &b->access) &&
	       a->expires == b->expires && a->single_msi == b->single_msi &&
	       a->window_version == b->window_version;
}

bool ipm_device_unchanged(const ipm_device_lease_t *saved, const ipm_device_lease_t *current) {
	if (!saved || !current || saved->phase != IpmDeviceIssued || current->phase != IpmDeviceIssued ||
	    !saved->sequence || saved->sequence != current->sequence ||
	    saved->window_requester != current->window_requester || saved->cleared_after != current->cleared_after ||
	    !same_contract(&saved->contract, &current->contract))
		return false;

	for (size_t i = 0; i < IpmDeviceWords; ++i) {
		if (saved->contract.members.words[i] != current->contract.members.words[i]) return false;
	}
	return true;
}

/* 返却番号は表全体で単調増加する。対象のどれかが再返却されれば最大値が変わる。 */
static uint64_t last_retirement(const ipm_device_table_t *table, const ipm_device_set_t *members) {
	if (!table->retirement) return 0;

	uint64_t latest = 0;
	for (unsigned i = 0; i < IpmDeviceWords; i++) {
		for (uint64_t bits = members->words[i]; bits; bits &= bits - 1) {
			const uint64_t at = table->retired_at[64 * i + (unsigned)__builtin_ctzll(bits)];
			if (at > latest) latest = at;
		}
	}
	return latest;
}

static bool check_clearance(ipm_device_table_t *table, const ipm_device_contract_t *contract,
			    const ipm_device_clearance_t *proof, uint64_t latest) {
	if (!latest) return !proof;
	if (!proof || proof->after_retirement != latest || !same_contract(contract, &proof->destination))
		return false;
	for (unsigned i = 0; i < IpmDeviceWords; i++) {
		if (proof->destination.members.words[i] != contract->members.words[i]) return false;
	}

	/* 他の割り当ての報告と、今回の初期化が未完了という報告を区別する。 */
	if (!proof->complete) ipm_device_invalidate(table, &contract->members);
	return proof->complete;
}

static const ipm_device_lease_t *issue(ipm_device_table_t *table,
		const ipm_device_contract_t *registered, const ipm_device_contract_t *observed,
		uint64_t now, uint16_t requester, const ipm_device_clearance_t *proof) {
	if (!registered || !observed) return NULL;

	ipm_device_lease_t *lease = lookup(table, registered->group);
	if (!lease || lease->phase != IpmDeviceIdle || lease->sequence == UINT64_MAX ||
	    !same_contract(registered, observed) || registered->expires <= now ||
	    registered->group.generation <= lease->contract.group.generation)
		return NULL;

	bool present = false;
	bool multiple = false;
	for (unsigned i = 0; i < IpmDeviceWords; ++i) {
		const uint64_t members = registered->members.words[i];
		const uint64_t unavailable = table->occupied.words[i] | table->invalidated.words[i];
		if (members != observed->members.words[i] || (members & unavailable))
			return NULL;
		if (!members) continue;
		multiple |= present || (members & (members - 1)) != 0;
		present = true;
	}
	if (!present) return NULL;

	/* mBoot の隔離単位と同じく、機能番号を除いたバスとデバイス番号で照合する。
	 * 停止中・隔離中もスロットと所有 VM の予約を維持する。 */
	for (unsigned i = 0; i < table->high_water; ++i) {
		const ipm_device_lease_t *other = &table->leases[i];
		if (other->phase == IpmDeviceIdle) continue;
		if (other->contract.driver.id == registered->driver.id ||
		    (requester && other->window_requester &&
		     (other->window_requester >> 3) == (requester >> 3)))
			return NULL;
	}

	const uint64_t latest = last_retirement(table, &registered->members);
	if (!check_clearance(table, registered, proof, latest)) return NULL;

	/* 停止完了前の遅延書き込みにも備え、受理した時点で過去の消去範囲と結ぶ。 */
	if (multiple) link_group(table, &registered->members);
	if (registered->group.id > table->high_water)
		table->high_water = (unsigned)registered->group.id;
	lease->contract = *registered;
	lease->sequence++;
	lease->window_requester = requester;
	lease->cleared_after = latest;
	lease->phase = IpmDeviceIssued;
	for (unsigned i = 0; i < IpmDeviceWords; ++i)
		table->occupied.words[i] |= lease->contract.members.words[i];
	return lease;
}

const ipm_device_lease_t *ipm_device_issue(ipm_device_table_t *table,
		const ipm_device_contract_t *registered, const ipm_device_contract_t *observed,
		uint64_t now) {
	return issue(table, registered, observed, now, 0, NULL);
}

const ipm_device_lease_t *ipm_device_reissue(ipm_device_table_t *table,
		const ipm_device_contract_t *registered, const ipm_device_contract_t *observed,
		const ipm_device_clearance_t *clearance, uint64_t now) {
	if (!clearance) return NULL;
	return issue(table, registered, observed, now, 0, clearance);
}

/* 各方式で照合済みの PCI 識別番号を、列挙位置と同時に予約する。 */
static const ipm_device_lease_t *bind_function(ipm_device_table_t *table, const uint8_t *frame,
		ipm_device_contract_t registered, ipm_device_access_t access, uint64_t expires) {
	const unsigned index = frame[2];
	registered.members.words[index / 64] = UINT64_C(1) << (index % 64);

	ipm_device_contract_t observed = registered;
	observed.driver.id = ipm_read_le32(frame + 12);
	observed.driver.generation = ipm_read_le64(frame + 16);
	observed.access = access;
	observed.expires = expires;
	return issue(table, &registered, &observed, 0, ipm_read_le16(frame + 4), NULL);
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

const ipm_device_lease_t *ipm_device_bind_data(ipm_device_table_t *table,
					      const uint8_t *frame, size_t size) {
	/* 署名済み構成から mBoot が渡す専用媒体。全 128 MiB が Data のみ。 */
	if (!table || !frame || size != 48 || frame[0] != 4 || frame[1] != IpmDataProfile || frame[3] != 1 ||
	    ipm_read_le16(frame + 4) != 0x18 || ipm_read_le16(frame + 6) != 0x1af4 ||
	    ipm_read_le16(frame + 8) != 0x1042 || ipm_read_le16(frame + 10) != 0 ||
	    ipm_read_le64(frame + 24) != 0 || ipm_read_le64(frame + 32) != IpmDataSectors ||
	    ipm_read_le32(frame + 40) != 1 || ipm_read_le32(frame + 44) != 1)
		return NULL;

	const ipm_device_contract_t registered = {
		.group = {1, 1}, .driver = {2, 1}, .profile = {IpmDataProfile, 1}, .expires = UINT64_MAX,
	};
	return bind_function(table, frame, registered, (ipm_device_access_t){0}, UINT64_MAX);
}

static ipm_device_access_t observed_access(const uint8_t *frame) {
	return (ipm_device_access_t) {
		.dma_bytes = ipm_read_le64(frame + 24),
		.mmio_bytes = ipm_read_le64(frame + 32),
		.bar = frame[40],
		.interrupts = frame[41],
		.dma_permissions = frame[42],
		.reset = frame[43],
		.mmio_offset = ipm_read_le32(frame + 44),
	};
}

/* 起動中に再割り当てしない、単一機能の PCI 資源窓。 */
static bool valid_window(const ipm_device_access_t *access, bool multiple) {
	if (multiple) {
		/* BAR 番号の欄は領域数、長さは全領域の合計。 */
		if (access->bar < 2 || access->bar > 6 || access->mmio_offset ||
		    access->mmio_bytes < 4096u * access->bar) return false;
	} else if (access->bar >= 6) return false;

	return access->dma_bytes && access->dma_bytes <= IpmDeviceMaxDmaBytes &&
	       access->mmio_bytes && access->mmio_offset < IpmDeviceMaxMmioBytes &&
	       access->mmio_bytes <= IpmDeviceMaxMmioBytes - access->mmio_offset &&
	       !(access->dma_bytes & 4095) && !(access->mmio_bytes & 4095) &&
	       !(access->mmio_offset & 4095) &&
	       access->interrupts >= 1 && access->interrupts <= IpmDeviceMaxInterrupts &&
	       access->dma_permissions == (IpmMemoryRead | IpmMemoryWrite) && !access->reset;
}

static bool window_contract(ipm_device_contract_t *contract, uint64_t profile,
			    const uint8_t *policy, const uint8_t *frame, size_t size) {
	/* 下位の機能数とは独立に、署名者が MSI 1 本を明示した場合だけ許可する。 */
	enum { SingleMsi = 1 << 6 };
	if (!policy || !frame || !size || size != ipm_window_bytes(policy[0]) ||
	    (profile != IpmDisplayProfile && profile != IpmInputProfile) ||
	    !ipm_window_group_valid(policy) || policy[1] != profile || (policy[2] && !ipm_discovered_input(policy)) ||
	    (policy[3] & ~SingleMsi) != 1 || ((policy[3] & SingleMsi) && policy[41] != 1) ||
	    ipm_read_le64(policy + 16) != 1)
		return false;

	/* Only the isolated xHCI input profile can bind a measured requester.
	 * The host reports one alias-free member. The lease retains the actual
	 * requester, inventory index, resource lengths and interrupt mode. */
	const bool discovered = ipm_discovered_input(policy);
	if (discovered) {
		const uint16_t rid = ipm_read_le16(frame + 4);
		const ipm_device_access_t limit = observed_access(policy);
		if (!rid || rid == UINT16_MAX || frame[3] != (policy[3] | 0x10) ||
		    !valid_window(&limit, false) || limit.bar || limit.mmio_offset ||
		    limit.interrupts != ((policy[3] & SingleMsi) ? 1 : 2) ||
		    ipm_read_le64(frame + 32) > limit.mmio_bytes || frame[41] > limit.interrupts)
			return false;
	}
	for (size_t i = 0; i < size; ++i) {
		if (i == 2 || ((policy[0] == 6 || policy[0] == 8) && i == 3)) continue;
		if (discovered && ((i >= 3 && i <= 5) || (i >= 32 && i < 40) || i == 41)) continue;
		if (frame[i] != policy[i]) return false;
	}

	const uint32_t expires = ipm_read_le32(policy + 8);
	if (!expires || expires > 86400000) return false;

	*contract = (ipm_device_contract_t){
		.group = {ipm_read_le16(policy + 6), 1},
		.driver = {ipm_read_le32(policy + 12), ipm_read_le64(policy + 16)},
		.profile = {policy[1], 1},
		.expires = expires,
		.access = observed_access(discovered ? frame : policy),
		.window_version = policy[0],
		.single_msi = (policy[3] & SingleMsi) != 0,
	};
	if (policy[0] == 6 || policy[0] == 8) {
		/* 下位 4 ビットは機能数。未定義ビットと共有リセットを拒否する。 */
		enum { NoAlias = 1 << 4, FunctionReset = 1 << 5 };
		if ((frame[3] & ~(NoAlias | FunctionReset)) != policy[3] || !(frame[3] & FunctionReset))
			return false;
		const uint16_t expected = ipm_read_le16(policy + 4);
		const uint16_t group = ipm_read_le16(policy + 6);
		const ipm_pci_member_t member = {
			.requester = ipm_read_le16(frame + 4), .index = frame[2],
			.reset_group = ipm_read_le16(frame + 6), .aliases_resolved = (frame[3] & NoAlias) != 0,
		};
		if (!ipm_pci_members(&contract->members, group, &expected, 1, &member, 1))
			return false;
	}
	if (policy[0] >= 7) {
		uint8_t present = 0;
		for (size_t i = 0; i < IpmBarDigestBytes; ++i) {
			contract->bar_digest[i] = policy[IpmDeviceWindowBytes + i];
			present |= contract->bar_digest[i];
		}
		if (!present) return false;
	}
	return valid_window(&contract->access, policy[0] >= 7);
}

static const ipm_device_lease_t *bind_window(ipm_device_table_t *table, uint8_t profile,
					     const uint8_t *policy, size_t policy_size,
					     const uint8_t *frame, size_t size) {
	ipm_device_contract_t contract;
	if (policy_size != size || !window_contract(&contract, profile, policy, frame, size))
		return NULL;

	return bind_function(table, frame, contract, observed_access(frame), ipm_read_le32(frame + 8));
}

bool ipm_device_recheck_window(const ipm_device_lease_t *lease, const uint8_t *policy,
			       const uint8_t *frame, size_t size, uint64_t elapsed_ms) {
	if (!lease || lease->phase != IpmDeviceIssued || !lease->sequence) return false;

	const ipm_device_contract_t *original = &lease->contract;
	ipm_device_contract_t current;
	if (!window_contract(&current, original->profile.id, policy, frame, size) ||
	    lease->window_requester != ipm_read_le16(frame + 4) ||
	    !same_contract(original, &current) || elapsed_ms >= original->expires)
		return false;

	const unsigned index = frame[2];
	current.members.words[index / 64] = UINT64_C(1) << (index % 64);
	for (unsigned i = 0; i < IpmDeviceWords; ++i) {
		if (original->members.words[i] != current.members.words[i]) return false;
	}
	return true;
}

/* 署名された用途と、起動処理が要求する用途を独立に照合する。 */
const ipm_device_lease_t *ipm_device_bind_window(ipm_device_table_t *table,
                                                const uint8_t *policy, size_t policy_size,
                                                const uint8_t *frame, size_t size) {
	return bind_window(table, IpmDisplayProfile, policy, policy_size, frame, size);
}

const ipm_device_lease_t *ipm_device_bind_input(ipm_device_table_t *table,
                                               const uint8_t *policy, size_t policy_size,
                                               const uint8_t *frame, size_t size) {
	return bind_window(table, IpmInputProfile, policy, policy_size, frame, size);
}

#ifdef IPM_TEST_QEMU_NVME
/* Only the disposable controller may access this VM's private RAM.
 * Neither the MSI-X table nor the pending bits belong to the driver. */
static const ipm_device_lease_t *bind_nvme(ipm_device_table_t *table, uint32_t owner,
					  const uint8_t *frame, size_t size) {
	if (!frame || size != IpmNvmeFrame || frame[0] != 3 || frame[1] != 2 || frame[3] != 1 ||
	    ipm_read_le16(frame + 6) != 0x1b36 || ipm_read_le16(frame + 8) != 0x10)
		return NULL;

	const uint16_t group = ipm_q35_group(ipm_read_le16(frame + 4));
	if (!group) return NULL;

	const ipm_device_contract_t registered = {
		.group = {group, 1},
		.driver = {owner, 1}, .profile = {2, 1}, .expires = 10000,
		.access = {
			.dma_bytes = IpmDeviceMaxDmaBytes, .mmio_bytes = 8192,
			.interrupts = 2, .dma_permissions = 3, .reset = 1,
		},
	};
	return bind_function(table, frame, registered, observed_access(frame), ipm_read_le16(frame + 10));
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
			/* この試行で確保した枠を戻しても、以前の失効記録は残す。 */
			const ipm_device_set_t invalidated = table->invalidated;
			*table = (ipm_device_table_t){.invalidated = invalidated};
			*batch = (ipm_nvme_batch_t){0};
			return false;
		}
	}
	batch->count = count;
	return true;
}

#endif

static ipm_device_lease_t *current(ipm_device_table_t *table, ipm_resource_ref_t group,
				   uint64_t sequence) {
	ipm_device_lease_t *lease = lookup(table, group);
	if (!lease || !matches(lease->contract.group, group) || lease->sequence != sequence)
		return NULL;
	return lease;
}

bool ipm_device_stop(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence) {
	ipm_device_lease_t *lease = current(table, group, sequence);
	if (!lease) return false;
	if (lease->phase == IpmDeviceStopping) return true;
	if (lease->phase != IpmDeviceIssued) return false;

	lease->phase = IpmDeviceStopping;
	return true;
}

static bool intersects(const ipm_device_set_t *a, const ipm_device_set_t *b) {
	for (unsigned i = 0; i < IpmDeviceWords; i++) {
		if (a->words[i] & b->words[i]) return true;
	}
	return false;
}

static bool contains_function(const ipm_device_set_t *set, unsigned index) {
	return (set->words[index / 64] & (UINT64_C(1) << (index % 64))) != 0;
}

static unsigned representative(const ipm_device_table_t *table, unsigned index) {
	const uint16_t label = table->cleared_with[index];
	return label ? label - 1u : index;
}

/* 現在の停止単位と過去の消去単位を同じ代表番号で追跡する。 */
static ipm_device_set_t affected_functions(const ipm_device_table_t *table,
					const ipm_device_set_t *members) {
	ipm_device_set_t labels = {0};
	ipm_device_set_t scope = {0};

	for (unsigned i = 0; i < IpmDeviceGroups; i++) {
		if (!contains_function(members, i)) continue;
		const unsigned label = representative(table, i);
		labels.words[label / 64] |= UINT64_C(1) << (label % 64);
	}

	for (unsigned i = 0; i < IpmDeviceGroups; i++) {
		if (contains_function(&labels, representative(table, i)))
			scope.words[i / 64] |= UINT64_C(1) << (i % 64);
	}
	return scope;
}

static void link_group(ipm_device_table_t *table, const ipm_device_set_t *members) {
	const ipm_device_set_t scope = affected_functions(table, members);
	uint16_t label = 0;

	for (unsigned i = 0; i < IpmDeviceGroups; i++) {
		if (!contains_function(&scope, i)) continue;
		if (!label) label = (uint16_t)(i + 1);
		table->cleared_with[i] = label;
	}
}

void ipm_device_invalidate(ipm_device_table_t *table, const ipm_device_set_t *affected) {
	if (!table) return;

	/* 世代やグループ番号が変わっても同じ機能の消去証拠を再利用させない。 */
	const bool unknown = !affected || !intersects(affected, affected);
	const ipm_device_set_t scope = unknown ? (ipm_device_set_t){0} :
		affected_functions(table, affected);
	for (unsigned i = 0; i < IpmDeviceWords; i++)
		table->invalidated.words[i] |= unknown ? UINT64_MAX : scope.words[i];

	for (unsigned i = 0; i < table->high_water; i++) {
		ipm_device_lease_t *lease = &table->leases[i];
		if (lease->phase != IpmDeviceIssued) continue;
		if (intersects(&lease->contract.members, &table->invalidated))
			lease->phase = IpmDeviceStopping;
	}
}

bool ipm_device_quarantine(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence) {
	ipm_device_lease_t *lease = current(table, group, sequence);
	if (!lease || lease->phase != IpmDeviceStopping) return false;

	ipm_device_invalidate(table, &lease->contract.members);
	lease->phase = IpmDeviceQuarantined;
	return true;
}

bool ipm_device_retire(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence,
		       uint32_t confirmed) {
	ipm_device_lease_t *lease = current(table, group, sequence);
	if (!lease || lease->phase != IpmDeviceStopping) return false;

	/* 起動時の PCI 割り当ては再利用せず、機能番号を隔離したままにする。 */
	if (lease->window_requester || table->retirement == UINT64_MAX ||
	    confirmed != IpmDeviceRetirementComplete ||
	    intersects(&lease->contract.members, &table->invalidated)) {
		ipm_device_quarantine(table, group, sequence);
		return false;
	}

	table->retirement++;
	for (unsigned i = 0; i < IpmDeviceWords; ++i) {
		const uint64_t members = lease->contract.members.words[i];
		for (uint64_t bits = members; bits; bits &= bits - 1)
			table->retired_at[64 * i + (unsigned)__builtin_ctzll(bits)] = table->retirement;
		table->occupied.words[i] &= ~members;
	}
	lease->phase = IpmDeviceIdle;
	return true;
}
