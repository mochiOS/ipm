/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/display.h"
#include "framework/test.h"

static uint8_t pixels[8192] __attribute__((aligned(4096)));
static const ipm_memory_backing_t backings[] = {
	{{1, 1}, (uintptr_t)pixels, sizeof(pixels)},
	{{2, 1}, (uintptr_t)pixels + 4096, 4096},
};
static ipm_frame_table_t frames;
static ipm_device_table_t devices;
static ipm_memory_policy_t memory;
static ipm_display_surface_t surface;
static ipm_display_mapping_t mapping;
static const ipm_device_lease_t *lease;

static void setup(void) {
	frames = (ipm_frame_table_t){0};
	devices = (ipm_device_table_t){0};
	memory = (ipm_memory_policy_t){.backings = backings, .backing_count = 2};
	mapping = (ipm_display_mapping_t){
		.producer = {1, 1}, .reader = {5, 1},
		.writer_rights = IpmMemoryRead | IpmMemoryWrite, .reader_rights = IpmMemoryRead,
	};
	surface = (ipm_display_surface_t){
		.producer = {1, 1}, .sequence = 1, .width = 31, .height = 33, .stride = 32,
		.pixels = {{7, 1}, 1, IpmMemoryRegion, IpmActive,
			   {.region = {{{1, 1}, 0, sizeof(pixels)}, {5, 1}, true}}},
	};
	const ipm_device_contract_t gpu = {
		.group = {2, 1}, .driver = {5, 1}, .profile = {IpmDisplayProfile, 1},
		.members = {{2}}, .expires = 100,
	};
	lease = ipm_device_issue(&devices, &gpu, &gpu, 0);
	Assert(lease);
}

static bool publish(uint64_t now) {
	return ipm_display_publish(&surface, &frames, &memory, lease, &mapping,
				   pixels, sizeof(pixels), now);
}

static void inventory(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		5, IpmDisplayProfile, 0, 1, 0x38, 0, 5, [8] = 100, [12] = 6, [16] = 1,
		[27] = 0x10, [33] = 0x80, [40] = 2, 2, 3,
	};
	uint8_t frame[sizeof(policy)];
	for (size_t i = 0; i < sizeof(policy); i++) frame[i] = policy[i];
	frame[2] = 7;
	devices = (ipm_device_table_t){0};
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), frame, sizeof(frame) - 1));
	for (size_t i = 0; i < sizeof(frame); i++) {
		if (i == 2) continue;
		frame[i] ^= 1;
		Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), frame, sizeof(frame)));
		frame[i] ^= 1;
	}
	const ipm_device_lease_t *bound =
		ipm_device_bind_window(&devices, policy, sizeof(policy), frame, sizeof(frame));
	Assert(bound && bound->contract.driver.id == 6 && bound->contract.access.bar == 2);
	Assert(bound->contract.expires == 100);
	/* 同じ機器でも予約後に検査方式を変更できない。 */
	policy[0] = frame[0] = 6;
	frame[3] = 0x31;
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 1));
	policy[0] = frame[0] = 5;
	frame[3] = 1;
	Assert(ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 99));
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 100));
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), UINT64_MAX));
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame) - 1, 0));

	/* 原本と観測値が同時に差し替わっても、予約当時の条件を動かさない。 */
	for (size_t i = 0; i < sizeof(frame); ++i) {
		frame[i] ^= 1;
		Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 0));
		policy[i] ^= 1;
		Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 0));
		policy[i] ^= 1;
		frame[i] ^= 1;
	}
	Assert(ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 99));
	Assert(bound->sequence == 1 && bound->phase == IpmDeviceIssued);
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), frame, sizeof(frame)));
}

static void signed_msi(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		5, IpmDisplayProfile, 0, 0x41, 0x30, 0, 4, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x10, [33] = 0x80, [40] = 0, 2, 3,
	};
	devices = (ipm_device_table_t){0};
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));

	policy[41] = 1;
	const ipm_device_lease_t *bound =
		ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy));
	Assert(bound && bound->contract.single_msi);
	Assert(ipm_device_recheck_window(bound, policy, policy, sizeof(policy), 1));

	policy[3] = 1;
	Assert(!ipm_device_recheck_window(bound, policy, policy, sizeof(policy), 2));
}

static void multiple_bars(void) {
	uint8_t policy[IpmDeviceWindowBytes + IpmBarDigestBytes] = {
		7, IpmDisplayProfile, 0, 1, 0x38, 0, 5, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x10, [33] = 0x80, [40] = 2, 2, 3,
	};
	uint8_t frame[sizeof(policy)];
	devices = (ipm_device_table_t){0};
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[48] = 42;
	for (size_t i = 0; i < sizeof(frame); ++i) frame[i] = policy[i];
	frame[2] = 6;
	for (size_t i = 48; i < sizeof(frame); ++i) {
		frame[i] ^= 1;
		Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), frame, sizeof(frame)));
		frame[i] ^= 1;
	}

	Assert(!ipm_device_bind_window(&devices, policy, 48, frame, 48));
	Assert(!devices.high_water);
	const ipm_device_lease_t *bound =
		ipm_device_bind_window(&devices, policy, sizeof(policy), frame, sizeof(frame));
	Assert(bound && ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 1));
	policy[79] = frame[79] = 1;
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 2));
	policy[79] = frame[79] = 0;
	policy[33] = frame[33] = 0x70;
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 2));
}

/* 署名と観測が一致しても、Q35 の機能番号と停止グループが違えば予約しない。 */
static void q35_window_groups(void) {
	uint8_t policy[IpmDeviceWindowBytes + IpmBarDigestBytes] = {
		5, IpmDisplayProfile, 0, 1, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x10, [33] = 0x80, [40] = 2, 2, 3, [48] = 42,
	};
	const uint8_t invalid[][2] = {{0x18, 1}, {0x38, 4}, {0x39, 5}, {0xf8, 29}};
	for (unsigned version = 5; version <= 7; version += 2) {
		devices = (ipm_device_table_t){0};
		policy[0] = (uint8_t)version;
		const size_t size = ipm_window_bytes(policy[0]);
		for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
			policy[4] = invalid[i][0];
			policy[6] = invalid[i][1];
			Assert(!ipm_device_bind_window(&devices, policy, size, policy, size));
			Assert(!devices.high_water && !devices.occupied.words[0]);
		}

		policy[4] = 0xf0;
		policy[6] = 28;
		const ipm_device_lease_t *bound = ipm_device_bind_window(&devices, policy, size, policy, size);
		Assert(bound && ipm_device_recheck_window(bound, policy, policy, size, 1));
	}
}

static void physical_input(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		6, IpmInputProfile, 0, 1, 0x3b, 2, 211, [8] = 100, [12] = 6, [16] = 1,
		[27] = 0x10, [33] = 0x80, [40] = 0, 2, 3,
	};
	uint8_t frame[sizeof(policy)];
	for (size_t i = 0; i < sizeof(policy); ++i) frame[i] = policy[i];
	devices = (ipm_device_table_t){0};
	frame[2] = 79;
	for (unsigned flags = 0; flags <= UINT8_MAX; ++flags) {
		if (flags == 0x31) continue;
		frame[3] = (uint8_t)flags;
		Assert(!ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame)));
	}
	Assert(!devices.high_water);
	frame[3] = 0x31;
	const ipm_device_lease_t *bound =
		ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame));
	Assert(bound && bound->contract.group.id == 211 && bound->window_requester == 0x23b);
	Assert(ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 1));
	frame[3] = 0x21;
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 1));
	frame[3] = 0x31;
	frame[2] = 12;
	Assert(!ipm_device_recheck_window(bound, policy, frame, sizeof(frame), 1));
}

static const ipm_device_lease_t *bind_physical(uint16_t requester, uint8_t index,
                                               uint8_t group, uint8_t owner) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		6, IpmInputProfile, 0, 1, (uint8_t)requester, (uint8_t)(requester >> 8), group,
		[8] = 100, [12] = owner, [16] = 1, [27] = 0x10, [33] = 0x80, [41] = 2, 3,
	};
	uint8_t frame[sizeof(policy)];
	for (size_t i = 0; i < sizeof(policy); ++i) frame[i] = policy[i];
	frame[2] = index;
	frame[3] = 0x31;
	return ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame));
}

static void physical_slot_ownership(void) {
	for (unsigned reverse = 0; reverse < 2; ++reverse) {
		devices = (ipm_device_table_t){0};
		const uint16_t first = reverse ? 0x23f : 0x238;
		const uint16_t peer = first ^ 7;
		const ipm_device_lease_t *bound = bind_physical(first, 0, 2, 5);
		Assert(bound);
		if (!bound) return;

		/* 別の列挙位置とグループ番号でも、同じスロットは分割しない。 */
		Assert(!bind_physical(peer, 255, 3, 6));
		Assert(ipm_device_stop(&devices, bound->contract.group, bound->sequence));
		Assert(!bind_physical(peer, 255, 3, 6));
		Assert(ipm_device_quarantine(&devices, bound->contract.group, bound->sequence));
		Assert(!bind_physical(peer, 255, 3, 6));
		Assert(devices.high_water == 2 && !devices.leases[2].sequence);

		/* 別バスの同じデバイス番号まで予約しない。 */
		Assert(bind_physical(peer + 0x100, 255, 3, 6));
	}
}

static void unregistered_profile(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		5, IpmDisplayProfile, 0, 1, 0x30, 0, 4, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x20, [33] = 0x10, [40] = 0, 2, 3,
	};
	devices = (ipm_device_table_t){0};

	/* 申請値と観測値が一致しても、未登録の方式に予約を発行しない。 */
	for (unsigned id = 0; id <= UINT8_MAX; id++) {
		if (id == IpmDisplayProfile) continue;
		policy[1] = (uint8_t)id;
		Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	}
	Assert(devices.high_water == 0);

	for (unsigned id = 0; id <= UINT8_MAX; id++) {
		if (id == IpmInputProfile) continue;
		policy[1] = (uint8_t)id;
		Assert(!ipm_device_bind_input(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	}
	Assert(devices.high_water == 0 && !devices.occupied.words[0]);

	policy[1] = IpmDisplayProfile;
	Assert(ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
}

/* 列挙位置を変えても、同じ PCI 機能を複数の VM へ割り当てない。 */
static void requester_exclusion(void) {
	const uint8_t data[IpmDeviceWindowBytes] = {
		4, 3, 9, 1, 0x18, 0, 0xf4, 0x1a, 0x42, 0x10, [12] = 2, [16] = 1,
		[34] = 4, [40] = 1, [44] = 1,
	};
	uint8_t display[IpmDeviceWindowBytes] = {
		6, IpmDisplayProfile, 0, 1, 0x18, 0, 3, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x20, [33] = 0x40, [40] = 4, 2, 3,
	};
	/* 実機形式で同じ要求元を異なる署名グループに指定し、予約順も逆にして確認する。 */
	uint8_t frame[sizeof(display)];
	for (size_t i = 0; i < sizeof(display); ++i) frame[i] = display[i];
	frame[3] = 0x31;
	devices = (ipm_device_table_t){0};
	const ipm_device_lease_t *storage = ipm_device_bind_data(&devices, data, sizeof(data));
	Assert(storage);
	if (!storage) return;

	Assert(!ipm_device_bind_window(&devices, display, sizeof(display), frame, sizeof(frame)));
	Assert(ipm_device_stop(&devices, storage->contract.group, storage->sequence));
	Assert(!ipm_device_bind_window(&devices, display, sizeof(display), frame, sizeof(frame)));
	Assert(ipm_device_quarantine(&devices, storage->contract.group, storage->sequence));
	Assert(!ipm_device_bind_window(&devices, display, sizeof(display), frame, sizeof(frame)));
	Assert(devices.high_water == 1 && !devices.leases[2].sequence);
	Assert(devices.occupied.words[0] == (UINT64_C(1) << 9));

	devices = (ipm_device_table_t){0};
	Assert(ipm_device_bind_window(&devices, display, sizeof(display), frame, sizeof(frame)));
	Assert(!ipm_device_bind_data(&devices, data, sizeof(data)));
	Assert(!devices.leases[0].sequence && devices.occupied.words[0] == 1);
}

static void separate_input(void) {
	uint8_t display[IpmDeviceWindowBytes] = {
		5, IpmDisplayProfile, 0, 1, 0x28, 0, 3, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x20, [33] = 0x40, [40] = 4, 2, 3,
	};
	uint8_t input[IpmDeviceWindowBytes] = {
		5, IpmInputProfile, 0, 1, 0x30, 0, 4, [8] = 100, [12] = 6, [16] = 1,
		[27] = 0x10, [33] = 0x40, [40] = 4, 2, 3,
	};
	devices = (ipm_device_table_t){0};
	Assert(!ipm_device_bind_input(&devices, display, sizeof(display), display, sizeof(display)));
	Assert(!ipm_device_bind_window(&devices, input, sizeof(input), input, sizeof(input)));
	Assert(!devices.high_water);
	Assert(ipm_device_bind_window(&devices, display, sizeof(display), display, sizeof(display)));

	/* 同じ列挙位置・同じ VM・同じグループはそれぞれ単独でも拒否する。 */
	uint8_t frame[sizeof(input)];
	for (size_t i = 0; i < sizeof(input); i++) frame[i] = input[i];
	Assert(!ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame)));
	frame[2] = 1;
	input[4] = frame[4] = display[4];
	Assert(!ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame)));
	Assert(devices.high_water == 3 && !devices.leases[3].sequence);
	input[4] = frame[4] = 0x30;
	input[12] = frame[12] = 5;
	Assert(!ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame)));
	input[12] = frame[12] = 6;
	input[6] = frame[6] = 3;
	Assert(!ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame)));
	input[6] = frame[6] = 4;

	for (size_t i = 0; i < sizeof(frame); i++) {
		if (i == 2) continue;
		frame[i] ^= 1;
		Assert(!ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame)));
		frame[i] ^= 1;
	}
	const ipm_device_lease_t *bound =
		ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame));
	Assert(bound && bound->contract.profile.id == IpmInputProfile);
	Assert(!ipm_device_bind_input(&devices, input, sizeof(input), frame, sizeof(frame)));
}

static void invalid_contract(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		5, IpmDisplayProfile, 0, 1, 0x30, 0, 4, [8] = 100, [12] = 5, [16] = 1,
		[27] = 0x20, [33] = 0x10, [40] = 0, 2, 3,
	};
	devices = (ipm_device_table_t){0};
	const size_t fields[] = {2, 24, 32, 43, 44};
	for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); i++) {
		policy[fields[i]] = 1;
		Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
		policy[fields[i]] = 0;
	}
	/* DMA とレジスタの各上限から 1 ページだけはみ出す契約を拒否する。 */
	policy[25] = 0x10;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[25] = 0;
	policy[34] = 4;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[34] = 0;

	/* 長さは 1 ページのまま、末尾の次のページから開始する。 */
	policy[46] = 4;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[46] = 0;
	policy[45] = 0xf0;
	policy[46] = 3;
	policy[33] = 0x20;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[33] = 0x10;
	policy[45] = policy[46] = 0;

	/* mBoot の割り込み表に収まらない本数は、署名済みでも受け付けない。 */
	policy[41] = 0;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[41] = IpmDeviceMaxInterrupts + 1;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	Assert(devices.high_water == 0);

	policy[41] = IpmDeviceMaxInterrupts;
	policy[16] = 2;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	policy[16] = 1;
	policy[40] = 6;
	Assert(!ipm_device_bind_window(&devices, policy, sizeof(policy), policy, sizeof(policy)));
}

static void layout(void) {
	setup();
	surface.width = 33;
	Assert(!publish(1));
	surface.width = 31;
	surface.height = 32;
	Assert(!publish(1));
	surface.height = UINT32_MAX;
	surface.stride = UINT32_MAX;
	Assert(!publish(1));
	Assert(!memory.allocation);
}

static void owner(void) {
	setup();
	surface.producer.generation = mapping.producer.generation = 2;
	Assert(!publish(1));
	surface.producer.generation = mapping.producer.generation = 1;

	surface.pixels.value.region.reader.generation++;
	Assert(!publish(1));
	surface.pixels.value.region.reader.generation--;
	surface.sequence++;
	Assert(!publish(1));
	surface.sequence--;
	Assert(!publish(100));
	Assert(ipm_device_stop(&devices, lease->contract.group, lease->sequence));
	Assert(!publish(1));
	Assert(!memory.allocation);
}

static void input_cannot_read_pixels(void) {
	setup();
	ipm_device_lease_t input = *lease;
	input.contract.profile.id = IpmInputProfile;
	lease = &input;
	Assert(!publish(1));
	Assert(!memory.allocation && !surface.issued);
	lease = NULL;
}

static void permissions(void) {
	setup();
	mapping.reader_rights |= IpmMemoryWrite;
	Assert(!publish(1));
	mapping.reader_rights = IpmMemoryRead | IpmMemoryExecute;
	Assert(!publish(1));
	mapping.reader_rights = IpmMemoryRead;
	mapping.writer_rights |= IpmMemoryExecute;
	Assert(!publish(1));
	mapping.writer_rights = IpmMemoryRead | IpmMemoryWrite;
	mapping.producer.generation++;
	Assert(!publish(1));
	mapping.producer.generation--;
	mapping.reader.id++;
	Assert(!publish(1));
	Assert(!memory.allocation);
}

static void overlapping_dma(void) {
	setup();
	ipm_frame_ticket_t ticket;
	const ipm_frame_plan_t dma = {{3, 1}, 1, IpmDmaWrite, {{2, 1}, 0, 4096}};
	Assert(ipm_frame_reserve(&frames, &memory, &dma, 1, &ticket));
	Assert(!publish(1));
	Assert(!memory.allocation);
}

static void exclusive(void) {
	setup();
	pixels[8191] = 1;
	Assert(!publish(1));
	pixels[8191] = 0;
	Assert(publish(1));
	Assert(memory.allocation && memory.allocation->reader.id == 5);
	Assert(!publish(1));

	ipm_frame_ticket_t ticket;
	ipm_frame_plan_t alias = {{3, 1}, 1, IpmDmaWrite, {{2, 1}, 0, 4096}};
	Assert(!ipm_frame_reserve(&frames, &memory, &alias, 1, &ticket));
	alias.mode = IpmCpuExecute;
	Assert(!ipm_frame_reserve(&frames, &memory, &alias, 1, &ticket));
}

static void discovered_input(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		5, IpmInputProfile, 0x30, 1, 255, 255, 5, [8] = 100, [12] = 6, [16] = 1,
		[27] = 8, [34] = 4, [40] = 0, 2, 3,
	};
	uint8_t frame[sizeof(policy)];
	for (size_t i = 0; i < sizeof(policy); ++i) frame[i] = policy[i];
	frame[2] = 7;
	frame[4] = 3;
	frame[5] = 11;
	devices = (ipm_device_table_t){0};
	Assert(!ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame)));
	frame[3] |= 0x10;
	frame[34] = 5;
	Assert(!ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame)));
	frame[34] = 0;
	frame[33] = 64;
	frame[41] = 1;
	const ipm_device_lease_t *lease = ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame));
	Assert(lease && ipm_device_recheck_window(lease, policy, frame, sizeof(frame), 1));
	frame[4]++;
	Assert(!ipm_device_recheck_window(lease, policy, frame, sizeof(frame), 1));
	frame[4]--;
	frame[33] = 32;
	Assert(!ipm_device_recheck_window(lease, policy, frame, sizeof(frame), 1));
}

static void independent_discovered_inputs(void) {
	uint8_t a[IpmDeviceWindowBytes] = {
		5, IpmInputProfile, 0x30, 1, 255, 255, 4, [8] = 100, [12] = 5, [16] = 1,
		[27] = 8, [34] = 4, [41] = 2, 3,
	};
	uint8_t b[sizeof(a)], observed[sizeof(a)];
	for (size_t i = 0; i < sizeof(a); i++) b[i] = observed[i] = a[i];
	b[6] = 5;
	b[12] = 6;
	observed[2] = 8;
	observed[3] |= 0x10;
	observed[4] = 0x68;
	observed[5] = 0;
	devices = (ipm_device_table_t){0};
	Assert(ipm_device_bind_input(&devices, a, sizeof(a), observed, sizeof(a)));
	observed[2]++;
	observed[6] = b[6];
	observed[12] = b[12];
	Assert(!ipm_device_bind_input(&devices, b, sizeof(b), observed, sizeof(b)));
	observed[4]++;
	Assert(!ipm_device_bind_input(&devices, b, sizeof(b), observed, sizeof(b)));
	observed[4] = 0xa0;
	Assert(ipm_device_bind_input(&devices, b, sizeof(b), observed, sizeof(b)));
}

int main(void) {
	RunTest(independent_discovered_inputs);
	discovered_input();
	RunTest(inventory);
	RunTest(q35_window_groups);
	RunTest(physical_input);
	RunTest(physical_slot_ownership);
	RunTest(multiple_bars);
	RunTest(signed_msi);
	RunTest(requester_exclusion);
	RunTest(separate_input);
	RunTest(invalid_contract);
	RunTest(unregistered_profile);
	RunTest(layout);
	RunTest(owner);
	RunTest(input_cannot_read_pixels);
	RunTest(permissions);
	RunTest(overlapping_dma);
	RunTest(exclusive);
	return ipm_test_end();
}
