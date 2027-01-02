/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/input.h"
#include "../src/memory_claim.h"
#include "../src/display.h"
#include "../src/device_review.h"
#include "framework/test.h"

static uint8_t page[IpmInputBytes] __attribute__((aligned(4096)));
static const ipm_memory_backing_t backing = {{8, 1}, (uintptr_t)page, sizeof(page)};
static ipm_frame_table_t frames;
static ipm_device_table_t devices;
static ipm_memory_policy_t memory;
static ipm_input_channel_t channel;
static ipm_input_mapping_t mapping;
static const ipm_device_lease_t *lease;

static void setup(void) {
	frames = (ipm_frame_table_t){0};
	devices = (ipm_device_table_t){0};
	memory = (ipm_memory_policy_t){.backings = &backing, .backing_count = 1};
	mapping = (ipm_input_mapping_t){
		.driver = {6, 1}, .system = {1, 1},
		.driver_rights = IpmMemoryRead | IpmMemoryWrite, .system_rights = IpmMemoryRead,
	};
	channel = (ipm_input_channel_t){
		.system = mapping.system, .sequence = 1,
		.reports = {{8, 1}, 1, IpmMemoryRegion, IpmActive,
			    {.region = {{{8, 1}, 0, sizeof(page)}, mapping.system, true}}},
	};
	const ipm_device_contract_t device = {
		.group = {4, 1}, .driver = {6, 1}, .profile = {IpmInputProfile, 1},
		.members = {{8}}, .expires = 100,
	};
	lease = ipm_device_issue(&devices, &device, &device, 0);
	Assert(lease);
}

static bool publish(uint64_t now) {
	return ipm_input_publish(&channel, &frames, &memory, lease, &mapping,
				 page, sizeof(page), now);
}

static void reservation(void) {
	uint8_t policy[IpmDeviceWindowBytes] = {
		5, IpmInputProfile, 0, 1, 0x30, 0, 4, [12] = 6, [16] = 1,
		[27] = 0x10, [33] = 0x40, [40] = 4, 2, 3,
	};
	devices = (ipm_device_table_t){0};
	Assert(!ipm_device_bind_input(&devices, policy, sizeof(policy), policy, sizeof(policy)));

	/* 24 時間を 1 ミリ秒でも超える期限は、署名と実測が一致しても拒否する。 */
	policy[8] = 1;
	policy[9] = 0x5c;
	policy[10] = 0x26;
	policy[11] = 0x05;
	Assert(!ipm_device_bind_input(&devices, policy, sizeof(policy), policy, sizeof(policy)));
	Assert(!devices.high_water);

	policy[8] = 0;
	uint8_t frame[sizeof(policy)];
	for (size_t i = 0; i < sizeof(frame); ++i) frame[i] = policy[i];
	frame[2] = 255;
	lease = ipm_device_bind_input(&devices, policy, sizeof(policy), frame, sizeof(frame));
	Assert(lease && lease->contract.expires == 86400000);
	Assert(ipm_device_recheck_window(lease, policy, frame, sizeof(frame), 86399999));
	Assert(!ipm_device_recheck_window(lease, policy, frame, sizeof(frame), 86400000));

	ipm_device_lease_t extra = *lease;
	extra.contract.members.words[0] = 1;
	Assert(!ipm_device_recheck_window(&extra, policy, frame, sizeof(frame), 0));
	Assert(ipm_device_stop(&devices, lease->contract.group, lease->sequence));
	Assert(!ipm_device_recheck_window(lease, policy, frame, sizeof(frame), 0));

	devices = (ipm_device_table_t){0};
	policy[8] = 1;
	policy[9] = policy[10] = policy[11] = 0;
	lease = ipm_device_bind_input(&devices, policy, sizeof(policy), policy, sizeof(policy));
	Assert(lease && lease->contract.expires == 1);
	Assert(ipm_device_recheck_window(lease, policy, policy, sizeof(policy), 0));
	Assert(!ipm_device_recheck_window(lease, policy, policy, sizeof(policy), 1));
}

static void mapping_plans(void) {
	setup();
	const ipm_device_contract_t gpu = {
		.group = {3, 1}, .driver = {5, 1}, .profile = {IpmDisplayProfile, 1},
		.members = {{4}}, .expires = 100,
	};
	const ipm_device_lease_t *display = ipm_device_issue(&devices, &gpu, &gpu, 0);
	uint8_t plans[48] = {
		1, [4] = 3, [8] = 5, [12] = 1, [18] = 0x30,
		[24] = 1, [28] = 1, [32] = 6, [36] = 3, [41] = 0x10,
	};
	const size_t bytes = 3 * 1024 * 1024;
	Assert(ipm_input_check_plans(plans, sizeof(plans), display, lease, bytes));
	Assert(!ipm_input_check_plans(plans, sizeof(plans) - 1, display, lease, bytes));
	Assert(!ipm_input_check_plans(plans, sizeof(plans), lease, display, bytes));
	for (size_t i = 0; i < sizeof(plans); i++) {
		plans[i] ^= 1;
		Assert(!ipm_input_check_plans(plans, sizeof(plans), display, lease, bytes));
		plans[i] ^= 1;
	}
}

static void review_time(uint8_t *request, uint64_t ms) {
	for (size_t i = 0; i < 8; ++i) request[8 + i] = (uint8_t)(ms >> (8 * i));
}

/* 新しい申請と実測が一致しても、初回の契約から変わった条件では更新しない。 */
static void changed_window(uint8_t *request, size_t offset, const ipm_device_lease_t *display,
			   size_t bytes, ipm_device_review_t last) {
	const size_t span = IpmDeviceWindowBytes;

	for (size_t i = 0; i < span; ++i) {
		request[offset + i] ^= 1;
		request[offset + span + i] ^= 1;
		Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
		Assert(last.serial == 1 && last.elapsed_ms == 5000);
		request[offset + i] ^= 1;
		request[offset + span + i] ^= 1;
	}
}

static void changed_reservation(const uint8_t *request, const ipm_device_lease_t *display,
				size_t bytes, ipm_device_review_t last, ipm_memory_backing_t *screen) {
	ipm_device_lease_t replacement = *lease;
	replacement.sequence++;
	Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, &replacement, bytes));

	screen->base += 4096;
	Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
	screen->base -= 4096;
	memory.gate_closed = true;
	Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
	memory.gate_closed = false;
	memory.quarantined = true;
	Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
	memory.quarantined = false;

	for (size_t i = 0; i < 2; i++) {
		ipm_frame_slot_t *slot = &frames.slots[i];
		ipm_frame_slot_t saved = *slot;
		slot->ticket.sequence++;
		Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
		*slot = saved;
		slot->reader.generation++;
		Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
		*slot = saved;
		slot->writer.id++;
		Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
		*slot = saved;
		slot->writer.generation++;
		Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
		*slot = saved;
		slot->closing = true;
		Assert(!ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
		*slot = saved;
	}

	Assert(last.serial == 1 && last.elapsed_ms == 5000);
	Assert(ipm_device_review(&last, request, IpmDeviceReviewBytes, display, lease, bytes));
}

static void review_pair(void) {
	setup();
	devices = (ipm_device_table_t){0};
	uint8_t request[IpmDeviceReviewBytes] = {
		1,
		[16] = 5, IpmInputProfile, 0, 1, 0x30, 0, 4, [24] = 0x20, 0x4e, [28] = 6, [32] = 1,
		[43] = 0x10, [49] = 0x40, [56] = 4, 2, 3,
		[112] = 5, IpmInputProfile, 0, 1, 0x38, 0, 5, [120] = 0x20, 0x4e, [124] = 7, [128] = 1,
		[139] = 0x10, [145] = 0x40, [152] = 0, 2, 3,
		[208] = 1, [212] = 1, [216] = 6, [220] = 3, [225] = 0x10,
		[232] = 1, [236] = 1, [240] = 7, [244] = 3, [249] = 0x10,
		[IpmDeviceReviewBody] = 43,
	};
	review_time(request, 5000);
	const size_t span = IpmDeviceWindowBytes;
	for (size_t i = 0; i < span; ++i) {
		request[64 + i] = request[16 + i];
		request[160 + i] = request[112 + i];
	}
	request[66] = 7;
	request[162] = 8;
	lease = ipm_device_bind_input(&devices, request + 16, span, request + 64, span);
	const ipm_device_lease_t *other = ipm_device_bind_input(&devices, request + 112, span, request + 160, span);
	Assert(lease && other);
	if (!lease || !other) return;

	static uint8_t events[IpmInputBytes] __attribute__((aligned(4096)));
	const ipm_memory_backing_t source = {{9, 1}, (uintptr_t)events, sizeof(events)};
	ipm_memory_policy_t region = {.backings = &source, .backing_count = 1};
	ipm_input_mapping_t second = mapping;
	second.driver.id = 7;
	ipm_input_channel_t extra = {
		.system = second.system, .sequence = other->sequence,
		.reports = {{9, 1}, 1, IpmMemoryRegion, IpmActive,
			    {.region = {{{9, 1}, 0, sizeof(events)}, second.system, true}}},
	};
	channel.sequence = lease->sequence;
	Assert(publish(0));
	Assert(ipm_input_publish(&extra, &frames, &region, other, &second, events, sizeof(events), 0));

	ipm_device_review_t last = {.boot_epoch = 43};
	Assert(ipm_device_record_share(&last.input, &memory, lease, sizeof(page)));
	Assert(!ipm_input_review_pair(&last, request, sizeof(request), lease, other));
	Assert(ipm_device_record_share(&last.second_input, &region, other, sizeof(events)));
	Assert(!ipm_input_review_pair(&last, request, sizeof(request), other, lease));
	Assert(!ipm_input_review_pair(&last, request, sizeof(request), lease, lease));
	Assert(!ipm_device_review(&last, request, sizeof(request), NULL, lease, 0));
	for (size_t i = 16; i < IpmDeviceReviewBody; ++i) {
		request[i] ^= 1;
		Assert(!ipm_input_review_pair(&last, request, sizeof(request), lease, other));
		request[i] ^= 1;
	}
	Assert(!last.serial && !last.elapsed_ms);
	Assert(ipm_input_review_pair(&last, request, sizeof(request), lease, other));
	Assert(!ipm_input_review_pair(&last, request, sizeof(request), lease, other));
}

static void review(void) {
	/* 表示・入力ともに 20,000 ms で失効する。 */
	uint8_t request[IpmDeviceReviewBytes] = {
		1,
		[16] = 5, IpmDisplayProfile, 0, 1, 0x28, 0, 3, [24] = 0x20, 0x4e, [28] = 5, [32] = 1,
		[43] = 0x10, [49] = 0x80, [56] = 2, 2, 3,
		[112] = 5, IpmInputProfile, 0, 1, 0x30, 0, 4, [120] = 0x20, 0x4e, [124] = 6, [128] = 1,
		[139] = 0x10, [145] = 0x40, [152] = 4, 2, 3,
		[208] = 1, [212] = 3, [216] = 5, [220] = 1, [226] = 0x30,
		[232] = 1, [236] = 1, [240] = 6, [244] = 3, [249] = 0x10,
		[IpmDeviceReviewBody] = 43,
	};
	review_time(request, 5000);

	enum { bytes = 3 * 1024 * 1024 };
	const size_t span = IpmDeviceWindowBytes;
	for (size_t i = 0; i < span; ++i) {
		request[64 + i] = request[16 + i];
		request[160 + i] = request[112 + i];
	}
	request[66] = 7;
	request[162] = 8;

	setup();
	devices = (ipm_device_table_t){0};
	const ipm_device_lease_t *display =
		ipm_device_bind_window(&devices, request + 16, span, request + 64, span);
	lease = ipm_device_bind_input(&devices, request + 112, span, request + 160, span);
	Assert(display && lease);

	static uint8_t pixels[bytes] __attribute__((aligned(4096)));
	ipm_memory_backing_t screen = {{7, 1}, (uintptr_t)pixels, bytes};
	ipm_memory_policy_t video = {.backings = &screen, .backing_count = 1};
	const ipm_display_mapping_t plan = {
		.producer = {1, 1}, .reader = {5, 1},
		.writer_rights = IpmMemoryRead | IpmMemoryWrite, .reader_rights = IpmMemoryRead};
	ipm_display_surface_t surface = {
		.producer = plan.producer, .sequence = display->sequence, .width = 1024, .height = 768, .stride = 1024,
		.pixels = {{9, 1}, 1, IpmMemoryRegion, IpmActive, {.region = {{{7, 1}, 0, bytes}, plan.reader, true}}}};
	Assert(ipm_display_publish(&surface, &frames, &video, display, &plan, pixels, bytes, 0));
	channel.sequence = lease->sequence;
	Assert(publish(0));

	ipm_device_review_t live = {.boot_epoch = 43};
	uint8_t hid[IpmDeviceReviewBytes] = {0};
	hid[0] = 1;
	hid[IpmDeviceReviewBody] = 43;
	for (size_t i = 0; i < 2 * span; ++i) hid[16 + i] = request[112 + i];
	for (size_t i = 0; i < IpmInputPlanBytes; ++i) hid[112 + i] = request[232 + i];
	review_time(hid, 5000);
	Assert(!ipm_device_review(&live, hid, sizeof(hid), NULL, lease, 0));
	Assert(ipm_device_record_share(&live.input, &memory, lease, IpmInputBytes));
	Assert(!ipm_device_review(&live, hid, sizeof(hid), NULL, NULL, 0));
	Assert(!ipm_device_review(&live, hid, sizeof(hid), NULL, lease, bytes));
	Assert(!ipm_device_review(&live, request, sizeof(request), NULL, lease, 0));
	for (size_t i = 16; i < IpmDeviceReviewBody; ++i) {
		hid[i] ^= 1;
		Assert(!ipm_device_review(&live, hid, sizeof(hid), NULL, lease, 0));
		hid[i] ^= 1;
	}
	Assert(ipm_device_review(&live, hid, sizeof(hid), NULL, lease, 0));
	Assert(!ipm_device_review(&live, hid, sizeof(hid), NULL, lease, 0));

	ipm_device_review_t last = {0};
	Assert(ipm_device_record_share(&last.display, &video, display, bytes));
	Assert(!ipm_device_record_share(&last.display, &video, display, bytes));
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	last.boot_epoch = 44;
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	Assert(!last.serial && !last.elapsed_ms && last.boot_epoch == 44);
	last.boot_epoch = 43;
	uint8_t single[IpmDeviceReviewBytes] = {[IpmDeviceReviewBody] = 43};
	for (size_t i = 0; i < 112; ++i) single[i] = request[i];
	for (size_t i = 0; i < 24; ++i) single[112 + i] = request[208 + i];
	review_time(single, 4999);
	Assert(!ipm_device_review(&last, single, sizeof(single), display, NULL, bytes));
	review_time(single, 10000);
	Assert(!ipm_device_review(&last, single, sizeof(single), display, NULL, bytes));
	review_time(single, 5000);

	/* 表示だけでも mBoot が送る固定長の末尾まで検査する。 */
	Assert(!ipm_device_review(&last, single, 112, display, NULL, bytes));
	Assert(!ipm_device_review(&last, single, 136, display, NULL, bytes));
	Assert(!ipm_device_review(&last, single, sizeof(single) - 1, display, NULL, bytes));
	Assert(!ipm_device_review(&last, request, sizeof(request), display, NULL, bytes));
	uint8_t oversized[IpmDeviceReviewBytes + 1] = {0};
	for (size_t i = 0; i < sizeof(single); ++i) oversized[i] = single[i];
	Assert(!ipm_device_review(&last, oversized, sizeof(oversized), display, NULL, bytes));
	Assert(ipm_device_review(&last, single, sizeof(single), display, NULL, bytes));

	ipm_display_buffer_t buffer = {0, 4096, 9000, IpmScanout};
	ipm_display_isolation_t proof = {
		.boot_epoch = 43, .serial = 1, .sequence = display->sequence,
		.requester = display->window_requester, .bytes = 4096, .expires = 9000,
		.purpose = IpmScanout, .permissions = IpmMemoryRead,
		.exclusive = true, .remapped = true, .interrupts_isolated = true,
	};
	Assert(ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 5000));
	Assert(!ipm_display_buffer_check(&last, display, plan.producer, &buffer, &proof, 5000));
	Assert(!ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 9000));
	proof.remapped = false;
	Assert(!ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 5000));
	proof.remapped = true;
	proof.permissions |= IpmMemoryWrite;
	Assert(!ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 5000));
	buffer.purpose = proof.purpose = IpmRenderTarget;
	Assert(ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 5000));
	buffer.offset = proof.offset = UINT64_MAX - 4095;
	Assert(!ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 5000));
	buffer.offset = proof.offset = 0;
	proof.serial++;
	Assert(!ipm_display_buffer_check(&last, display, plan.reader, &buffer, &proof, 5000));

	single[0] = 2;
	review_time(single, 10000);
	for (size_t i = 112; i < sizeof(single); ++i) {
		single[i] ^= 1;
		Assert(!ipm_device_review(&last, single, sizeof(single), display, NULL, bytes));
		Assert(last.serial == 1 && last.elapsed_ms == 5000);
		single[i] ^= 1;
	}
	Assert(ipm_device_review(&last, single, sizeof(single), display, NULL, bytes));

	last = (ipm_device_review_t){.boot_epoch = 43, .display = last.display};
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	Assert(ipm_device_record_share(&last.input, &memory, lease, IpmInputBytes));
	last.input.lease.contract.driver.generation++;
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	Assert(!last.serial && !last.elapsed_ms);
	last.input.lease.contract.driver.generation--;
	Assert(!ipm_device_review(&last, request, IpmDeviceReviewBody, display, lease, bytes));
	Assert(!ipm_device_review(&last, request, 255, display, lease, bytes));
	Assert(ipm_device_review(&last, request, sizeof(request), display, lease, bytes));

	review_time(request, 10000);
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	request[0] = 3;
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));

	request[0] = 2;
	const uint64_t invalid[] = {4999, 5000, 9999, 15000, 20000};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
		review_time(request, invalid[i]);
		Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
		Assert(last.serial == 1 && last.elapsed_ms == 5000);
	}

	review_time(request, 14999);
	/* 共有内容の更新は予約変更ではない。 */
	pixels[0] = 1;
	page[sizeof(page) - 1] = 1;
	changed_reservation(request, display, bytes, last, &screen);
	pixels[0] = 0;
	page[sizeof(page) - 1] = 0;

	changed_window(request, 16, display, bytes, last);
	changed_window(request, 16 + 2 * span, display, bytes, last);

	/* 両機器の申請と実測で同時に 1 ms 延長しても、署名済みの期限を維持する。 */
	for (size_t i = 0; i < 4; ++i) request[24 + i * span]++;
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	Assert(last.serial == 1 && last.elapsed_ms == 5000);
	for (size_t i = 0; i < 4; ++i) request[24 + i * span]--;

	for (size_t i = 16; i < sizeof(request); ++i) {
		request[i] ^= 1;
		Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
		Assert(last.serial == 1 && last.elapsed_ms == 5000);
		request[i] ^= 1;
	}
	Assert(ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	Assert(last.serial == 2 && last.elapsed_ms == 14999);

	request[0] = 3;
	review_time(request, 20000);
	Assert(!ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
	review_time(request, 19999);
	Assert(ipm_device_review(&last, request, sizeof(request), display, lease, bytes));
}

static void endpoints(void) {
	setup();
	mapping.driver.generation++;
	Assert(!publish(1));
	mapping.driver.generation--;
	mapping.system.id++;
	Assert(!publish(1));
	mapping.system.id--;

	mapping.system.generation = channel.system.generation = 2;
	channel.reports.value.region.reader = channel.system;
	Assert(!publish(1));
	mapping.system.generation = channel.system.generation = 1;
	channel.reports.value.region.reader = channel.system;

	channel.reports.value.region.reader.generation++;
	Assert(!publish(1));
	channel.reports.value.region.reader.generation--;
	channel.sequence++;
	Assert(!publish(1));
	channel.sequence--;
	Assert(!publish(100));
	Assert(ipm_device_stop(&devices, lease->contract.group, lease->sequence));
	Assert(!publish(1));
	Assert(!channel.issued && !memory.allocation);
}

static void one_way(void) {
	setup();
	for (unsigned rights = 0; rights < 8; rights++) {
		mapping.system_rights = rights;
		if (rights != IpmMemoryRead) Assert(!publish(1));
	}
	mapping.system_rights = IpmMemoryRead;
	for (unsigned rights = 0; rights < 8; rights++) {
		mapping.driver_rights = rights;
		if (rights != (IpmMemoryRead | IpmMemoryWrite)) Assert(!publish(1));
	}
	mapping.driver_rights = IpmMemoryRead | IpmMemoryWrite;
	Assert(!channel.issued && !memory.allocation);
	Assert(publish(1));
	Assert(memory.allocation && memory.allocation->reader.id == 1);
	Assert(memory.allocation->writer.id == 6 && memory.allocation->writer.generation == 1);
	Assert(!ipm_memory_check_window(&memory, &channel.reports));
	Assert(!memory.quarantined);
	Assert(!publish(1));
}

static void exclusive(void) {
	setup();
	page[sizeof(page) - 1] = 1;
	Assert(!publish(1));
	page[sizeof(page) - 1] = 0;
	Assert(!channel.issued && !memory.allocation);

	ipm_frame_ticket_t ticket;
	ipm_frame_plan_t alias = {{3, 1}, 1, IpmDmaWrite, {{8, 1}, 0, sizeof(page)}};
	Assert(ipm_frame_reserve(&frames, &memory, &alias, 1, &ticket));
	Assert(!publish(1));

	setup();
	Assert(publish(1));
	Assert(!ipm_frame_reserve(&frames, &memory, &alias, 1, &ticket));
	alias.mode = IpmCpuExecute;
	Assert(!ipm_frame_reserve(&frames, &memory, &alias, 1, &ticket));
}

int main(void) {
	RunTest(reservation);
	RunTest(mapping_plans);
	RunTest(review);
	RunTest(review_pair);
	RunTest(endpoints);
	RunTest(one_way);
	RunTest(exclusive);
	return ipm_test_end();
}
