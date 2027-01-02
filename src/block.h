/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BLOCK_H
#define IPM_BLOCK_H

#include <stdbool.h>

#include "device.h"
#include "device_review.h"
#include "pci_group.h"
#include "exec_review.h"
#include "linux_module.h"
#include "data_volume.h"
#include "directory_media.h"
#include "storage.h"
#include "display.h"
#include "input.h"
#include "code_source.h"
#include "ipm_endian.h"
#include "platform.h"

enum { BlockClient = 14, BlockAdapter = 15 };
enum { BlockRead = 1, BlockCompleted, BlockDenied, BlockAck };
enum block_phase { BlockAvailable, BlockIssued, BlockConsumed };

/* 共有ページと時計の後ろに置く。機器数に応じた容量を通信領域から独立させる。 */
static ipm_device_table_t devices __attribute__((section(".ipm_devices")));
static const ipm_device_lease_t *block_lease;
static ipm_device_batch_t isolated;
static ipm_data_volume_t data_volume __attribute__((section(".ipm_devices")));
static ipm_directory_rule_t data_rule;
static ipm_directory_port_t data_port __attribute__((section(".ipm_devices")));
enum { DirectorySubmit = 0x4541013d, DirectoryReply = 0x4541013e };
static ipm_data_metadata_t data_ranges[IpmDataMetadataLimit] __attribute__((section(".ipm_devices")));
static const ipm_device_lease_t *display_lease;
static const ipm_device_lease_t *input_lease, *second_input;

enum { DisplayWidth = 1024, DisplayHeight = 768, DisplayBytes = DisplayWidth * DisplayHeight * 4 };

/* 同期の応答が隔離通知に変わった場合も、mBoot が返した通番を受付側へ渡す。 */
static uint64_t file_event;

static inline uint64_t file_call(uint64_t number, uint64_t a, uint64_t b, uint64_t c) {
	const uint64_t result = call3(number, a, b, c);
	file_event = result == DataSubmit ? 0 : result;
	return result;
}

static inline bool transfer_data_file(struct ipm_storage *file) {
	file_event = 0;
	return ipm_data_transfer_file(file);
}

#ifdef IPM_TEST_FILE_SECTOR
#include "../tests/data_file_fixture.h"
#endif

/* 測定のために共有したセクターは成否にかかわらず消去する。 */
static bool measure_content(const uint8_t *bytes, size_t size, uint8_t *digest) {
	if (size != IpmStorageBlock) return false;
	memcpy(page, bytes, size);
	const bool ok = call(Measure, size, 0) == 32;
	if (ok) memcpy(digest, page, 32);
	memset(page, 0, size);
	return ok;
}

static bool bind_data(size_t size, uint64_t boot_epoch, size_t count) {
	const ipm_device_lease_t *lease = ipm_device_bind_data(&devices, page, size);
	ipm_data_policy_t policy = {
		.client = {1, 1}, .adapter = {2, 1}, .group = {1, 1},
		.boot_epoch = boot_epoch, .first = 0, .sectors = IpmDataSectors,
		.rights = IpmDataRead | IpmDataWrite | IpmDataFlush,
		.page = page, .call = file_call,
		.metadata = count ? data_ranges : NULL, .metadata_count = count,
	};
#ifdef IPM_TEST_FILE_SECTOR
	if (count || !register_data_file(&policy)) return false;
#endif
	/* 専用領域は通常の入出力から切り離す。従来の規則には既存の予約が必要。 */
	if (data_rule.reserved_tail) {
		if (policy.files || !count) finish(142);
		policy.sectors -= data_rule.bind.id ? 2 * IpmDirectorySectors : IpmDirectorySectors;
		policy.directory_rule = &data_rule;
		if (data_rule.read.id) data_port.body.measure = measure_content;
	} else if (data_rule.parent.id && !ipm_directory_reserved(policy.files, &data_rule, boot_epoch)) {
		finish(142);
	}
	if (!ipm_data_open(&data_volume, &policy, &devices, lease, 0)) return false;
	return !policy.directory_rule || ipm_directory_open(&data_port, &data_volume);
}

/* 署名された機器と停止時のグループを対応させる。先頭のグループは Data 専用。 */
static bool desktop_owner(const uint8_t *policy, uint8_t profile, uint32_t owner) {
	return ipm_window_group_valid(policy) && policy[1] == profile && ipm_read_le32(policy + 12) == owner;
}

/* 起動処理は 1 回限り。どちらかの検査が失敗したら Ready を返さない。 */
static bool bind_desktop(size_t size, uint64_t boot_epoch, size_t count) {
	if (size == IpmDeviceWindowBytes) return bind_data(size, boot_epoch, count);
	if (size < IpmDeviceWindowBytes + 1) return false;

	const uint8_t *policy = page + IpmDeviceWindowBytes;
	const size_t span = ipm_window_bytes(policy[0]);
	const size_t display_size = IpmDeviceWindowBytes + 2 * span + IpmDisplayPlanBytes;
	if (size < display_size || !desktop_owner(policy, IpmDisplayProfile, 5)) return false;

	const uint8_t *input = policy + 2 * span;
	const size_t other = size == display_size ? 0 : ipm_window_bytes(input[0]);
	if (size != display_size &&
	    (size != display_size + 2 * other + IpmInputPlanBytes ||
	     !desktop_owner(input, IpmInputProfile, 6) ||
	     ipm_read_le16(input + 6) == ipm_read_le16(policy + 6))) return false;

	if (!bind_data(IpmDeviceWindowBytes, boot_epoch, count)) return false;
	display_lease = ipm_device_bind_window(&devices, policy, span, policy + span, span);
	if (!display_lease) return false;
	if (size == display_size)
		return ipm_display_check_plan(input, IpmDisplayPlanBytes, display_lease, DisplayBytes);

	input_lease = ipm_device_bind_input(&devices, input, other, input + other, other);
	return input_lease && display_lease->contract.expires == input_lease->contract.expires &&
	       ipm_input_check_plans(input + 2 * other, IpmDisplayPlanBytes + IpmInputPlanBytes,
	                             display_lease, input_lease, DisplayBytes);
}

/* 署名した順で各入力先を固定する。単独構成は従来の所有者だけを許可する。 */
static bool bind_inputs(size_t size) {
	const size_t first = ipm_window_bytes(page[0]);
	const size_t single = 2 * first + IpmInputPlanBytes;
	if (!first || size < single) return false;
	if (size == single) {
		if (!desktop_owner(page, IpmInputProfile, 6)) return false;
		input_lease = ipm_device_bind_input(&devices, page, first, page + first, first);
		return ipm_input_check_plan(page + 2 * first, IpmInputPlanBytes, input_lease);
	}

	const uint8_t *next = page + 2 * first;
	const size_t second = ipm_window_bytes(next[0]);
	if (!second || size != single + 2 * second + IpmInputPlanBytes ||
	    !desktop_owner(page, IpmInputProfile, 5) || !desktop_owner(next, IpmInputProfile, 6) ||
	    ipm_discovered_input(page) != ipm_discovered_input(next) ||
	    /* Both signed placeholders may be AUTO. Compare the measured PCI functions. */
	    ipm_read_le16(page + first + 4) == ipm_read_le16(next + second + 4) ||
	    ipm_read_le16(page + 6) == ipm_read_le16(next + 6)) return false;

	input_lease = ipm_device_bind_input(&devices, page, first, page + first, first);
	second_input = ipm_device_bind_input(&devices, next, second, next + second, second);
	const uint8_t *plans = next + 2 * second;
	return input_lease && second_input && input_lease->contract.expires == second_input->contract.expires &&
	       ipm_input_check_plan(plans, IpmInputPlanBytes, input_lease) &&
	       ipm_input_check_plan(plans + IpmInputPlanBytes, IpmInputPlanBytes, second_input);
}

static bool bind_devices(uint64_t boot_epoch) {
	const uint64_t inventory = call(DeviceInventory, 0, 0);
	if (!inventory) return true;

	const size_t size = (uint32_t)inventory;
	const size_t count = (uint16_t)(inventory >> 32);
	const size_t rule_size = inventory >> 48;
	if (size < 2 || size > sizeof(page) || count > (sizeof(page) - size) / IpmDataMetadataBytes)
		return false;
	if (count && (page[1] != 3 ||
		      !ipm_data_decode_metadata(data_ranges, count, page + size, count * IpmDataMetadataBytes)))
		return false;

	if (rule_size) {
		const size_t offset = size + count * IpmDataMetadataBytes;
		if (!count || rule_size > sizeof(page) - offset ||
		    !ipm_directory_decode_rule(&data_rule, page + offset, rule_size))
			return false;
	}

	/* 入力単独の場合は Data・表示の予約もディレクトリ規則も受け取らない。 */
	if (page[1] == IpmInputProfile) return !count && !rule_size && bind_inputs(size);
	if (page[1] == 3) return bind_desktop(size, boot_epoch, count);
#ifdef IPM_TEST_QEMU_NVME
	if (page[1] == 2)
		return ipm_device_bind_inventory(&devices, &isolated, page, size);
#endif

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

static bool issued_to(const ipm_device_lease_t *lease, uint32_t domain) {
	return lease && lease->phase == IpmDeviceIssued && lease->contract.driver.id == domain &&
	       lease->contract.driver.generation == 1;
}

static bool code_owner(uint32_t domain) {
	if (block_lease)
		return domain == 5 && !isolated.count && block_lease->phase == IpmDeviceIssued;
	if (display_lease || input_lease)
		return issued_to(display_lease, domain) || issued_to(input_lease, domain) ||
		       issued_to(second_input, domain);
	if (!isolated.count) return domain == 1;

	for (size_t i = 0; i < isolated.count; i++) {
		if (issued_to(isolated.leases[i], domain)) return true;
	}
	return false;
}

static ipm_linux_modules_t linux_modules __attribute__((section(".ipm_devices")));

/* 拡張一覧は専用機器を持つ汎用ドライバーだけに認める。従来の一覧は 16 バイト。 */
static uint64_t review_boot_image(void *context, ipm_boot_code_operation_t operation,
				  uint64_t domain, uint64_t value, uint64_t epoch, uint8_t buffer[4096]) {
	const uint64_t size = ipm_boot_code_call(context, operation, domain, value, epoch, buffer);
	if (operation != IpmBootCodeInventory || size <= 16) return size;
	if (size > sizeof(page)) return InvalidArgument;

	const uint32_t owner = ipm_read_le32(page);
	if (!code_owner(owner) || (!isolated.count && !issued_to(display_lease, owner)) ||
	    issued_to(input_lease, owner) || issued_to(second_input, owner) ||
	    !ipm_linux_bind_boot(&linux_modules, epoch, page, size))
		finish(146);
	return 16;
}

/* 同じ申請の間だけ、停止中の一つの VM のイメージと CPU 情報を保持する。 */
typedef struct code_review {
	ipm_code_page_t target;
	uint8_t original[4096];
} code_review_t;

static bool check_code_target(uint64_t epoch, uint32_t index, uint32_t count, code_review_t *review,
			      const uint8_t *rule, size_t size) {
	if (ipm_read_le32(page + 12) != count) return false;

	ipm_code_page_t *target = &review->target;
	uint32_t domain = ipm_read_le32(page);
	uint64_t address = ipm_read_le64(page + 4);
	if (address <= target->guest_page || !code_owner(domain)) return false;

	target->guest_page = address;
	if (!index) {
		target->domain = domain;
		if (!ipm_code_source(target, review->original)) return false;
	} else if (domain != target->domain || !ipm_code_original(target, review->original)) {
		return false;
	}

	/* 候補を取得してから照合が終わるまで、制御ページを再利用しない。 */
	if (call3(CodeFetch, 1, index, epoch) != sizeof(page)) return false;
	target->candidate = page;
	return ipm_code_matches(target, rule, size);
}

static bool check_code_member(uint64_t epoch, uint32_t index, uint32_t count, code_review_t *review,
			      const uint8_t *rule, size_t size) {
	return call3(CodeFetch, 0, index, epoch) == 16 &&
	       check_code_target(epoch, index, count, review, rule, size);
}

static uint64_t fetch_code_part(uint64_t selector, uint32_t index, uint64_t epoch) {
	return call3(CodeFetch, selector, index, epoch);
}

/* 拡張一覧の署名は mBoot に固定された一覧全体を対象とする。
 * 制御ページは一件ずつ再利用し、最後の検査が終わるまで許可を返さない。 */
static bool check_extended_code(uint64_t epoch, uint8_t rule[4096]) {
	if (call(VerifyCodeRule, 84, 0) != 20) return false;
	size_t limit = ipm_code_list_limit(page);
	if (!limit) return false;
	uint32_t count = ipm_read_le32(page + 16);

	code_review_t review;
	review.target = (ipm_code_page_t){0};
	ipm_code_reader_t reader = {page, fetch_code_part, epoch, false};
	size_t bytes = 8 + 20;
	for (uint32_t i = 0; i < count; i++) {
		size_t length = ipm_fetch_code_member(&reader, i, rule);
		if (!length) return false;

		bytes += 4 + length;
		if (bytes > limit) return false;
		if (!check_code_target(epoch, i, count, &review, rule, length)) return false;
	}
	return true;
}

static bool check_boot_code(uint64_t epoch) {
	uint8_t rules[4096];
	uint64_t size = call3(CodeFetch, 2, 0, epoch);
	if (size == 84) return check_extended_code(epoch, rules);
	if (size < 166 || size > sizeof(rules) || call(VerifyCodeRule, size, 0) != size - 64)
		return false;

	/* 署名された全体を制御ページから退避し、順序と件数も照合する。 */
	size -= 64;
	memcpy(rules, page, size);
	code_review_t review;
	review.target = (ipm_code_page_t){0};
	if (!memcmp(rules, "mBoot-CodeRule-1", 16))
		return check_code_member(epoch, 0, 1, &review, rules, size);
	if (memcmp(rules, "mBoot-CodeList-1", 16)) return false;

	uint32_t count = ipm_read_le32(rules + 16);
	if (count < 2 || count > 31) return false;
	size_t cursor = 20;
	for (uint32_t i = 0; i < count; i++) {
		if (size - cursor < 4) return false;
		size_t length = ipm_read_le32(rules + cursor);
		cursor += 4;
		if (length > size - cursor ||
		    !check_code_member(epoch, i, count, &review, rules + cursor, length))
			return false;
		cursor += length;
	}
	return cursor == size;
}

static uint64_t decide_code(uint64_t epoch) {
#ifdef IPM_TEST_CODE_EPOCH
	/* 別の起動番号で規則を取得できず、判定も消費されないことを確認する。 */
	const uint64_t other = epoch == 1 ? 2 : 1;
	if (call3(CodeFetch, 2, 0, other) != InvalidArgument ||
	    call3(CodeFetch, 4, 0, other) != InvalidArgument) finish(101);
#endif
	const bool valid = check_boot_code(epoch);
#ifdef IPM_TEST_CODE_EPOCH
	if (!valid || call3(CodeDecide, 1, 0, other) != InvalidArgument) finish(102);
#endif
	return call3(CodeDecide, valid ? 1 : 0, 0, epoch);
}

/* Live console v1: bounded pixel copies and ordinary input events only.
 * No System PCI grants, DMA or trusted consent events. An independent
 * input lease is checked separately and never belongs to System. */
enum { LiveSubmit = 0x45410170, LiveDecide = 0x45410171 };
enum { ExecSubmit = 0x45410119, ExecRead = 0x4541011a, ExecDecide = 0x4541011b };
enum { LinuxExecSubmit = 0x45410160, LinuxExecRead = 0x45410161, LinuxExecDecide = 0x45410162 };

static uint64_t read_exec_batch(void *context, uint64_t cursor, uint64_t epoch, uint64_t serial) {
	(void)context;
	return call3(ExecRead, cursor, epoch, serial);
}

static uint64_t decide_exec(ipm_exec_review_t *review) {
	const bool valid = ipm_exec_review(review, page, read_exec_batch, NULL);
	return call3(ExecDecide, valid ? 1 : 0, review->boot_epoch, review->serial);
}

static uint64_t read_linux_exec_batch(void *context, uint64_t cursor, uint64_t epoch, uint64_t serial) {
	(void)context;
	return call3(LinuxExecRead, cursor, epoch, serial);
}

/* 全区間の測定値を確認した後、一度だけ公開判定を送る。 */
static uint64_t decide_linux_exec(ipm_exec_review_t *review) {
	const bool valid = ipm_exec_review(review, page, read_linux_exec_batch, NULL);
	return call3(LinuxExecDecide, valid ? 1 : 0, review->boot_epoch, review->serial);
}

/* 予約表が所有者を参照する間、両方の管理情報を受信ループで保持する。 */
struct shared_region {
	ipm_memory_backing_t backing;
	ipm_memory_policy_t policy;
};

struct desktop_memory {
	struct shared_region display, input, second_input;
};

static void prepare_region(struct shared_region *region, uint64_t id, uintptr_t address, size_t bytes) {
	region->backing = (ipm_memory_backing_t){{id, 1}, address, bytes};
	region->policy = (ipm_memory_policy_t){.backings = &region->backing, .backing_count = 1};
}

/* 起動用の画面は固定寸法。検査用の読み取り窓は承認時に mBoot が解除する。 */
static bool approve_display(const struct boot_prefix *info, ipm_frame_table_t *frames,
			    struct shared_region *region, ipm_device_share_t *share) {
	enum { Width = DisplayWidth, Height = DisplayHeight, Bytes = DisplayBytes, DisplayApprove = 0x45410124 };
	static ipm_display_surface_t surface;

	if (info->grant_size < Bytes || info->memory_size < info->grant_size ||
	    info->grant_start != info->memory_size - info->grant_size || surface.issued)
		return false;

	const uintptr_t address = info->memory_size - Bytes;
	prepare_region(region, 7, address, Bytes);
	const ipm_display_mapping_t mapping = {
		.producer = {1, 1}, .reader = {5, 1},
		.writer_rights = IpmMemoryRead | IpmMemoryWrite, .reader_rights = IpmMemoryRead,
	};
	surface = (ipm_display_surface_t){
		.producer = mapping.producer, .sequence = display_lease->sequence,
		.width = Width, .height = Height, .stride = Width,
		.pixels = {{7, 1}, 1, IpmMemoryRegion, IpmActive,
			   {.region = {{{7, 1}, 0, Bytes}, mapping.reader, true}}},
	};
	if (!ipm_display_publish(&surface, frames, &region->policy, display_lease, &mapping,
				 (const volatile void *)address, Bytes, 0))
		return false;

	if (!ipm_device_record_share(share, &region->policy, display_lease, Bytes)) return false;
	return call3(DisplayApprove, Width, Height, surface.sequence) == 0;
}

static bool approve_input(const struct boot_prefix *info, ipm_frame_table_t *frames,
			  struct shared_region *region, ipm_device_share_t *share, unsigned index) {
	enum { InputApprove = 0x45410126 };
	static ipm_input_channel_t channels[2];
	if (index >= 2) return false;

	const ipm_device_lease_t *lease = index ? second_input : input_lease;
	ipm_input_channel_t *channel = &channels[index];
	const size_t span = DisplayBytes + (index + 1) * IpmInputBytes;
	if (!lease || info->grant_size < span || info->memory_size < info->grant_size ||
	    info->grant_start != info->memory_size - info->grant_size || channel->issued)
		return false;

	const uintptr_t address = info->memory_size - span;
	const uint64_t resource = 8 + index;
	prepare_region(region, resource, address, IpmInputBytes);
	const ipm_input_mapping_t mapping = {
		.driver = {lease->contract.driver.id, 1}, .system = {1, 1},
		.driver_rights = IpmMemoryRead | IpmMemoryWrite, .system_rights = IpmMemoryRead,
	};
	*channel = (ipm_input_channel_t){
		.system = mapping.system, .sequence = lease->sequence,
		.reports = {{resource, 1}, 1, IpmMemoryRegion, IpmActive,
			    {.region = {{{resource, 1}, 0, IpmInputBytes}, mapping.system, true}}},
	};
	if (!ipm_input_publish(channel, frames, &region->policy, lease, &mapping,
			       (const volatile void *)address, IpmInputBytes, 0))
		return false;

	if (!ipm_device_record_share(share, &region->policy, lease, IpmInputBytes)) return false;
	return call3(InputApprove, IpmInputBytes, channel->sequence, index) == 0;
}

enum { WindowReview = 0x45410128, WindowDecision = 0x45410129 };

/* 時刻は予約からの経過ミリ秒。通番と期限を別々に検査する。 */
static uint64_t review_windows(ipm_device_review_t *last) {
	const uint64_t serial = ipm_read_le64(page);
	_Static_assert(IpmDeviceReviewBytes + 4 * IpmBarDigestBytes <= sizeof(page), "device review page");
	const bool valid = second_input
		? ipm_input_review_pair(last, page, ipm_review_bytes(input_lease, second_input),
					input_lease, second_input)
		: ipm_device_review(last, page, ipm_review_bytes(display_lease, input_lease),
					     display_lease, input_lease, display_lease ? DisplayBytes : 0);
#ifdef IPM_TEST_WINDOW_STALL
	/* 初回の更新は通常どおり完了させ、次の応答直前で CPU を返さなくする。 */
	if (valid && serial == 2) {
		for (;;) __asm__ volatile("pause");
	}
#endif
	return call3(WindowDecision, serial, valid ? 1 : 0, last->boot_epoch);
}

#ifdef IPM_TEST_QUARANTINE_EPOCH
/* 実在する別機器を優先し、回収待ちの順番を入れ替えられないことも検査する。 */
static uint64_t quarantine_peer(const ipm_device_lease_t *lease) {
	if (lease == display_lease && input_lease) return input_lease->contract.group.id;
	if (display_lease) return display_lease->contract.group.id;
	return lease->contract.group.id == 1 ? 2 : 1;
}
#endif

/* 通知の連番だけでは停止対象を特定できない。記録前に mBoot の回収順と照合する。 */
static bool record_revocation(const ipm_device_lease_t *lease, uint64_t epoch,
			      uint64_t sequence, uint64_t *ticket) {
	const ipm_resource_ref_t group = lease->contract.group;
	if (!epoch || sequence != lease->sequence || !sequence || sequence > UINT32_MAX ||
	    !group.generation || group.generation > UINT32_MAX)
		return false;

	*ticket = (group.generation << 32) | sequence;
#ifdef IPM_TEST_QUARANTINE_EPOCH
	const uint64_t other = epoch == 1 ? 2 : 1;
	if (call3(CheckRevocation, group.id, *ticket, other) != InvalidArgument) finish(104);
	if (call3(DeviceQuarantined, group.id, *ticket, epoch) != InvalidArgument) finish(105);

	/* 起動が同じでも別の機器・世代・発行番号では回収を記録できない。 */
	const uint64_t other_group = quarantine_peer(lease);
	const uint64_t other_generation = group.generation == 1 ? 2 : 1;
	const uint64_t other_sequence = sequence == 1 ? 2 : 1;
	if (call3(CheckRevocation, other_group, *ticket, epoch) != InvalidArgument) finish(106);
	if (call3(CheckRevocation, group.id, (other_generation << 32) | sequence, epoch) != InvalidArgument)
		finish(107);
	if (call3(CheckRevocation, group.id, (group.generation << 32) | other_sequence, epoch) != InvalidArgument)
		finish(108);
#endif
	if (call3(CheckRevocation, group.id, *ticket, epoch) != 0) return false;
	return quarantine_device(lease);
}

static uint64_t confirm_quarantine(const ipm_device_lease_t *lease, uint64_t epoch, uint64_t ticket) {
	const uint64_t group = lease->contract.group.id;
#ifdef IPM_TEST_QUARANTINE_EPOCH
	const uint64_t other = epoch == 1 ? 2 : 1;
	if (call3(DeviceQuarantined, group, ticket, other) != InvalidArgument) finish(103);
	if (lease->contract.profile.id == IpmDataProfile || lease->contract.profile.id == IpmDisplayProfile ||
	    lease->contract.profile.id == IpmInputProfile) {
		/* 誤った確認と重複した照合で、正しい確認の受付を失わない。 */
		if (call3(DeviceQuarantined, quarantine_peer(lease), ticket, epoch) != InvalidArgument) finish(109);
		if (call3(CheckRevocation, group, ticket, epoch) != InvalidArgument) finish(110);
	}
#endif
	return call3(DeviceQuarantined, group, ticket, epoch);
}

static bool accept_devices(const struct boot_prefix *info, ipm_frame_table_t *frames,
			   struct desktop_memory *desktop_memory, uint64_t boot_epoch,
			   ipm_exec_review_t *exec, ipm_exec_review_t *linux_exec) {
	*exec = (ipm_exec_review_t){.boot_epoch = boot_epoch};
	ipm_device_review_t review = {.boot_epoch = boot_epoch};
	if (!bind_devices(boot_epoch)) return false;
	if (display_lease && !approve_display(info, frames, &desktop_memory->display, &review.display)) return false;
	if (input_lease && !approve_input(info, frames, &desktop_memory->input, &review.input, 0)) return false;
	if (second_input && !approve_input(info, frames, &desktop_memory->second_input, &review.second_input, 1))
		return false;
	if (!ipm_boot_code_pages(boot_epoch, review_boot_image)) return false;

	/* 起動コードの申請、初期実行ページの照合、機器の隔離通知を順に扱う。 */
	uint64_t result = call(Ready, 0, 0);
	/* 専用機器は予約中。実行ページの許可が済むまでドライバーは入場しない。 */
	const bool direct = isolated.count || display_lease || input_lease;
	if (result == CodeSubmit && !direct)
		result = decide_code(boot_epoch);
	if (block_lease && result == ExecSubmit)
		result = decide_exec(exec);
	while (!block_lease) {
		if (result == CodeSubmit && direct)
			result = decide_code(boot_epoch);
		else if (result == LiveSubmit && !isolated.count && !display_lease && !data_volume.lease && !exec->serial) {
			const bool valid = ipm_exec_review(exec, page, read_exec_batch, NULL);
			result = call3(LiveDecide, valid ? 1 : 0, exec->boot_epoch, exec->serial);
		} else if (result == ExecSubmit)
			result = decide_exec(exec);
		else if (result == LinuxExecSubmit && direct)
			result = decide_linux_exec(linux_exec);
		else if (result == WindowReview && (display_lease || input_lease)) {
#ifdef IPM_TEST_WINDOW_MOVED
			/* 機器やマッピングは操作せず、2回目の申請で台帳の不一致を再現する。 */
			if (review.serial == 1 && input_lease)
				desktop_memory->input.backing.base += IpmInputBytes;
#endif
			result = review_windows(&review);
		} else if (result == DirectorySubmit && data_port.media.volume) {
			const uint32_t length = ipm_read_le32(page);
			file_event = 0;
			const size_t reply = ipm_directory_submit(&data_port, page + 4, length);
			if (data_volume.stopped) {
				result = file_event;
				break;
			}
			result = call3(DirectoryReply, reply, boot_epoch, data_volume.exchange);
		} else if (result == DataSubmit && data_volume.lease) {
#ifdef IPM_TEST_FILE_SECTOR
			if (data_volume.pending.serial == data_volume.policy.metadata_count + 1) observe_data_file();
#endif
			if (data_volume.metadata_pending && !ipm_data_verify_metadata(&data_volume)) {
				result = file_event;
				break;
			}
			const bool allowed = ipm_data_dispatch(&data_volume, page, IpmDataFrameSize);
			result = call3(DataDecide, allowed ? 1 : 0, boot_epoch, data_volume.exchange);
#ifdef IPM_TEST_FILE_SECTOR
			if (result == DataTestFile) {
				if (!write_data_file()) {
					result = file_event;
					break;
				}
				result = call3(DataTestFile, data_volume.issued, boot_epoch, data_volume.exchange);
			}
#endif
		} else
			break;
	}
	/* mBoot が回収した順に、専用 VM ごとの隔離を記録する。 */
	const ipm_device_lease_t *desktop[] = {display_lease, input_lease, second_input};
	for (size_t i = 0; i < sizeof(desktop) / sizeof(*desktop); i++) {
		if (!desktop[i]) continue;
		const ipm_device_lease_t *lease = desktop[i];
		uint64_t ticket;
		if (!record_revocation(lease, boot_epoch, result, &ticket)) return false;

		result = confirm_quarantine(lease, boot_epoch, ticket);
	}
	/* 未確定の I/O は再発行しない。直接割り当ての後に Data の隔離も確認する。 */
	if (data_volume.lease) {
		const ipm_device_lease_t *lease = data_volume.lease;
		ipm_data_stop(&data_volume);
		uint64_t ticket;
		if (!record_revocation(lease, boot_epoch, result, &ticket)) return false;
		confirm_quarantine(lease, boot_epoch, ticket);
		return false;
	}
	if (display_lease || input_lease) return false;
	if (!isolated.count) return result == 0;

	for (size_t i = 0; i < isolated.count; ++i) {
		const ipm_device_lease_t *lease = isolated.leases[i];
		uint64_t ticket;
		if (!record_revocation(lease, boot_epoch, result, &ticket)) return false;

#ifdef IPM_TEST_NVME_STALL
		/* 隔離の記録後に応答だけを止め、mBoot の確認期限を検査する。 */
		for (;;) __asm__ volatile("pause");
#endif
		result = confirm_quarantine(lease, boot_epoch, ticket);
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
