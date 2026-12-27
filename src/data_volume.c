/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "data_volume.h"
#include "ipm_endian.h"
#include "storage_internal.h"

#include <string.h>

_Static_assert(IpmDataGroups <= 64, "Data sector map exceeds its root");

static bool same(ipm_resource_ref_t a, ipm_resource_ref_t b) {
	return a.id && a.generation && a.id == b.id && a.generation == b.generation;
}

static bool assigned(const ipm_data_policy_t *policy, const ipm_device_lease_t *original,
		     const ipm_device_lease_t *lease, uint64_t now) {
	return now < original->contract.expires &&
	       same(policy->group, original->contract.group) &&
	       same(policy->adapter, original->contract.driver) &&
	       ipm_device_unchanged(original, lease);
}

static bool changed(const ipm_data_policy_t *policy) {
	return policy->files && __atomic_load_n(&policy->files->changed, __ATOMIC_ACQUIRE);
}

/* 時計と割当の観測は単調に進める。後から古い対応が戻っても再開しない。 */
static bool active(ipm_data_volume_t *volume, uint64_t now) {
	if (volume->stopped || !volume->lease) return false;
	if (now < volume->last_time || changed(&volume->policy) ||
	    !assigned(&volume->policy, &volume->original, volume->lease, now)) {
		ipm_data_stop(volume);
		return false;
	}

	volume->last_time = now;
	return true;
}

/* ファイル側の登録が終わり、どちらの受付も開始していない時点で一度だけ照合する。 */
static bool valid_files(const ipm_data_policy_t *policy) {
	const ipm_storage_registry_t *files = policy->files;
	if (!files) return !policy->space.id && !policy->space.generation;
	if (!files->entries || !files->count || changed(policy)) return false;

	for (size_t i = 0; i < files->count; ++i) {
		const ipm_storage_extent_t *entry = &files->entries[i];
		const ipm_storage_t *file = entry->storage;
		if (!file || file->registry != files || file->slot != i || !ipm_storage_registered(file) ||
		    !same(entry->backing.space, policy->space) || entry->adapter.id != policy->adapter.id ||
		    entry->adapter.generation != policy->adapter.generation ||
		    entry->backing.base >= IpmDataSectors ||
		    entry->backing.blocks > IpmDataSectors - entry->backing.base ||
		    entry->first_block >= entry->backing.blocks || !entry->blocks ||
		    entry->blocks > entry->backing.blocks - entry->first_block)
			return false;
	}
	return true;
}

/* 公開前の予約や名前を外した範囲も同じように除外する。 */
static void reserve_file(ipm_data_volume_t *volume, const ipm_storage_extent_t *file) {
	uint64_t first = file->backing.base + file->first_block;
	const uint64_t end = first + file->blocks;
	while (first < end) {
		const unsigned offset = first % 64;
		const uint64_t count = end - first < 64 - offset ? end - first : 64 - offset;
		volume->reserved[first / 64] |= (UINT64_MAX >> (64 - count)) << offset;
		first += count;
	}
}

bool ipm_data_open(ipm_data_volume_t *volume, const ipm_data_policy_t *policy,
		   const ipm_device_lease_t *lease, uint64_t now) {
	const uint32_t allowed = IpmDataRead | IpmDataWrite | IpmDataFlush;
	if (!volume || volume->lease || volume->stopped || !policy || !policy->boot_epoch || !lease ||
	    !same(lease->contract.profile, (ipm_resource_ref_t){IpmDataProfile, 1}) ||
	    !policy->client.id || !policy->client.generation || policy->client.id == policy->adapter.id ||
	    !policy->sectors || policy->first >= IpmDataSectors ||
	    policy->sectors > IpmDataSectors - policy->first ||
	    !policy->rights || (policy->rights & ~allowed) ||
	    ((policy->rights & IpmDataWrite) && !(policy->rights & IpmDataFlush)))
		return false;

	/* 大きな未同期表はスタックに複製しない。割当を確認してから受付を開く。 */
	const ipm_device_lease_t original = *lease;
	if (!assigned(policy, &original, lease, now) || !valid_files(policy)) return false;
	const ipm_data_policy_t fixed = *policy;
	memset(volume, 0, sizeof(*volume));
	volume->policy = fixed;
	volume->original = original;
	volume->lease = lease;
	volume->last_time = now;
	if (!fixed.files) return true;
	for (size_t i = 0; i < fixed.files->count; ++i) reserve_file(volume, &fixed.files->entries[i]);
	return true;
}

static bool permitted(const ipm_data_policy_t *policy, ipm_data_request_t request) {
	if (!(policy->rights & request.operation)) return false;
	if (request.operation == IpmDataFlush) return !request.lba && !request.sectors;
	if (request.operation != IpmDataRead && request.operation != IpmDataWrite) return false;

	/* 共有ページは 4 KiB。末尾の加算で範囲を判定しない。 */
	if (!request.sectors || request.sectors > 8 || request.lba < policy->first ||
	    request.lba > IpmDataSectors - request.sectors) return false;
	const uint64_t offset = request.lba - policy->first;
	return offset < policy->sectors && request.sectors <= policy->sectors - offset;
}

uint64_t ipm_data_unflushed_word(const ipm_data_volume_t *volume, size_t word) {
	if (!volume || word >= IpmDataWords) return 0;
	const ipm_data_writes_t *map = &volume->unflushed;
	const size_t group = word / 64;
	if (!(map->groups & (UINT64_C(1) << group)) ||
	    !(map->words[group] & (UINT64_C(1) << (word % 64)))) return 0;
	return map->sectors[word];
}

/* 部分書き込みでも全範囲に影響し得るため、完了を待たず発行時に予約する。 */
static void mark_word(ipm_data_volume_t *volume, size_t word, uint64_t mask) {
	ipm_data_writes_t *map = &volume->unflushed;
	const size_t group = word / 64;
	const uint64_t group_bit = UINT64_C(1) << group;
	const uint64_t word_bit = UINT64_C(1) << (word % 64);
	map->sectors[word] = ipm_data_unflushed_word(volume, word) | mask;
	if (!(map->groups & group_bit)) map->words[group] = 0;
	map->words[group] |= word_bit;
	map->groups |= group_bit;
}

/* 検査済みの転送は最大 8 セクター。両端の予約を照合してから未同期範囲を記録する。 */
static bool accept_transfer(ipm_data_volume_t *volume, ipm_data_request_t request) {
	if (request.operation == IpmDataFlush) return true;

	const size_t word = request.lba / 64;
	const unsigned start = request.lba % 64;
	const uint64_t mask = (UINT64_C(1) << request.sectors) - 1;
	const uint64_t first = mask << start;
	const uint64_t next = start + request.sectors > 64 ? mask >> (64 - start) : 0;
	if (volume->policy.files &&
	    ((volume->reserved[word] & first) || (next && (volume->reserved[word + 1] & next))))
		return false;

	if (request.operation == IpmDataWrite) {
		mark_word(volume, word, first);
		if (next) mark_word(volume, word + 1, next);
	}
	return true;
}

bool ipm_data_issue(ipm_data_volume_t *volume, ipm_resource_ref_t client,
		    ipm_data_request_t request, uint64_t now) {
	if (!volume || !active(volume, now) || !same(client, volume->policy.client) ||
	    volume->pending.serial || volume->issued == UINT64_MAX ||
	    request.serial != volume->issued + 1 || !permitted(&volume->policy, request) ||
	    !accept_transfer(volume, request))
		return false;

	volume->pending = request;
	volume->issued = request.serial;
	return true;
}

void ipm_data_stop(ipm_data_volume_t *volume) {
	if (!volume || volume->stopped) return;
	volume->stopped = true;
	if (volume->policy.files && !changed(&volume->policy))
		ipm_storage_observe_backing(volume->policy.files, SIZE_MAX, NULL);
}

bool ipm_data_complete(ipm_data_volume_t *volume, ipm_resource_ref_t adapter,
		       ipm_data_request_t report, bool success, uint64_t now) {
	if (!volume || !volume->pending.serial || !same(adapter, volume->policy.adapter)) return false;

	/* 結果不明時は同じ媒体に再発行しない。実行中の要求は隔離のため残す。 */
	const ipm_data_request_t expected = volume->pending;
	if (!active(volume, now) || report.serial != expected.serial ||
	    report.operation != expected.operation || report.lba != expected.lba ||
	    report.sectors != expected.sectors) {
		ipm_data_stop(volume);
		return false;
	}

	/* 失敗報告も部分書き込みを否定しない。停止後は遅延報告で上書きしない。 */
	if (!success) {
		volume->reported_failure = true;
		ipm_data_stop(volume);
		return false;
	}

	if (expected.operation == IpmDataWrite) volume->last_write = expected.serial;
	if (expected.operation == IpmDataFlush) {
		volume->flushed_write = volume->last_write;
		volume->unflushed.groups = 0;
	}
	volume->pending = (ipm_data_request_t){0};
	return true;
}

bool ipm_data_dispatch(ipm_data_volume_t *volume, const uint8_t *frame, size_t size) {
	/* この通信路は期限なしの起動時契約専用。時限契約には保護時計が必要。 */
	if (!volume || !volume->lease || volume->original.contract.expires != UINT64_MAX ||
	    !frame || size != IpmDataFrameSize || frame[0] != 2 || frame[3] || ipm_read_le32(frame + 12) ||
	    ipm_read_le64(frame + 40) != volume->policy.boot_epoch || volume->exchange == UINT64_MAX ||
	    ipm_read_le64(frame + 48) != volume->exchange + 1)
		return false;

	const ipm_resource_ref_t sender = {ipm_read_le32(frame + 4), ipm_read_le32(frame + 8)};
	/* 最後の通番は、発行済みの要求に対する専用 VM の報告だけに使う。 */
	if (volume->exchange == UINT64_MAX - 1 &&
	    (frame[1] != 2 || !volume->pending.serial || !same(sender, volume->policy.adapter)))
		return false;

	/* 受付後は拒否でも通信の通番を消費する。媒体の発行番号とは独立に扱う。 */
	volume->exchange++;
	const ipm_data_request_t request = {
		.serial = ipm_read_le64(frame + 16), .lba = ipm_read_le64(frame + 24),
		.sectors = ipm_read_le32(frame + 32), .operation = ipm_read_le32(frame + 36),
	};
	if (frame[1] == 1 && !frame[2]) return ipm_data_issue(volume, sender, request, 0);
	if (frame[1] != 2) return false;
	if (frame[2] > 1) {
		if (volume->pending.serial && same(sender, volume->policy.adapter)) ipm_data_stop(volume);
		return false;
	}
	return ipm_data_complete(volume, sender, request, frame[2] == 1, 0);
}
