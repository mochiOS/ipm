/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "data_volume.h"
#include "clock_page.h"
#include "ipm_endian.h"
#include "region.h"
#include "directory.h"
#include "directory_layout.h"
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
	if (__atomic_load_n(&volume->stopped, __ATOMIC_ACQUIRE) || !volume->lease) return false;
	if (now < volume->last_time || changed(&volume->policy) ||
	    !assigned(&volume->policy, &volume->original, volume->lease, now)) {
		ipm_data_stop(volume);
		return false;
	}

	volume->last_time = now;
	return true;
}

/* 重ならない昇順の表から、先頭バイトより後に終わる最初の範囲を選ぶ。 */
/* 署名と測定には指定全体を使い、境界の判定には実際のバイト数を使う。 */
static uint32_t metadata_size(const ipm_data_metadata_t *range) {
	return range->size & 0x00ffffffu;
}

static size_t first_metadata(const ipm_data_policy_t *policy, uint64_t offset) {
	size_t low = 0, high = policy->metadata_count;
	while (low < high) {
		const size_t mid = low + (high - low) / 2;
		const ipm_data_metadata_t *range = &policy->metadata[mid];
		if (range->offset + metadata_size(range) <= offset) low = mid + 1;
		else high = mid;
	}
	return low;
}

/* 機器一覧に続く署名検証済みの範囲を、共有ページの再利用前に取り込む。 */
bool ipm_data_decode_metadata(ipm_data_metadata_t *ranges, size_t count, const uint8_t *bytes, size_t size) {
	if (!ranges || !bytes || !count || count > IpmDataMetadataLimit || size != count * IpmDataMetadataBytes)
		return false;

	for (size_t i = 0; i < count; ++i, bytes += IpmDataMetadataBytes) {
		ranges[i].offset = ipm_read_le32(bytes);
		ranges[i].size = ipm_read_le32(bytes + 4);
		memcpy(ranges[i].digest, bytes + 8, sizeof(ranges[i].digest));
	}
	return true;
}

/* 署名の発行元にかかわらず、通常領域の終端を決める全項目を固定する。
 * 先に範囲表の整列と非重複を検査し、追加の保護対象はそのまま認める。 */
static bool valid_directory_layout(const ipm_data_policy_t *policy) {
	for (size_t i = 0; i < DirectoryFields; ++i) {
		const ipm_data_metadata_t *field = i == 0 && policy->directory_rule->bind.id ?
			&extent_blocks : &directory_layout[i];
		const size_t index = first_metadata(policy, field->offset);
		if (index == policy->metadata_count) return false;

		const ipm_data_metadata_t *row = &policy->metadata[index];
		if (row->offset != field->offset || row->size != field->size ||
		    memcmp(row->digest, field->digest, sizeof(row->digest))) return false;
	}
	return true;
}

static bool valid_metadata(const ipm_data_policy_t *policy) {
	if (!policy->metadata_count) return !policy->metadata;
	const uint32_t bytes = IpmDataSectors * IpmStorageBlock;
	if (!(policy->rights & IpmDataRead) || !policy->metadata || !policy->call || !policy->page ||
	    policy->metadata_count > bytes) return false;

	uint32_t end = 0;
	for (size_t i = 0; i < policy->metadata_count; ++i) {
		const ipm_data_metadata_t *range = &policy->metadata[i];
		const uint32_t size = metadata_size(range);
		if (range->offset < end || range->offset >= bytes || !size ||
		    ((range->size >> 24) && size != 1) ||
		    size > IpmStorageLimit - range->offset % IpmStorageBlock ||
		    size > bytes - range->offset || range->offset / IpmStorageBlock < policy->first ||
		    (range->offset + size - 1) / IpmStorageBlock >= policy->first + policy->sectors)
			return false;
		end = range->offset + size;
	}
	return !policy->directory_rule || valid_directory_layout(policy);
}

/* ファイル側の登録が終わり、どちらの受付も開始していない時点で一度だけ照合する。 */
static bool valid_files(const ipm_data_policy_t *policy) {
	const ipm_storage_registry_t *files = policy->files;
	if (!files) return !policy->space.id && !policy->space.generation;
	if (files->volume || !files->entries || !files->count || changed(policy)) return false;

	for (size_t i = 0; i < files->count; ++i) {
		const ipm_storage_extent_t *entry = &files->entries[i];
		const ipm_storage_t *file = entry->storage;
		if (!file || file->phase != IpmStorageReady || file->registry != files || file->slot != i ||
		    !ipm_storage_boot_scope(file, policy->boot_epoch) ||
		    !same(entry->backing.space, policy->space) || entry->adapter.id != policy->adapter.id ||
		    entry->adapter.generation != policy->adapter.generation ||
		    entry->backing.base >= IpmDataSectors ||
		    entry->backing.blocks > IpmDataSectors - entry->backing.base ||
		    entry->first_block >= entry->backing.blocks || !entry->blocks ||
		    entry->blocks > entry->backing.blocks - entry->first_block)
			return false;

		/* ファイルの書き込み先と、その配置を守る範囲は共有しない。 */
		const uint64_t first = (entry->backing.base + entry->first_block) * IpmStorageBlock;
		const size_t index = first_metadata(policy, first);
		if (index < policy->metadata_count &&
		    policy->metadata[index].offset < first + entry->blocks * IpmStorageBlock) return false;
	}
	return true;
}

/* 公開前の予約や名前を外した範囲も同じように除外する。 */
static uint64_t extent_mask(uint64_t first, uint64_t end) {
	const unsigned offset = first % 64;
	const uint64_t count = end - first < 64 - offset ? end - first : 64 - offset;
	return (UINT64_MAX >> (64 - count)) << offset;
}

static void reserve_file(ipm_data_volume_t *volume, const ipm_storage_extent_t *file) {
	uint64_t first = file->backing.base + file->first_block;
	const uint64_t end = first + file->blocks;
	while (first < end) {
		volume->reserved[first / 64] |= extent_mask(first, end);
		first += 64 - first % 64;
	}
}

bool ipm_data_open(ipm_data_volume_t *volume, const ipm_data_policy_t *policy,
		   ipm_device_table_t *devices, const ipm_device_lease_t *lease, uint64_t now) {
	const uint32_t allowed = IpmDataRead | IpmDataWrite | IpmDataFlush;
	if (!volume || volume->lease || volume->stopped || !policy || !policy->boot_epoch || !lease ||
	    !devices || devices->data_owner || !policy->group.id || policy->group.id > IpmDeviceGroups ||
	    lease != &devices->leases[policy->group.id - 1] ||
	    !same(lease->contract.profile, (ipm_resource_ref_t){IpmDataProfile, 1}) ||
	    !policy->client.id || !policy->client.generation || policy->client.id == policy->adapter.id ||
	    !policy->sectors || policy->first >= IpmDataSectors ||
	    policy->sectors > IpmDataSectors - policy->first ||
	    !policy->rights || (policy->rights & ~allowed) ||
	    ((policy->rights & IpmDataWrite) && !(policy->rights & IpmDataFlush)))
		return false;

	if (policy->directory_rule && (!ipm_directory_valid_rights(policy->directory_rule) ||
	    !policy->directory_rule->reserved_tail || policy->first || policy->files || !policy->metadata_count ||
	    policy->sectors != IpmDataSectors - (policy->directory_rule->bind.id ? 2 : 1) * IpmDirectorySectors ||
	    policy->rights != allowed ||
	    lease->contract.expires != UINT64_MAX))
		return false;

	/* 大きな未同期表はスタックに複製しない。割当を確認してから受付を開く。 */
	const ipm_device_lease_t original = *lease;
	if (!assigned(policy, &original, lease, now) ||
	    !valid_metadata(policy) || !valid_files(policy)) return false;
	const ipm_data_policy_t fixed = *policy;
	memset(volume, 0, sizeof(*volume));
	devices->data_owner = volume;
	volume->devices = devices;
	volume->policy = fixed;
	volume->metadata_pending = fixed.metadata_count != 0;
	volume->original = original;
	volume->lease = lease;
	volume->last_time = now;
	if (!fixed.files) return true;
	fixed.files->volume = volume;
	for (size_t i = 0; i < fixed.files->count; ++i) {
		const ipm_storage_extent_t *entry = &fixed.files->entries[i];
		reserve_file(volume, entry);
		if (entry->storage->version && entry->reader.digests)
			entry->storage->unverified_blocks = entry->blocks;
	}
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

enum origin { Direct, SystemFrame, ProtectedFile, Metadata, Directory };

static bool permitted_origin(const ipm_data_policy_t *policy, ipm_data_request_t request, enum origin origin) {
	if (origin == ProtectedFile && policy->directory_rule && policy->directory_rule->bind.id) {
		return policy->files && request.lba == policy->sectors &&
		       (request.sectors == IpmDirectorySectors || (policy->directory_rule->write.id && request.sectors == 1)) &&
		       (request.operation == IpmDataRead || request.operation == IpmDataWrite);
	}
	if (origin != Directory) return permitted(policy, request);
	return policy->directory_rule && request.lba == IpmDataSectors - IpmDirectorySectors &&
	       request.sectors == IpmDirectorySectors &&
	       (request.operation == IpmDataRead || request.operation == IpmDataWrite);
}

/* 保護範囲の一部しか届かない場合、全体の一致を確認できないので発行しない。 */
static bool preserves_metadata(ipm_data_volume_t *volume, ipm_data_request_t request, enum origin origin) {
	const ipm_data_policy_t *policy = &volume->policy;
	const uint64_t first = request.lba * IpmStorageBlock;
	const uint64_t end = first + request.sectors * IpmStorageBlock;
	for (size_t i = first_metadata(policy, first); i < policy->metadata_count; ++i) {
		const ipm_data_metadata_t *range = &policy->metadata[i];
		if (range->offset >= end) break;
		if (origin != SystemFrame || range->offset < first || range->offset + metadata_size(range) > end) return false;

		const uint64_t span = (uint64_t)range->size << 32 | (range->offset - first);
		const uint64_t result = policy->call(DataMeasureWrite, span, policy->boot_epoch, volume->exchange);
		const bool matches = !result && !memcmp(policy->page, range->digest, sizeof(range->digest));
		memset(policy->page, 0, sizeof(range->digest));
		if (!matches || changed(policy) || __atomic_load_n(&volume->stopped, __ATOMIC_ACQUIRE)) return false;
	}
	return true;
}

/* 検査済みの転送は最大 8 セクター。両端の予約を照合してから未同期範囲を記録する。 */
static bool accept_transfer(ipm_data_volume_t *volume, ipm_data_request_t request, enum origin origin) {
	const bool file = origin == ProtectedFile;
	if (request.operation == IpmDataFlush) return true;

	const size_t word = request.lba / 64;
	const unsigned start = request.lba % 64;
	const uint64_t mask = (UINT64_C(1) << request.sectors) - 1;
	const uint64_t first = mask << start;
	const uint64_t next = start + request.sectors > 64 ? mask >> (64 - start) : 0;
	if (volume->policy.files) {
		const uint64_t low = volume->reserved[word] & first;
		const uint64_t high = next ? volume->reserved[word + 1] & next : 0;
		if (low != (file ? first : 0) || high != (file ? next : 0)) return false;
	}

	if (request.operation == IpmDataWrite) {
		if (!file && volume->policy.metadata_count && !preserves_metadata(volume, request, origin)) return false;
		mark_word(volume, word, first);
		if (next) mark_word(volume, word + 1, next);
	}
	return true;
}

static bool owner(const ipm_data_volume_t *volume) {
	return volume && volume->devices && volume->devices->data_owner == volume;
}

/* ファイル転送と管理情報の照合は同じ通信ページを使う。 */
static bool shared_page(const ipm_data_volume_t *volume) {
	return volume->policy.files || volume->policy.metadata_count;
}

static bool enter(ipm_data_volume_t *volume) {
	if (!owner(volume)) return false;
	return !shared_page(volume) || !__atomic_test_and_set(&volume->busy, __ATOMIC_ACQUIRE);
}

static void leave(ipm_data_volume_t *volume) {
	if (shared_page(volume)) __atomic_clear(&volume->busy, __ATOMIC_RELEASE);
}

static bool issue(ipm_data_volume_t *volume, ipm_data_request_t request, uint64_t now, enum origin origin) {
	if (volume->metadata_pending != (origin == Metadata) || !active(volume, now) ||
	    volume->pending.serial || volume->issued == UINT64_MAX ||
	    request.serial != volume->issued + 1 || !permitted_origin(&volume->policy, request, origin) ||
	    !accept_transfer(volume, request, origin))
		return false;

	volume->pending = request;
	volume->issued = request.serial;
	return true;
}

bool ipm_data_issue(ipm_data_volume_t *volume, ipm_resource_ref_t client,
		    ipm_data_request_t request, uint64_t now) {
	if (!enter(volume)) return false;
	const bool accepted = same(client, volume->policy.client) && issue(volume, request, now, Direct);
	leave(volume);
	return accepted;
}

/* ファイル側は時刻を渡さない。通常起動の無期限の媒体契約に限定する。 */
/* 封印する範囲だけを調べる。別のファイルや通常領域の同期は要求しない。 */
static bool extent_clean(const ipm_data_volume_t *volume, const ipm_storage_extent_t *entry) {
	if (!volume->unflushed.groups) return true;

	uint64_t first = entry->backing.base + entry->first_block;
	const uint64_t end = first + entry->blocks;
	while (first < end) {
		if (ipm_data_unflushed_word(volume, first / 64) & extent_mask(first, end)) return false;
		first += 64 - first % 64;
	}
	return true;
}

bool ipm_data_extent_synced(const ipm_storage_t *file) {
	if (!file || !file->registry || !file->registry->volume) return false;
	ipm_data_volume_t *volume = file->registry->volume;
	if (!enter(volume)) return false;

	const bool synced = volume->policy.files == file->registry && ipm_storage_registered(file) &&
		!volume->metadata_pending && active(volume, volume->last_time) &&
		file->phase == IpmStorageReady && file->version && !file->unverified_blocks &&
		volume->writer != file && __atomic_load_n(&file->synced_serial, __ATOMIC_ACQUIRE) == file->data_serial &&
		extent_clean(volume, &file->registry->entries[file->slot]);
	leave(volume);
	return synced;
}

static bool begin_write(ipm_data_volume_t *volume, ipm_storage_t *file, const ipm_storage_ticket_t *ticket) {
	if (volume->policy.files != file->registry || file->unverified_blocks || !ipm_storage_registered(file) ||
	    volume->original.contract.expires != UINT64_MAX ||
	    volume->issued > UINT64_MAX - 2 || volume->exchange > UINT64_MAX - 2 ||
	    !ipm_storage_current(file, ticket) || !ticket->blocks || ticket->blocks > 8 ||
	    ticket->first_block < ticket->extent_start || ticket->extent_blocks < ticket->blocks ||
	    ticket->first_block - ticket->extent_start > ticket->extent_blocks - ticket->blocks)
		return false;

	const ipm_data_request_t request = {
		.serial = volume->issued + 1, .lba = ticket->first_block,
		.sectors = (uint32_t)ticket->blocks, .operation = IpmDataWrite,
	};
	if (!issue(volume, request, volume->last_time, ProtectedFile)) return false;
	volume->writer = file;
	file->data_serial = request.serial;
	return true;
}

bool ipm_data_begin_write(ipm_storage_t *file, const ipm_storage_ticket_t *ticket) {
	ipm_data_volume_t *volume = file->registry->volume;
	if (!enter(volume)) return false;
	const bool accepted = begin_write(volume, file, ticket);
	leave(volume);
	return accepted;
}

void ipm_data_stop(ipm_data_volume_t *volume) {
	if (!owner(volume) || __atomic_exchange_n(&volume->stopped, true, __ATOMIC_ACQ_REL)) return;
	if (volume->policy.files && !changed(&volume->policy))
		ipm_storage_observe_backing(volume->policy.files, SIZE_MAX, NULL);
}

/* 完了報告自体は正しい。内容が一致しないことを別に通知し、再発行は認めない。 */
void ipm_data_reject_read(ipm_data_volume_t *volume) {
	ipm_data_stop(volume);
	if (!enter(volume)) return;
	if (volume->policy.call && !volume->pending.serial && volume->issued)
		volume->policy.call(DataFileRejected, volume->issued, volume->policy.boot_epoch, volume->exchange);
	leave(volume);
}

static bool complete(ipm_data_volume_t *volume, ipm_resource_ref_t adapter,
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

	if (expected.operation == IpmDataWrite) {
		volume->last_write = expected.serial;
		if (volume->writer || volume->directory_write) {
			/* 次の発行番号は受付時に確保済み。同期の間に別の要求を挟まない。 */
			volume->pending = (ipm_data_request_t){.serial = ++volume->issued, .operation = IpmDataFlush};
			return true;
		}
	}
	if (expected.operation == IpmDataFlush) {
		volume->flushed_write = volume->last_write;
		volume->directory_write = false;
		volume->unflushed.groups = 0;
		if (volume->writer) {
			__atomic_store_n(&volume->writer->synced_serial, volume->flushed_write, __ATOMIC_RELEASE);
			volume->writer = NULL;
		}
	}
	volume->pending = (ipm_data_request_t){0};
	return true;
}

bool ipm_data_complete(ipm_data_volume_t *volume, ipm_resource_ref_t adapter,
		       ipm_data_request_t report, bool success, uint64_t now) {
	if (!enter(volume)) return false;
	const bool accepted = complete(volume, adapter, report, success, now);
	leave(volume);
	return accepted;
}

static bool dispatch(ipm_data_volume_t *volume, const uint8_t *frame, size_t size) {
	/* この通信路は期限なしの起動時契約専用。時限契約には保護時計が必要。 */
	if (!volume || !volume->lease || volume->original.contract.expires != UINT64_MAX ||
	    !frame || size != IpmDataFrameSize || frame[0] != 2 || frame[3] || ipm_read_le32(frame + 12) ||
	    ipm_read_le64(frame + 40) != volume->policy.boot_epoch || volume->exchange == UINT64_MAX ||
	    ipm_read_le64(frame + 48) != volume->exchange + 1)
		return false;

	const ipm_resource_ref_t sender = {ipm_read_le32(frame + 4), ipm_read_le32(frame + 8)};
	/* ファイルの書き込みには同期の報告枠も残す。 */
	const uint64_t remaining = (volume->writer || volume->directory_write) && volume->pending.operation == IpmDataWrite ? 2 : 1;
	if (volume->exchange >= UINT64_MAX - remaining &&
	    (frame[1] != 2 || !volume->pending.serial || !same(sender, volume->policy.adapter)))
		return false;

	/* 受付後は拒否でも通信の通番を消費する。媒体の発行番号とは独立に扱う。 */
	volume->exchange++;
	const ipm_data_request_t request = {
		.serial = ipm_read_le64(frame + 16), .lba = ipm_read_le64(frame + 24),
		.sectors = ipm_read_le32(frame + 32), .operation = ipm_read_le32(frame + 36),
	};
	if (frame[1] == 1 && !frame[2])
		return same(sender, volume->policy.client) && issue(volume, request, 0, SystemFrame);
	if (frame[1] != 2) return false;
	if (frame[2] > 1) {
		if (volume->pending.serial && same(sender, volume->policy.adapter)) ipm_data_stop(volume);
		return false;
	}
	return complete(volume, sender, request, frame[2] == 1, 0);
}

/* 読み出したセクターのうち、登録したバイト範囲の照合値だけが制御ページに戻る。 */
static bool check_metadata(ipm_data_volume_t *volume, const ipm_data_metadata_t *range, bool *mismatch) {
	const ipm_data_policy_t *policy = &volume->policy;
	const uint32_t length = range->offset % IpmStorageBlock + metadata_size(range);
	const ipm_data_request_t read = {
		.serial = volume->issued + 1, .lba = range->offset / IpmStorageBlock,
		.sectors = (length + IpmStorageBlock - 1) / IpmStorageBlock, .operation = IpmDataRead};
	if (!issue(volume, read, volume->last_time, Metadata)) return false;

	const uint64_t span = (uint64_t)range->size << 32 | range->offset;
	if (policy->call(DataMetadataRead, read.serial, span, volume->exchange) != DataSubmit) return false;
	const bool ok = policy->page[1] == 2 && dispatch(volume, policy->page, IpmDataFrameSize);
	if (policy->call(DataDecide, ok, policy->boot_epoch, volume->exchange) ||
	    !ok || volume->pending.serial || !active(volume, volume->last_time)) return false;

	*mismatch = memcmp(policy->page, range->digest, sizeof(range->digest)) != 0;
	return !*mismatch;
}

bool ipm_data_verify_metadata(ipm_data_volume_t *volume) {
	if (!enter(volume)) return false;
	const ipm_data_policy_t *policy = &volume->policy;
	if (!volume->metadata_pending || volume->issued || volume->exchange ||
	    volume->original.contract.expires != UINT64_MAX || !active(volume, volume->last_time)) {
		leave(volume);
		return false;
	}

	bool mismatch = false;
	volume->exchange = 1;
	bool ok = !policy->call(DataDefer, policy->metadata_count, policy->boot_epoch, volume->exchange);
	for (size_t i = 0; ok && i < policy->metadata_count; ++i)
		ok = check_metadata(volume, &policy->metadata[i], &mismatch);
	memset(policy->page, 0, IpmStorageLimit);
	if (!ok) {
		ipm_data_stop(volume);
		leave(volume);
		if (mismatch) ipm_data_reject_read(volume);
		return false;
	}

	ok = policy->call(DataResume, volume->issued, policy->boot_epoch, volume->exchange) == DataSubmit;
	if (ok) __atomic_store_n(&volume->metadata_pending, false, __ATOMIC_RELEASE);
	else ipm_data_stop(volume);
	leave(volume);
	return ok;
}

/* 停止通知を受けた受付枠から追加の転送を発行しない。 */
static bool can_transfer(const ipm_storage_t *file, const ipm_storage_ticket_t *ticket) {
	return ipm_storage_open(file) && ipm_storage_current(file, ticket) && ipm_time_permits(file->limit) &&
	       __atomic_load_n(&file->scope->receiving, __ATOMIC_ACQUIRE) == (IpmReceiveActive | IpmReceiveSending);
}

/* 先頭に端数があると 4 KiB の読み取りでも最大 9 セクターになる。
 * 全範囲の予約と権限を確認してから、制御ページに収まる単位で発行する。 */
static bool read_plan(ipm_data_volume_t *volume, const ipm_storage_t *file,
		      const ipm_storage_ticket_t *ticket, ipm_data_request_t plan[2]) {
	const uint64_t count = ticket->blocks > 8 ? 2 : 1;
	if (!volume->policy.page || !volume->policy.call || volume->policy.files != file->registry ||
	    volume->original.contract.expires != UINT64_MAX || volume->pending.serial ||
	    !active(volume, volume->last_time) || volume->issued > UINT64_MAX - count ||
	    volume->exchange > UINT64_MAX - count || file->phase != IpmStorageReading ||
	    !can_transfer(file, ticket) || !ticket->blocks || ticket->blocks > sizeof(file->snapshot) / IpmStorageBlock ||
	    ticket->first_block < ticket->extent_start || ticket->extent_blocks < ticket->blocks ||
	    ticket->first_block - ticket->extent_start > ticket->extent_blocks - ticket->blocks)
		return false;

	for (uint64_t i = 0; i < count; ++i) {
		const uint64_t left = ticket->blocks - i * 8;
		plan[i] = (ipm_data_request_t){
			.serial = volume->issued + i + 1, .lba = ticket->first_block + i * 8,
			.sectors = left < 8 ? (uint32_t)left : 8, .operation = IpmDataRead,
		};
		if (!permitted_origin(&volume->policy, plan[i], ProtectedFile) || !accept_transfer(volume, plan[i], ProtectedFile)) return false;
	}
	return true;
}

static bool read_page(ipm_data_volume_t *volume, ipm_data_request_t request, enum origin origin) {
	uint8_t *page = volume->policy.page;
	ipm_data_call_t call = volume->policy.call;
	if (!issue(volume, request, volume->last_time, origin)) return false;

	const uint64_t extent = (uint64_t)request.sectors << 32 | request.lba;
	if (call(DataFileRead, request.serial, extent, volume->exchange) != DataSubmit) return false;
	const bool allowed = page[1] == 2 && dispatch(volume, page, IpmDataFrameSize);
	if (call(DataDecide, allowed, volume->policy.boot_epoch, volume->exchange) ||
	    !allowed || volume->pending.serial || !active(volume, volume->last_time)) return false;

	return true;
}

static bool read_part(ipm_data_volume_t *volume, ipm_data_request_t request, uint8_t *destination) {
	if (!read_page(volume, request, ProtectedFile)) return false;
	memcpy(destination, volume->policy.page, request.sectors * IpmStorageBlock);
	return true;
}

ipm_data_fetch_t ipm_data_read_file(ipm_storage_t *file, const ipm_storage_ticket_t *ticket) {
	ipm_data_volume_t *volume = file->registry->volume;
	if (!enter(volume)) return IpmFetchDenied;
	ipm_data_request_t plan[2] = {0};
	if (!read_plan(volume, file, ticket, plan)) {
		leave(volume);
		return IpmFetchDenied;
	}

	ipm_time_limit_t *const limit = file->limit;
	bool ok = read_part(volume, plan[0], file->snapshot);
	const bool interrupted = ok && plan[1].serial && (file->limit != limit || !can_transfer(file, ticket));
	if (ok && plan[1].serial && !interrupted)
		ok = read_part(volume, plan[1], file->snapshot + IpmStorageLimit);
	memset(volume->policy.page, 0, IpmStorageLimit);
	if (!ok) ipm_data_stop(volume);
	leave(volume);
	return ok && !interrupted ? IpmFetchComplete : IpmFetchFailed;
}

/* 通常要求と同じ検査を通す。書き込みと同期の間は受付枠を解放しない。 */
static bool write_and_sync(ipm_data_volume_t *volume, ipm_data_request_t write) {
	uint8_t *page = volume->policy.page;
	ipm_data_call_t call = volume->policy.call;
	const uint64_t extent = (uint64_t)write.sectors << 32 | write.lba;
	uint64_t result = call(DataFileWrite, write.serial, extent, volume->exchange);
	for (unsigned report = 0; report < 2; ++report) {
		if (result != DataSubmit) return false;
		const bool allowed = page[1] == 2 && dispatch(volume, page, IpmDataFrameSize);
		result = call(DataDecide, allowed, volume->policy.boot_epoch, volume->exchange);
		if (!allowed) return false;
	}
	return !result && !volume->writer && !volume->pending.serial &&
	       volume->flushed_write == write.serial && active(volume, volume->last_time);
}

static bool transfer_file(ipm_data_volume_t *volume, ipm_storage_t *file, uint8_t *page) {
	const ipm_data_request_t write = volume->pending;
	if (file->phase != IpmStorageWriting || !active(volume, volume->last_time) ||
	    write.operation != IpmDataWrite || write.serial != file->data_serial ||
	    write.lba != file->ticket.first_block || write.sectors != file->ticket.blocks ||
	    !write.sectors || write.sectors > IpmStorageLimit / IpmStorageBlock)
		return false;

	const size_t bytes = (size_t)write.sectors * IpmStorageBlock;
	memcpy(page, file->snapshot, bytes);
	if (!can_transfer(file, &file->ticket)) return false;
	return write_and_sync(volume, write);
}

bool ipm_data_transfer_file(ipm_storage_t *file) {
	if (!file || !file->registry) return false;
	ipm_data_volume_t *volume = file->registry->volume;
	if (!enter(volume)) return false;
	if (volume->writer != file) {
		leave(volume);
		return false;
	}

	uint8_t *page = volume->policy.page;
	const bool accepted = page && volume->policy.call && transfer_file(volume, file, page);
	if (page) memset(page, 0, IpmStorageLimit);
	if (!accepted) ipm_data_stop(volume);
	leave(volume);
	return accepted;
}

/* 名前の確定後、署名で指定された一件だけを通常入出力の外側に予約する。 */
bool ipm_data_attach_extent(ipm_data_volume_t *volume, ipm_storage_registry_t *files) {
	if (!files || files->count != 1 || !files->entries) return false;
	const ipm_storage_t *file = files->entries->storage;
	if (!file || file->registry != files || !enter(volume)) return false;
	ipm_data_policy_t policy = volume->policy;
	const ipm_directory_rule_t *rule = policy.directory_rule;
	const bool idle = !policy.files && !volume->metadata_pending && !volume->pending.serial;
	policy.files = files;
	policy.space = file->backing.space;
	const bool ok = idle && rule && rule->bind.id && !file->version &&
		file->file.id == rule->file.id && file->file.generation == rule->file.generation &&
		file->backing.base == policy.sectors && file->backing.blocks == IpmDirectorySectors &&
		!file->first_block && file->blocks == IpmDirectorySectors && valid_files(&policy) &&
		ipm_directory_matches_rule(file->directory, rule, policy.boot_epoch);
	if (ok) {
		volume->policy.files = policy.files;
		volume->policy.space = policy.space;
		policy.files->volume = volume;
		reserve_file(volume, policy.files->entries);
	}
	leave(volume);
	return ok;
}

/* 初期化時は全域、内容更新時は書き込んだセクターを読み戻す。 */
static bool confirm_extent(ipm_data_volume_t *volume, ipm_storage_t *file) {
	if (file->version > 1 || file->initialized_blocks != IpmDirectorySectors ||
	    !volume->policy.page || !volume->policy.call || !enter(volume)) return false;
	const ipm_data_request_t read = {
		volume->issued + 1, volume->policy.sectors, file->version ? 1 : IpmDirectorySectors, IpmDataRead,
	};
	static const uint8_t zeros[IpmStorageLimit];
	const bool read_ok = volume->policy.directory_rule->bind.id && volume->policy.files == file->registry &&
		file->ticket.first_block == read.lba && file->ticket.blocks == read.sectors &&
		can_transfer(file, &file->ticket) && read_page(volume, read, ProtectedFile);
	const uint8_t *expected = file->version ? file->snapshot : zeros;
	const bool ok = read_ok && !memcmp(volume->policy.page, expected, read.sectors * IpmStorageBlock);
	memset(volume->policy.page, 0, IpmStorageLimit);
	if (!ok) ipm_data_stop(volume);
	leave(volume);
	if (read_ok && !ok) ipm_data_reject_read(volume);
	return ok;
}

bool ipm_data_confirm_publication(ipm_storage_t *file) {
	ipm_data_volume_t *volume = file->registry->volume;
	if (file->phase != IpmStorageRecorded || !file->data_serial ||
	    __atomic_load_n(&file->synced_serial, __ATOMIC_ACQUIRE) != file->data_serial) return false;

	/* 専用領域だけが同期に加えて公開前の読み戻しを要求する。 */
	if (!volume->policy.directory_rule) return true;
	if (!ipm_storage_begin_handoff(file)) return false;

	const bool confirmed = confirm_extent(volume, file);
	ipm_ea01_end_handoff(file->scope);
	return confirmed;
}

/* 同じ受付枠で旧版、書き込み、同期、読み戻しの四件を順に検査する。 */
static bool directory_matches(ipm_data_volume_t *volume, const uint8_t *expected, bool *mismatch) {
	const ipm_data_request_t read = {
		volume->issued + 1, IpmDataSectors - IpmDirectorySectors, IpmDirectorySectors, IpmDataRead,
	};
	if (!read_page(volume, read, Directory)) return false;
	*mismatch = memcmp(volume->policy.page, expected, IpmStorageLimit) != 0;
	return !*mismatch;
}

static bool replace_directory(ipm_data_volume_t *volume, const uint8_t *before,
			      const uint8_t *after, bool *mismatch) {
	if (!directory_matches(volume, before, mismatch)) return false;

	const ipm_data_request_t write = {
		volume->issued + 1, IpmDataSectors - IpmDirectorySectors, IpmDirectorySectors, IpmDataWrite,
	};
	if (!issue(volume, write, volume->last_time, Directory)) return false;
	volume->directory_write = true;
	memcpy(volume->policy.page, after, IpmStorageLimit);
	return write_and_sync(volume, write) && directory_matches(volume, after, mismatch);
}

bool ipm_data_replace_directory(ipm_data_volume_t *volume, const uint8_t *before, const uint8_t *after) {
	if (!enter(volume)) return false;
	uint8_t *page = volume->policy.page;
	const ipm_region_t regions[] = {
		{volume, sizeof(*volume)}, {page, IpmStorageLimit},
		{before, IpmStorageLimit}, {after, IpmStorageLimit},
	};
	if (!volume->policy.directory_rule || volume->metadata_pending || volume->pending.serial ||
	    volume->issued > UINT64_MAX - 4 || volume->exchange > UINT64_MAX - 4 ||
	    !ipm_disjoint(regions[2], regions, 2) || !ipm_disjoint(regions[3], regions, 3) ||
	    !memcmp(before, after, IpmStorageLimit)) {
		leave(volume);
		return false;
	}

	bool mismatch = false;
	const bool ok = replace_directory(volume, before, after, &mismatch);
	memset(page, 0, IpmStorageLimit);
	if (!ok) ipm_data_stop(volume);
	leave(volume);
	if (mismatch) ipm_data_reject_read(volume);
	return ok;
}

bool ipm_data_dispatch(ipm_data_volume_t *volume, const uint8_t *frame, size_t size) {
	if (!enter(volume)) return false;
	const bool accepted = !volume->metadata_pending && dispatch(volume, frame, size);
	leave(volume);
	return accepted;
}
