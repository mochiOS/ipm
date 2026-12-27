/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "data_volume.h"
#include "ipm_endian.h"

static bool same(ipm_resource_ref_t a, ipm_resource_ref_t b) {
	return a.id && a.generation && a.id == b.id && a.generation == b.generation;
}

/* 時計と割当の観測は単調に進める。後から古い対応が戻っても再開しない。 */
static bool active(ipm_data_volume_t *volume, uint64_t now) {
	if (volume->stopped || !volume->lease) return false;
	if (now < volume->last_time || now >= volume->original.contract.expires ||
	    !same(volume->policy.group, volume->original.contract.group) ||
	    !same(volume->policy.adapter, volume->original.contract.driver) ||
	    !ipm_device_unchanged(&volume->original, volume->lease)) {
		ipm_data_stop(volume);
		return false;
	}

	volume->last_time = now;
	return true;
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

	ipm_data_volume_t initial = {.policy = *policy, .lease = lease, .original = *lease};
	if (!active(&initial, now)) return false;
	*volume = initial;
	return true;
}

static bool permitted(const ipm_data_policy_t *policy, ipm_data_request_t request) {
	if (!(policy->rights & request.operation)) return false;
	if (request.operation == IpmDataFlush) return !request.lba && !request.sectors;
	if (request.operation != IpmDataRead && request.operation != IpmDataWrite) return false;

	/* 共有ページは 4 KiB。末尾の加算で範囲を判定しない。 */
	if (!request.sectors || request.sectors > 8 || request.lba < policy->first) return false;
	const uint64_t offset = request.lba - policy->first;
	return offset < policy->sectors && request.sectors <= policy->sectors - offset;
}

bool ipm_data_issue(ipm_data_volume_t *volume, ipm_resource_ref_t client,
		    ipm_data_request_t request, uint64_t now) {
	if (!volume || !active(volume, now) || !same(client, volume->policy.client) ||
	    volume->pending.serial || volume->issued == UINT64_MAX ||
	    request.serial != volume->issued + 1 || !permitted(&volume->policy, request))
		return false;

	volume->pending = request;
	volume->issued = request.serial;
	return true;
}

void ipm_data_stop(ipm_data_volume_t *volume) {
	if (volume) volume->stopped = true;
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
	if (expected.operation == IpmDataFlush) volume->flushed_write = volume->last_write;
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
