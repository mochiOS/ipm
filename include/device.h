/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_DEVICE_H
#define IPM_DEVICE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "memory.h"

/* One bit per function in the immutable, generation-bound PCI inventory. */
enum { IpmDeviceWords = 4 };

typedef struct ipm_device_set {
	uint64_t words[IpmDeviceWords];
} ipm_device_set_t;

typedef struct ipm_device_access {
	uint64_t dma_bytes;
	uint64_t mmio_bytes;
	uint32_t mmio_offset;
	uint8_t bar;
	uint8_t interrupts;
	uint8_t dma_permissions;
	uint8_t reset;
} ipm_device_access_t;

typedef struct ipm_device_contract {
	ipm_resource_ref_t group;
	ipm_resource_ref_t driver;
	ipm_resource_ref_t profile;
	ipm_device_set_t members;
	ipm_device_access_t access;
	uint8_t window_version;
	bool single_msi;
	uint8_t bar_digest[32];
	uint64_t expires;
} ipm_device_contract_t;

/* 認証済みの強制経路が、直近の返却後に今回の公開範囲全体を初期化した記録。 */
typedef struct ipm_device_clearance {
	ipm_device_contract_t destination;
	uint64_t after_retirement;
	bool complete;
} ipm_device_clearance_t;

typedef enum ipm_device_phase {
	IpmDeviceIdle,
	IpmDeviceIssued,
	IpmDeviceStopping,
	IpmDeviceQuarantined,
} ipm_device_phase_t;

typedef struct ipm_device_lease {
	ipm_device_contract_t contract;
	uint64_t sequence;
	ipm_device_phase_t phase;
	/* PCI 機能を予約した場合の Requester ID。列挙位置だけの契約では 0。 */
	uint16_t window_requester;
	/* 非ゼロなら、この契約に照合して消費した初期化証拠の基準。 */
	uint64_t cleared_after;
} ipm_device_lease_t;

/* 取得時の割当と照合する。停止後の再発行や同じ番号の別機器を認めない。 */
bool ipm_device_unchanged(const ipm_device_lease_t *saved, const ipm_device_lease_t *current);

/* A single IPM writer owns this table for one boot epoch. Group IDs are
 * dense indices starting at one. A lease survives a lost handoff reply. */
enum { IpmDeviceGroups = IpmDeviceWords * 64 };

typedef struct ipm_device_table {
	ipm_device_set_t occupied;
	ipm_device_set_t invalidated;
	/* 同じ停止・消去範囲に属した機能の代表番号。0 は独立、他は番号に1を加えた値。 */
	uint16_t cleared_with[IpmDeviceGroups];
	/* 同一起動内で返却順を固定する。グループの組み替えでも履歴を引き継ぐ。 */
	uint64_t retirement;
	uint64_t retired_at[IpmDeviceGroups];
	unsigned high_water;
	ipm_device_lease_t leases[IpmDeviceGroups];
	/* 起動中は単一の Data 媒体の予約表と発行履歴を引き継ぐ。 */
	struct ipm_data_volume *data_owner;
} ipm_device_table_t;

/* 保護された列挙表の位置と、署名対象の PCI 機能番号を区別する。 */
typedef struct ipm_pci_member {
	uint16_t requester;
	uint16_t reset_group;
	uint8_t index;
	bool aliases_resolved;
} ipm_pci_member_t;

/* 期待する構成員と実測した構成員は別々に受け取る。 */
bool ipm_pci_members(ipm_device_set_t *members, uint16_t group,
		     const uint16_t *expected, size_t expected_count,
		     const ipm_pci_member_t *observed, size_t observed_count);

/* The registered contract is supplied by IPM policy. The observed contract
 * must come from mBoot after isolation and stop-path verification. Neither
 * input is a driver message. No lease operation is needed for individual I/O. */
const ipm_device_lease_t *ipm_device_issue(ipm_device_table_t *table,
		const ipm_device_contract_t *registered, const ipm_device_contract_t *observed,
		uint64_t now);

/* 再利用には旧割り当ての停止記録とは別に、今回の公開先に対する証拠が必要。 */
const ipm_device_lease_t *ipm_device_reissue(ipm_device_table_t *table,
		const ipm_device_contract_t *registered, const ipm_device_contract_t *observed,
		const ipm_device_clearance_t *clearance, uint64_t now);

/* Version 1 registers only the disposable block adapter for this boot. */
const ipm_device_lease_t *ipm_device_bind_block(ipm_device_table_t *table,
					       const uint8_t *frame, size_t size);

/* 専用 Data 媒体。試験用の単発読み取り契約とは相互に変換しない。 */
enum { IpmDataProfile = 3, IpmDataSectors = 262144 };
const ipm_device_lease_t *ipm_device_bind_data(ipm_device_table_t *table,
					      const uint8_t *frame, size_t size);

/* 起動署名を確認した契約原本と mBoot が実測した資源を別々に受け取る。 */
enum { IpmDeviceWindowBytes = 48, IpmBarDigestBytes = 32, IpmDeviceMaxInterrupts = 2 };

/* 複数 BAR の契約は、署名と観測の各レコードに一覧の SHA-256 を付ける。 */
static inline size_t ipm_window_bytes(uint8_t version) {
	return IpmDeviceWindowBytes + ((version == 7 || version == 8) ? IpmBarDigestBytes : 0);
}
/* 機器 VM のアドレス空間の上限。実際の DMA 許可範囲は変換表でさらに絞る。 */
enum { IpmDeviceMaxDmaBytes = 512 * 1024 * 1024, IpmDeviceMaxMmioBytes = 256 * 1024 };
enum { IpmDisplayProfile = 4, IpmInputProfile = 5 };
const ipm_device_lease_t *ipm_device_bind_input(ipm_device_table_t *table,
                                               const uint8_t *policy, size_t policy_size,
                                               const uint8_t *frame, size_t size);

const ipm_device_lease_t *ipm_device_bind_window(ipm_device_table_t *table,
						const uint8_t *policy, size_t policy_size,
						const uint8_t *frame, size_t size);

/* 予約時からの経過ミリ秒で判定する。照合しても期限は延長しない。 */
bool ipm_device_recheck_window(const ipm_device_lease_t *lease, const uint8_t *policy,
			       const uint8_t *frame, size_t size, uint64_t elapsed_ms);

/* System と IPM を除く所有者ごとに一件の予約を保持する。 */
enum { IpmDeviceOwners = 6 };

typedef struct ipm_device_batch {
	const ipm_device_lease_t *leases[IpmDeviceOwners];
	size_t count;
} ipm_device_batch_t;

#ifdef IPM_TEST_QEMU_NVME
enum { IpmNvmeOwners = IpmDeviceOwners, IpmNvmeFrame = 48 };
typedef ipm_device_batch_t ipm_nvme_batch_t;

const ipm_device_lease_t *ipm_device_bind_nvme(ipm_device_table_t *table,
					      const uint8_t *frame, size_t size);

bool ipm_device_bind_inventory(ipm_device_table_t *table, ipm_nvme_batch_t *batch,
			       const uint8_t *frames, size_t size);

#endif

bool ipm_device_stop(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence);

bool ipm_device_quarantine(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence);

/* 信頼された監視元が遅延書き込みや別名経由の変更を検出した場合に呼ぶ。
 * 対象が不明のときは全体を遮断する。物理停止の完了を意味しない。 */
void ipm_device_invalidate(ipm_device_table_t *table, const ipm_device_set_t *affected);

/* mBoot が同じ世代と発行番号について確認した項目だけを渡す。 */
enum {
	IpmIrqStopped = 1 << 0,
	IpmDmaStopped = 1 << 1,
	IpmTranslationsInvalidated = 1 << 2,
	IpmResetScopeVerified = 1 << 3,
	IpmDeviceReset = 1 << 4,
	IpmDeviceCleared = 1 << 5,

	IpmDeviceRetirementComplete = IpmIrqStopped | IpmDmaStopped | IpmTranslationsInvalidated |
				      IpmResetScopeVerified | IpmDeviceReset | IpmDeviceCleared,
};

bool ipm_device_retire(ipm_device_table_t *table, ipm_resource_ref_t group, uint64_t sequence,
		       uint32_t confirmed);

#endif
