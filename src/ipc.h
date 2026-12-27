/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_IPC_H
#define IPM_IPC_H

#include "ea01_dispatch.h"

enum {
	IpmIpcRead = 1u << 0,
	IpmIpcLink = 1u << 6,
	IpmIpcUnlink = 1u << 7,
	IpmIpcControl = 1u << 12,
	IpmIpcSend = 1u << 13,
	IpmIpcReceive = 1u << 14,
	IpmIpcMaxBytes = 1024,
};

typedef struct ipm_ipc_message {
	ipm_ea01_ref_t channel, source, target, buffer, authority;
	uint64_t serial, version, offset, length;
} ipm_ipc_message_t;

/* 一方向の通信路。登録時に両端の主体と受信先を固定し、閉鎖後は再利用しない。
 * check は対象世代と範囲を含む現在の権限を検査する。deliver は予約済みの端点へ
 * 戻る前に一度だけ複製する。いずれも保護領域の処理であり、受付へ再入しない。 */
typedef struct ipm_ipc_policy {
	ipm_ea01_ref_t channel, buffer;
	uint64_t max_length, messages, bytes;
	struct ipm_time_limit *limit;
	bool (*check)(void *, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		      ipm_ea01_ref_t object, uint64_t offset, uint64_t length);
	void (*deliver)(void *, const ipm_ipc_message_t *, const uint8_t *);
	void *context;
} ipm_ipc_policy_t;

typedef struct ipm_ipc {
	ipm_ipc_policy_t policy;
	ipm_ea01_scope_t source, target;
	/* 送信元の保護済み Buffer。差替えは受付と直列化する。 */
	ipm_cbor_span_t input;
	uint64_t version;

	bool bound, connected, closed;
	uint64_t sent, bytes, received;
	ipm_ipc_message_t pending, last_delivery;
	uint8_t snapshot[IpmIpcMaxBytes];
} ipm_ipc_t;

bool ipm_ipc_bind(ipm_ipc_t *ipc, const ipm_ipc_policy_t *policy,
		  const ipm_ea01_scope_config_t *source, const ipm_ea01_scope_config_t *target);

#endif
