/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_SERVICE_H
#define IPM_SERVICE_H

#include "ipc.h"

/* IPM が一つのサービスに予約する枠。解除後も識別子と最後の世代を保持する。 */
typedef struct ipm_service {
	ipm_ea01_ref_t ref;
	uint64_t epoch;
	bool active;
	ipm_ipc_t *channel;
	/* 回収後も旧世代の制御記録と受付の終端を保持する。 */
	const ipm_ipc_t *retired;
} ipm_service_t;

/* 一つの解除済みサービスに対する再登録要求。通信の権限は含まない。 */
typedef struct ipm_service_rule {
	uint64_t epoch;
	ipm_ipc_peer_t requester;
	ipm_ea01_ref_t previous, authority;
	ipm_ea01_ref_t scope, control, supervisor;
} ipm_service_rule_t;

struct ipm_memory_policy;
struct ipm_boot_rules;
typedef struct ipm_service_renewal {
	const struct ipm_memory_policy *policy;
	const struct ipm_boot_rules *rules;
	ipm_service_t *service;
	ipm_service_rule_t rule;
	ipm_ea01_scope_t scope;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t records[4];
	uint8_t envelopes[4 * 128];
	bool consumed;
} ipm_service_renewal_t;

bool ipm_service_renewal_declared(const struct ipm_boot_rules *rules, const ipm_service_rule_t *rule);
bool ipm_service_bind_renewal(ipm_service_renewal_t *renewal, ipm_service_t *service,
			      const struct ipm_memory_policy *policy,
			      const ipm_service_rule_t *rule);

size_t ipm_service_receive_renewal(ipm_service_renewal_t *renewal, uint64_t epoch,
				   ipm_ipc_peer_t peer, const uint8_t *frame, size_t size,
				   uint8_t *reply, size_t capacity);

/* 認可済みの変更を直列に反映する内部処理。登録だけでは通信できない。 */
bool ipm_service_register(ipm_service_t *service, uint64_t epoch, ipm_ea01_ref_t ref);
bool ipm_service_unregister(ipm_service_t *service, ipm_ea01_ref_t ref);

/* 新しい通信路と専用の受付領域を渡す。旧台帳は旧通信路が保持する。 */
bool ipm_service_bind(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_ipc_t *channel,
		      const ipm_ipc_policy_t *policy, const ipm_ea01_scope_config_t *source,
		      const ipm_ea01_scope_config_t *target, ipm_ea01_ref_t send, ipm_ea01_ref_t receive);

/* 認可された両端を一度だけ登録する。サービスの世代は VM の世代と独立している。 */
bool ipm_service_attach(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch,
			ipm_ipc_peer_t client, ipm_ipc_peer_t server);

size_t ipm_service_receive(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch,
			   ipm_ipc_peer_t peer, const uint8_t *frame, size_t size,
			   uint8_t *reply, size_t capacity);
bool ipm_service_replace(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_ipc_peer_t peer,
			 ipm_ipc_update_t update);

#endif
