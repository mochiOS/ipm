/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_SERVICE_H
#define IPM_SERVICE_H

#include "ipc.h"

/* 送信元は mBoot が付けた VM 参照と、IPM が受信したポートで識別する。 */
typedef struct ipm_service_peer {
	ipm_ea01_ref_t vm;
	unsigned port;
} ipm_service_peer_t;

/* IPM が一つのサービスに予約する枠。解除後も識別子と最後の世代を保持する。 */
typedef struct ipm_service {
	ipm_ea01_ref_t ref;
	uint64_t epoch;
	bool active;
	ipm_ipc_t *channel;
	ipm_service_peer_t client, server;
	/* 回収後も旧世代の制御記録と受付の終端を保持する。 */
	const ipm_ipc_t *retired;
} ipm_service_t;

/* 認可済みの変更を直列に反映する内部処理。登録だけでは通信できない。 */
bool ipm_service_register(ipm_service_t *service, uint64_t epoch, ipm_ea01_ref_t ref);
bool ipm_service_unregister(ipm_service_t *service, ipm_ea01_ref_t ref);

/* 新しい通信路と専用の受付領域を渡す。旧台帳は旧通信路が保持する。 */
bool ipm_service_bind(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_ipc_t *channel,
		      const ipm_ipc_policy_t *policy, const ipm_ea01_scope_config_t *source,
		      const ipm_ea01_scope_config_t *target, ipm_ea01_ref_t send, ipm_ea01_ref_t receive);

/* 認可された両端を一度だけ登録する。サービスの世代は VM の世代と独立している。 */
bool ipm_service_attach(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch,
			ipm_service_peer_t client, ipm_service_peer_t server);

size_t ipm_service_receive(ipm_service_t *service, ipm_ea01_ref_t ref, uint64_t epoch,
			   ipm_service_peer_t peer, const uint8_t *frame, size_t size,
			   uint8_t *reply, size_t capacity);
bool ipm_service_replace(ipm_service_t *service, ipm_ea01_ref_t ref, ipm_service_peer_t peer,
			 ipm_ipc_update_t update);

#endif
