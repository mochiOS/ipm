/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_NETWORK_H
#define IPM_NETWORK_H

#include "ea01_dispatch.h"

enum { IpmDatagramLimit = 1200, IpmUdp = 17 };

typedef struct ipm_send_ticket {
	ipm_ea01_ref_t scope, principal, endpoint, buffer, adapter;
	uint64_t serial, version, offset, length;
	uint8_t address[4];
	uint16_t port;
	uint8_t protocol;
} ipm_send_ticket_t;

typedef enum ipm_network_result {
	IpmNetworkUnknown,
	IpmNetworkAccepted,
	IpmNetworkRefused,
} ipm_network_result_t;

/* 一つの登録に属する送信経路。バッファの版と残量は要求ごとに検査する。 */
typedef struct ipm_network_route {
	ipm_ea01_ref_t scope, owner, recipient, endpoint, adapter;
	uint64_t reference_epoch;
	uint8_t address[4];
	uint16_t port;
} ipm_network_route_t;

/* 送信専用の登録。宛先は名前解決後の IPv4 アドレスとポートに固定する。
 * 一つの受信処理が直列化し、アダプターは戻る前に値を自身の領域に写す。 */
typedef struct ipm_network {
	ipm_ea01_scope_t *scope;
	ipm_ea01_ref_t endpoint, adapter, buffer;
	uint8_t address[4];
	uint16_t port;
	uint64_t version, packets, bytes;
	ipm_cbor_span_t input;
	bool (*authorize)(void *, const ipm_ea01_submit_t *, const ipm_send_ticket_t *);
	ipm_network_result_t (*handoff)(void *, const ipm_send_ticket_t *, const uint8_t *);
	void *context;
	struct ipm_time_limit *limit;

	/* 通常の閉鎖は送信権限と独立。固定停止経路には依存させない。 */
	bool (*authorize_close)(void *, const ipm_ea01_submit_t *, ipm_ea01_ref_t);
	struct ipm_time_limit *close_limit;

	ipm_network_route_t route;
	bool closed, uncertain;
	ipm_send_ticket_t ticket;
	ipm_ea01_submit_t request;
	uint8_t snapshot[IpmDatagramLimit];
} ipm_network_t;

bool ipm_network_bind(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config);
ipm_ea01_result_t ipm_network_issue(void *context, const ipm_ea01_submit_t *submit);
bool ipm_network_observe(ipm_network_t *network, ipm_ea01_ref_t sender,
			 const ipm_send_ticket_t *ticket, ipm_network_result_t result);
bool ipm_network_close(void *context, ipm_ea01_ref_t endpoint);
ipm_ea01_control_phase_t ipm_network_stop_status(void *context, ipm_ea01_ref_t endpoint);

#endif
