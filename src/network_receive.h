/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_NETWORK_RECEIVE_H
#define IPM_NETWORK_RECEIVE_H

#include "network.h"
#include "eap1_status.h"

/* 受信元のアドレスはパケットの属性。アダプターの識別には保護された通信元を使う。 */
typedef struct ipm_datagram {
	ipm_ea01_ref_t endpoint;
	uint64_t epoch, version;
	ipm_network_address_t address;
	uint16_t port;
	uint8_t protocol;
	ipm_cbor_span_t bytes;
} ipm_datagram_t;

typedef struct ipm_receive_grant {
	ipm_ea01_ref_t scope, principal, authority, recipient, endpoint, buffer;
	uint64_t serial, version, length, epoch;
	ipm_eap1_deadline_t deadline;
} ipm_receive_grant_t;

typedef enum ipm_receive_receipt {
	IpmReceiveUnknown,
	IpmReceiveDelivered,
	IpmReceiveWithdrawn,
} ipm_receive_receipt_t;

typedef enum ipm_receive_boundary { IpmReceiveRequest, IpmReceiveDisclosure } ipm_receive_boundary_t;

/* 同期送出の deliver または受領票付きの track と poll の組だけを登録する。
 * track は戻る前に本文と開示条件を複製する。poll は待機せず、取消時も
 * 実際の受領または撤回を確認した場合だけ元の開示条件を返す。 */
typedef struct ipm_receive_policy {
	ipm_ea01_ref_t endpoint, adapter, buffer;
	ipm_network_address_t address;
	uint16_t port;
	uint64_t packets, bytes;
	struct ipm_time_limit *limit;
	bool (*authorize)(void *, ipm_receive_boundary_t, const ipm_receive_grant_t *);
	void (*deliver)(void *, const ipm_receive_grant_t *, ipm_cbor_span_t);
	void (*track)(void *, const ipm_receive_grant_t *, ipm_cbor_span_t);
	ipm_receive_receipt_t (*poll)(void *, bool cancel, ipm_receive_grant_t *);
	/* 通常閉鎖の CONTROL は RECEIVE と分け、未登録なら固定停止だけを許可する。 */
	bool (*authorize_close)(void *, const ipm_ea01_submit_t *, ipm_ea01_ref_t);
	struct ipm_time_limit *close_limit;
	void *context;
} ipm_receive_policy_t;

typedef struct ipm_network_receiver {
	ipm_ea01_scope_t scope;
	ipm_receive_policy_t policy;
	ipm_network_registration_t registration;
	/* 受信本文は登録時のバッファにだけ属する。 */
	ipm_ea01_ref_t registered_buffer;
	uint64_t version;
	size_t length;
	bool bound, closed;
	ipm_receive_grant_t pending;
	const struct ipm_time_limit *pending_limit;
	ipm_ea01_record_t *record;
	bool cancelling;
	uint8_t snapshot[IpmDatagramLimit];
} ipm_network_receiver_t;

bool ipm_network_reserve_receiver(ipm_network_receiver_t *, const ipm_receive_policy_t *,
				  const ipm_ea01_scope_config_t *, const ipm_network_open_policy_t *);
bool ipm_network_bind_receiver(ipm_network_receiver_t *, const ipm_receive_policy_t *,
			       const ipm_ea01_scope_config_t *);
bool ipm_network_poll_receive(ipm_network_receiver_t *);
bool ipm_network_arrive(ipm_network_receiver_t *, ipm_ea01_ref_t adapter, const ipm_datagram_t *);

#endif
