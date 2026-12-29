/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_IPC_H
#define IPM_IPC_H

#include "ea01_dispatch.h"
#include "clock_page.h"

enum {
	IpmIpcRead = 1u << 0,
	IpmIpcWrite = 1u << 1,
	IpmIpcLink = 1u << 6,
	IpmIpcUnlink = 1u << 7,
	IpmIpcControl = 1u << 12,
	IpmIpcSend = 1u << 13,
	IpmIpcReceive = 1u << 14,
	IpmIpcMaxBytes = 1024,
};

typedef struct ipm_ipc_update {
	ipm_ea01_ref_t buffer, authority;
	uint64_t epoch, previous;
	ipm_cbor_span_t bytes;
} ipm_ipc_update_t;

typedef struct ipm_ipc_message {
	ipm_ea01_ref_t channel, source, target, buffer, authority;
	uint64_t serial, version, offset, length;
} ipm_ipc_message_t;

typedef struct ipm_ipc_transfer {
	ipm_ipc_message_t message;
	ipm_ea01_ref_t recipient_authority;
	uint64_t epoch, receive_serial;
	ipm_eap1_deadline_t deadline;
} ipm_ipc_transfer_t;

typedef enum ipm_ipc_receipt {
	IpmIpcUnknown,
	IpmIpcDelivered,
	IpmIpcWithdrawn,
} ipm_ipc_receipt_t;

/* 一方向の通信路。登録時に両端の主体と受信先を固定し、閉鎖後は再利用しない。
 * check は対象世代と範囲を含む現在の権限を検査する。deliver は予約済みの端点へ
 * 戻る前に一度だけ複製する。いずれも保護領域の処理であり、受付へ再入しない。 */
typedef struct ipm_ipc_policy {
	ipm_ea01_ref_t channel, buffer;
	/* 登録元が専有する固定長の領域。版 0 では読み出せない。 */
	uint8_t *storage;
	size_t capacity;
	uint64_t max_length, messages, bytes;
	struct ipm_time_limit *limit;
	bool (*check)(void *, ipm_ea01_ref_t holder, ipm_ea01_ref_t authority, uint32_t right,
		      ipm_ea01_ref_t object, uint64_t offset, uint64_t length);
	void (*deliver)(void *, const ipm_ipc_message_t *, const uint8_t *);
	/* 非同期の場合は deliver の代わりに両方を登録する。handoff は戻る前に
	 * 本文と識別情報を複製し、poll は取消中も受信済みの証拠を返す。 */
	void (*handoff)(void *, const ipm_ipc_transfer_t *, const uint8_t *);
	/* 期限付きは受信ページへの書込み直前にも時計を検査する専用経路に限る。 */
	void (*timed_handoff)(void *, const ipm_ipc_transfer_t *, const uint8_t *);
	ipm_ipc_receipt_t (*poll)(void *, bool cancel, ipm_ipc_transfer_t *);
	void *context;
} ipm_ipc_policy_t;

/* 送信元は mBoot が付けた VM 参照と、IPM が受信したポートで識別する。 */
typedef struct ipm_ipc_peer {
	ipm_ea01_ref_t vm;
	unsigned port;
} ipm_ipc_peer_t;

/* 通信路の登録時に固定する端点と、同じ世代に属する受付台帳。 */
typedef struct ipm_ipc_endpoint {
	ipm_ipc_peer_t peer;
	ipm_ea01_ref_t scope, owner, recipient;
	uint64_t epoch;
	ipm_ea01_record_t *records;
	uint8_t *envelopes;
	size_t count, capacity;
	const ipm_ea01_control_record_t *control;
	ipm_ea01_ref_t id, stopper, observer;
} ipm_ipc_endpoint_t;

typedef struct ipm_ipc {
	ipm_ipc_endpoint_t sender, receiver;
	/* 通信路に固定した権限。各操作の権限検査も毎回行う。 */
	ipm_ea01_ref_t send_authority, receive_authority;
	const struct ipm_ipc *previous;
	uint8_t *storage;
	size_t capacity;
	ipm_ea01_ref_t channel, buffer;
	ipm_ipc_policy_t policy;
	ipm_time_binding_t registered_time;
	ipm_ea01_scope_t source, target;
	uint64_t version;

	bool bound, connected, closed, retired;
	uint64_t sent, bytes, received;
	ipm_ipc_message_t pending, last_delivery;
	/* 受付記録と同じ寿命。結果不明の間は再送・回収・停止完了を認めない。 */
	bool awaiting, cancelling;
	ipm_ipc_receipt_t receipt;
	ipm_ipc_transfer_t transfer;
	/* 確定まで ACK で回収できない元の受付行。世代交代後も台帳を保持する。 */
	ipm_ea01_record_t *delivery_record;
	size_t delivery_size;
	uint8_t snapshot[IpmIpcMaxBytes];
} ipm_ipc_t;

/* 両端の VM とポートは接続前に一度だけ登録する。 */
bool ipm_ipc_attach(ipm_ipc_t *ipc, ipm_ipc_peer_t client, ipm_ipc_peer_t server);
const ipm_ipc_endpoint_t *ipm_ipc_resolve(const ipm_ipc_t *ipc, uint64_t epoch, ipm_ipc_peer_t peer);

/* source は保護された受信経路から取得する。更新対象は登録済みの一領域に限る。 */
bool ipm_ipc_replace(ipm_ipc_t *ipc, ipm_ea01_source_t source, ipm_ipc_update_t update);
bool ipm_ipc_stop(ipm_ipc_t *ipc);
bool ipm_ipc_draining(const ipm_ipc_t *ipc, const ipm_ipc_transfer_t *queued);
bool ipm_ipc_retire(ipm_ipc_t *ipc);
/* 送信主体の停止を確認した後に限る。受信側の照会と ACK は継続する。 */
bool ipm_ipc_release_sender(ipm_ipc_t *ipc, uint64_t epoch, ipm_ipc_peer_t sender);
size_t ipm_ipc_receive(ipm_ipc_t *ipc, ipm_ea01_scope_t *side, ipm_ea01_source_t source,
		       const uint8_t *frame, size_t size, uint8_t *reply, size_t capacity);
bool ipm_ipc_poll(ipm_ipc_t *ipc);
bool ipm_ipc_bind(ipm_ipc_t *ipc, const ipm_ipc_policy_t *policy,
		  const ipm_ea01_scope_config_t *source, const ipm_ea01_scope_config_t *target);

#endif
