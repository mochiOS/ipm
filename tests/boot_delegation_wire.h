/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_DELEGATION_WIRE_H
#define IPM_BOOT_DELEGATION_WIRE_H

/* アプリ 3 が System 1 に通番 7 の作成を一回だけ委任する。 */
#define DelegateRef(id) 0x82, id, 1
#define DelegateOperation 0x6f, ':', ':', 'i', 'p', 'm', ':', ':', 'O', 'p', 's', ':', ':', 'a', 'd', 'd', 1
#define DelegateBody DelegateRef(15), 7, 1, DelegateOperation, DelegateRef(3), DelegateRef(16)
#define DelegateArgs DelegateRef(1), 0x81, 5

static const uint8_t delegate_create[] = {
	0x89, DelegateRef(14), 2, DelegateRef(16), DelegateRef(1), DelegateRef(1),
	0x89, DelegateBody, DelegateArgs, 10, 20, 1};
static const uint8_t delegate_submit[] = {0x8a, DelegateBody, DelegateRef(18), DelegateArgs};
static const uint8_t delegate_self[] = {
	0x8a, DelegateRef(15), 7, 0, DelegateOperation, DelegateRef(1), DelegateRef(16), 0xf6, DelegateArgs};

/* 固定の委任試験ベクトルだけを対象に、主体・宛先の世代を保って参照を符号化する。 */
struct document_packet {
	uint8_t bytes[96];
	size_t size;
};

struct document_epochs {
	uint64_t issuer, agent, authority, grant;
};

static inline struct document_epochs document_epochs(uint64_t epoch) {
	return (struct document_epochs){epoch, epoch, epoch, epoch};
}

static inline void document_ref(struct document_packet *packet, uint8_t id, uint64_t epoch) {
	packet->bytes[packet->size++] = 0x82;
	packet->bytes[packet->size++] = id;
	packet->size += ipm_write_cbor_uint(packet->bytes + packet->size, epoch);
}

enum document_message { DocumentCreate, DocumentSubmit, DocumentDirect, DocumentDenied };

static inline struct document_packet encode_document(enum document_message kind, struct document_epochs epochs) {
	/* 最長は作成要求。四つの参照の世代はそれぞれ最大で 8 バイト伸びる。 */
	struct document_packet packet = {0};
	_Static_assert(sizeof(delegate_create) + 32 <= sizeof(packet.bytes), "document frame");

	if (kind == DocumentDenied) {
		const uint8_t head[] = {0x83, 0, 4, 0x82, 0x86};
		const uint8_t tail[] = {2, 0, 2, IpmEa01ReasonDenied, 0xf6, 0xf6};
		memcpy(packet.bytes, head, sizeof(head));
		packet.size = sizeof(head);
		document_ref(&packet, 14, epochs.issuer);
		memcpy(packet.bytes + packet.size, tail, sizeof(tail));
		packet.size += sizeof(tail);
		return packet;
	}

	if (kind == DocumentCreate) {
		packet.bytes[packet.size++] = 0x89;
		document_ref(&packet, 14, epochs.issuer);
		packet.bytes[packet.size++] = 2;
		document_ref(&packet, 16, epochs.authority);
		document_ref(&packet, 1, 1);
		document_ref(&packet, 1, 1);
	}

	packet.bytes[packet.size++] = kind == DocumentCreate ? 0x89 : 0x8a;
	document_ref(&packet, 15, epochs.agent);
	const uint8_t operation[] = {7, kind == DocumentDirect ? 0 : 1, DelegateOperation};
	memcpy(packet.bytes + packet.size, operation, sizeof(operation));
	packet.size += sizeof(operation);
	document_ref(&packet, kind == DocumentDirect ? 1 : 3, 1);
	document_ref(&packet, 16, epochs.authority);
	if (kind == DocumentSubmit) document_ref(&packet, 18, epochs.grant);
	if (kind == DocumentDirect) packet.bytes[packet.size++] = 0xf6;

	const uint8_t arguments[] = {DelegateArgs, 10, 20, 1};
	const size_t length = kind == DocumentCreate ? sizeof(arguments) : sizeof(arguments) - 3;
	memcpy(packet.bytes + packet.size, arguments, length);
	packet.size += length;
	return packet;
}

#define QueryBody DelegateRef(15), 7, 1, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':', 'O', 'p', 's', ':', ':', 's', 'e', 'e', 1, DelegateRef(3), DelegateRef(16)
static const uint8_t delegate_read[] = {
	0x89, DelegateRef(14), 2, DelegateRef(16), DelegateRef(1), DelegateRef(1),
	0x89, QueryBody, DelegateArgs, 10, 20, 1};
static const uint8_t delegated_read[] = {0x8a, QueryBody, DelegateRef(18), DelegateArgs};

#ifdef IPM_TEST_CONCURRENCY
/* 同じ主体の別スコープが、同じ表に値 4 の作成を要求する。 */
#define OtherBody DelegateRef(20), 7, 1, DelegateOperation, DelegateRef(3), DelegateRef(16)
static const uint8_t other_create[] = {
	0x89, DelegateRef(19), 2, DelegateRef(16), DelegateRef(1), DelegateRef(1),
	0x89, OtherBody, DelegateRef(1), 0x81, 4, 10, 20, 1};
static const uint8_t other_submit[] = {0x8a, OtherBody, DelegateRef(21), DelegateRef(1), 0x81, 4};
#undef OtherBody
#endif

#undef QueryBody
#undef DelegateArgs
#undef DelegateBody
#undef DelegateOperation
#undef DelegateRef

#endif
