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
