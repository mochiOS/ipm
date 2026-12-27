/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MBOOT_SYSTEM_WIRE_H
#define IPM_MBOOT_SYSTEM_WIRE_H

#include "cbor.h"

/* 通信ページを初めて使う前に、mBoot が設定したドメイン番号と起動番号を保存する。 */
static uint8_t system_session[MailboxPrefix];

static void save_system_session(void) {
	memcpy(system_session, mailbox, sizeof(system_session));
	if (ipm_read_le64(system_session) != 1 || !ipm_read_le64(system_session + 8)) finish(2);
}

/* 世代 0 を飛ばして巡回する。復旧後も停止照会は発行当時の世代を使う。 */
static uint64_t system_generation(uint64_t local) {
	const uint64_t epoch = ipm_read_le64(system_session + 8);
	const uint64_t delta = local - 1;
	const uint64_t remaining = UINT64_MAX - epoch;
	return delta > remaining ? delta - remaining : epoch + delta;
}

/* 試験ベクトルの参照だけを書き換える。操作引数と返却値には触れない。 */
static size_t system_reference(ipm_cbor_reader_t *input, uint8_t *out, size_t start) {
	uint64_t count, id, generation;
	if (ipm_cbor_read_array(input, &count) != IpmCborOk || count != 2 ||
	    ipm_cbor_read_uint(input, &id) != IpmCborOk) finish(2);

	const size_t length = input->offset - start;
	memcpy(out, input->buf + start, length);
	if (ipm_cbor_read_uint(input, &generation) != IpmCborOk || !generation) finish(2);
#ifdef IPM_TEST_SIGNED_QUERY
	if (id >= 19 && id <= 24) generation = system_generation(generation);
#else
	generation = system_generation(generation);
#endif
	return length + ipm_write_cbor_uint(out + length, generation);
}

/* 通番、実行方法、操作名、版、主体を読み飛ばして権限の先頭に進める。 */
static bool seek_authority(ipm_cbor_reader_t *input) {
	ipm_cbor_span_t operation;
	if (ipm_cbor_skip_value(input) != IpmCborOk || ipm_cbor_skip_value(input) != IpmCborOk ||
	    ipm_cbor_read_text(input, &operation) != IpmCborOk ||
	    ipm_cbor_skip_value(input) != IpmCborOk || ipm_cbor_skip_value(input) != IpmCborOk) finish(2);

	return operation.len == 12 && !memcmp(operation.data, "::ea::return", 12);
}

static size_t system_body(uint16_t kind, const uint8_t *body, size_t size, uint8_t *out) {
	/* 参照ごとに最大 8 バイト増える。保存値の取得では引数内の元スコープも変換する。 */
	bool saved = false;
	const size_t extra = kind == IpmEa01Submit ? 16 : 8;
	if (size < 4 || size > MailboxLimit - IpmFrameHeaderSize - extra) finish(2);
	/* 委任用の別スコープはメモリ操作の世代変換に含めない。 */
	const bool delegated = kind != IpmEa01Reply && (body[2] == 14 || body[2] == 15);
	if ((kind == IpmEa01Reply && size == 4) || delegated) {
		memcpy(out, body, size);
		return size;
	}

	ipm_cbor_reader_t input = {body, size, kind == IpmEa01Reply ? 4u : 1u};
	size_t length = system_reference(&input, out, 0);
	if (kind == IpmEa01Submit) {
		const size_t start = input.offset;
		saved = seek_authority(&input);
		if (saved && size > MailboxLimit - IpmFrameHeaderSize - 24) finish(2);
		length += system_reference(&input, out + length, start);
	}
	if (saved) {
		const size_t start = input.offset;
		uint64_t fields;
		if (ipm_cbor_skip_value(&input) != IpmCborOk || ipm_cbor_skip_value(&input) != IpmCborOk ||
		    ipm_cbor_read_array(&input, &fields) != IpmCborOk || (fields != 4 && fields != 6)) finish(2);
		length += system_reference(&input, out + length, start);
	}
	memcpy(out + length, body + input.offset, size - input.offset);
	return length + size - input.offset;
}

static size_t system_frame(uint16_t kind, uint64_t sequence, const uint8_t *body, size_t size) {
	uint8_t *frame = mailbox + MailboxPrefix;
	const size_t length = system_body(kind, body, size, frame + IpmFrameHeaderSize);
	ipm_write_frame_header(frame, '0', kind, (uint32_t)length, sequence);
	memcpy(mailbox, system_session, MailboxPrefix);
	return MailboxPrefix + IpmFrameHeaderSize + length;
}

#endif
