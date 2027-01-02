/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_SHARE_H
#define IPM_PROCESS_SHARE_H

#include "cbor.h"
#include "ipm_endian.h"
#include "memory.h"
#if __STDC_HOSTED__
#include <string.h>
#endif

enum { IpmLinuxProcessSize = 120 };

/* PVH の入口は署名済みの記述からのみ取得する。通常の数値指定とは区別する。 */
static inline bool ipm_process_entry(ipm_cbor_reader_t *reader, uint64_t entry, bool linux_pvh) {
	if (linux_pvh) {
		ipm_cbor_span_t selector;
		return entry && ipm_cbor_read_text(reader, &selector) == IpmCborOk &&
		       selector.len == 3 && !memcmp(selector.data, "pvh", 3);
	}
	uint64_t address;
	return ipm_cbor_read_uint(reader, &address) == IpmCborOk && address == entry;
}

/* Linux の記述は制御と IPC 予算に初期アーカイブの測定値を続ける。共有枠は付与しない。 */
static inline bool ipm_linux_process_layout(const uint8_t *data, uint64_t size, uint64_t mib,
					    const uint8_t archive[32]) {
	if (!data || size != IpmLinuxProcessSize || !archive || mib < 128 || mib > 512 || mib % 2)
		return false;

	const uint64_t entry = ipm_read_le64(data + 16), stack = ipm_read_le64(data + 24);
	const uint64_t messages = ipm_read_le64(data + 72), bytes = ipm_read_le64(data + 80);
	/* mBoot が実行領域を照合する。スタックは共有枠と機器枠より下に限定する。 */
	return stack == (mib - 32) * 1024 * 1024 - 256 * 1024 - 16 &&
	       entry >= 4096 && entry < stack && messages && messages <= 255 && bytes && bytes <= 255 &&
	       !memcmp(data + 88, archive, 32);
}

/* 共有と送信の両方が明示されたときだけ、送信予算の後ろに共有条件が続く。 */
static inline bool ipm_process_layout(const uint8_t *data, uint64_t size, bool sharing) {
	if (!data) return false;
	if (!sharing) return size == 64 || size == 72 || size == 88;

	if (size == 128) {
		const uint64_t messages = ipm_read_le64(data + 72), bytes = ipm_read_le64(data + 80);
		if (!messages || messages > 255 || !bytes || bytes > 255) return false;
		data += 16;
	} else if (size != 112) return false;

	return ipm_read_le64(data + 72) == 1 &&
	       ipm_read_le64(data + 80) == 0x32000 && ipm_read_le64(data + 88) == 3 * 4096 &&
	       ipm_read_le64(data + 96) == IpmMemoryRead && ipm_read_le64(data + 104) == 1;
}

#endif
