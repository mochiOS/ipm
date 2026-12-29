/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_SHARE_H
#define IPM_PROCESS_SHARE_H

#include "ipm_endian.h"
#include "memory.h"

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
