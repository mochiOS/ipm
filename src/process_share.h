/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_SHARE_H
#define IPM_PROCESS_SHARE_H

#include "ipm_endian.h"
#include "memory.h"

/* 起動設定で固定した共有条件。通常の生成・停止・メッセージ用の記述とは兼用しない。 */
static inline bool ipm_process_layout(const uint8_t *data, uint64_t size, bool sharing) {
	if (!data) return false;
	if (!sharing) return size == 64 || size == 72 || size == 88;

	return size == 112 && ipm_read_le64(data + 72) == 1 &&
	       ipm_read_le64(data + 80) == 0x32000 && ipm_read_le64(data + 88) == 3 * 4096 &&
	       ipm_read_le64(data + 96) == IpmMemoryRead && ipm_read_le64(data + 104) == 1;
}

#endif
