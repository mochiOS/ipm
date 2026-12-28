/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PCI_GROUP_H
#define IPM_PCI_GROUP_H

#include <stdint.h>

/* Q35 の直接割り当て用。スロット 3〜30 の機能 0 だけを扱い、範囲外は 0 を返す。 */
static inline uint16_t ipm_q35_group(uint16_t requester) {
	if (requester < 0x18 || requester > 0xf0 || (requester & 7)) return 0;
	return (requester >> 3) - 2;
}

#endif
