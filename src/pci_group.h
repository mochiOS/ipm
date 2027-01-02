/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PCI_GROUP_H
#define IPM_PCI_GROUP_H

#include "device.h"
#include "ipm_endian.h"

/* Q35 の直接割り当て用。スロット 3〜30 の機能 0 だけを扱い、範囲外は 0 を返す。 */
static inline uint16_t ipm_q35_group(uint16_t requester) {
	if (requester < 0x18 || requester > 0xf0 || (requester & 7)) return 0;
	return (requester >> 3) - 2;
}

/* 表示・入力の停止単位。グループ 1 は Data 専用で、実機ではスロットから推定しない。 */
static inline bool ipm_discovered_input(const uint8_t *policy) {
	return policy[0] == 5 && policy[1] == IpmInputProfile && policy[2] == 0x30 &&
	       ipm_read_le16(policy + 4) == UINT16_MAX &&
	       (ipm_read_le32(policy + 12) == 5 || ipm_read_le32(policy + 12) == 6);
}

static inline bool ipm_window_group_valid(const uint8_t *policy) {
	const uint16_t requester = ipm_read_le16(policy + 4);
	const uint16_t group = ipm_read_le16(policy + 6);
	if (group <= 1 || group > IpmDeviceGroups) return false;

	if (ipm_discovered_input(policy)) return true;
	switch (policy[0]) {
	case 5:
	case 7:
		return group == ipm_q35_group(requester);
	case 6:
	case 8:
		return requester && requester != UINT16_MAX;
	default:
		return false;
	}
}

#endif
