/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BYTE_RANGE_H
#define IPM_BYTE_RANGE_H

#include <stddef.h>
#include <stdint.h>

/* 制御ページ内の規則は整列していない。固定長の転送だけをコンパイラに展開させる。 */
static inline void ipm_copy_bytes(uint8_t *out, const uint8_t *in, size_t len) {
	while (len >= sizeof(uint64_t)) {
		__builtin_memcpy(out, in, sizeof(uint64_t));
		out += sizeof(uint64_t);
		in += sizeof(uint64_t);
		len -= sizeof(uint64_t);
	}

	for (size_t i = 0; i < len; i++) out[i] = in[i];
}

static inline int ipm_compare_bytes(const uint8_t *a, const uint8_t *b, size_t len) {
	while (len >= sizeof(uint64_t)) {
		uint64_t left, right;
		__builtin_memcpy(&left, a, sizeof(left));
		__builtin_memcpy(&right, b, sizeof(right));
		if (left != right) break;

		a += sizeof(left);
		b += sizeof(right);
		len -= sizeof(left);
	}

	/* 差がある語と末尾は先頭から比較し、バイト順で最初の差を返す。 */
	for (size_t i = 0; i < len; i++) {
		if (a[i] != b[i]) return (int)a[i] - (int)b[i];
	}
	return 0;
}

#endif
