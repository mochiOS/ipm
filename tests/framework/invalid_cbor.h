/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_TEST_INVALID_CBOR_H
#define IPM_TEST_INVALID_CBOR_H

#include "test.h"

#include <stdint.h>
#include <string.h>

enum { NonMinimal, ExcessLength, TrailingByte, WrongType, InvalidForms };

/* 短い配列の先頭を置換する。外側のフレーム長は常に実際の長さに合わせる。 */
static size_t invalid_array(uint8_t *out, size_t capacity, const uint8_t *array, size_t size, unsigned form) {
	Assert(capacity >= 5 && size && size < capacity && array[0] >= 0x81 && array[0] <= 0x97);
	memcpy(out, array, size);
	switch (form) {
	case NonMinimal:
		out[0] = 0x98;
		out[1] = array[0] - 0x80;
		memcpy(out + 2, array + 1, size - 1);
		return size + 1;
	case ExcessLength:
		out[0] = 0x9a;
		memset(out + 1, 0xff, 4);
		return 5;
	case TrailingByte:
		out[size] = 0xf6;
		return size + 1;
	default:
		Assert(form == WrongType);
		out[0] = 0xf4;
		return 1;
	}
}

#endif
