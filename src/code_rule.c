/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "code_rule.h"
#include "ipm_endian.h"

#include <string.h>

enum { PageBytes = 4096, HeaderBytes = 96, MaxEdits = 256 };

static bool matches_target(const ipm_code_page_t *page, const uint8_t *rule) {
	static const uint8_t empty[32] = {0};
	return page->domain && !(page->guest_page & (PageBytes - 1)) &&
	       memcmp(rule, "mBoot-CodeRule-1", 16) == 0 &&
	       memcmp(page->image, empty, 32) && memcmp(page->profile, empty, 32) &&
	       memcmp(rule + 16, page->image, 32) == 0 &&
	       memcmp(rule + 48, page->profile, 32) == 0 &&
	       ipm_read_le64(rule + 80) == page->guest_page &&
	       ipm_read_le32(rule + 88) == page->domain;
}

bool ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size) {
	if (!page || !page->original || !page->candidate || !rule ||
	    size < HeaderBytes || size > HeaderBytes + 4 * MaxEdits + 2 * PageBytes ||
	    !matches_target(page, rule))
		return false;

	uint32_t count = ipm_read_le32(rule + 92);
	if (!count || count > MaxEdits) return false;

	size_t cursor = HeaderBytes;
	size_t end = 0;
	for (uint32_t i = 0; i < count; i++) {
		if (size - cursor < 4) return false;
		size_t start = ipm_read_le16(rule + cursor);
		size_t length = ipm_read_le16(rule + cursor + 2);
		cursor += 4;
		if (!length || start < end || start >= PageBytes ||
		    length > PageBytes - start || length * 2 > size - cursor)
			return false;

		/* 規則間の空白も元のイメージと一致しなければならない。 */
		if (memcmp(page->original + end, page->candidate + end, start - end) ||
		    memcmp(page->original + start, rule + cursor, length) ||
		    memcmp(page->candidate + start, rule + cursor + length, length) ||
		    !memcmp(rule + cursor, rule + cursor + length, length))
			return false;

		end = start + length;
		cursor += length * 2;
	}

	return cursor == size && !memcmp(page->original + end, page->candidate + end, PageBytes - end);
}
