/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "code_rule.h"
#include "ipm_endian.h"

#include <string.h>

enum { PageBytes = 4096, HeaderBytes = 96, MaxEdits = 256 };

size_t ipm_code_list_limit(const uint8_t header[20]) {
	if (!header) return 0;
	uint32_t count = ipm_read_le32(header + 16);
	if (count < 2 || count >= 448) return 0;

	/* 第3版は申請元が規則を退避する。転送先と候補は同じ448ページ内に限る。 */
	if (!memcmp(header, "mBoot-CodeList-3", 16)) return 447 * PageBytes;
	if (!memcmp(header, "mBoot-CodeList-2", 16)) return (448 - count) * PageBytes;
	return 0;
}

/* 対象情報の16バイトは署名規則と独立に照合するため、制御ページの先頭に残す。
 * 旧版への切り替えは同じ申請の間だけ記憶する。 */
size_t ipm_fetch_code_member(ipm_code_reader_t *reader, uint32_t index, uint8_t rule[4096]) {
	if (!reader || !reader->control || !reader->fetch || !rule || !reader->epoch) return 0;

	uint8_t *control = reader->control;
	uint8_t target[16];
	if (!reader->separate) {
		uint64_t size = reader->fetch(4, index, reader->epoch);
		if (size == UINT64_MAX - 1) {
			reader->separate = true;
		} else if (size != sizeof(target)) {
			if (size < sizeof(target) + 102 || size > PageBytes) return 0;
			memcpy(rule, control + sizeof(target), size - sizeof(target));
			return size - sizeof(target);
		}
	}

	/* 大きい規則では対象だけが既に届いている。再取得は不要。 */
	if (reader->separate && reader->fetch(0, index, reader->epoch) != sizeof(target)) return 0;
	memcpy(target, control, sizeof(target));
	uint64_t size = reader->fetch(3, index, reader->epoch);
	if (size < 102 || size > PageBytes) return 0;
	memcpy(rule, control, size);
	memcpy(control, target, sizeof(target));
	return size;
}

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
