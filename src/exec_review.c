/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "exec_review.h"
#include "ipm_endian.h"

#include <string.h>

_Static_assert(IpmExecHeader + IpmExecBatch * IpmExecRow <= 4096, "executable review page");

static bool check_exec_rows(const uint8_t *rows, uint64_t cursor, uint64_t count, uint64_t *next) {
	for (size_t i = 0; i < count; i++) {
		const uint8_t *row = rows + i * IpmExecRow;
		uint64_t address = ipm_read_le64(row);
		uint64_t frame = ipm_read_le64(row + 40);
		if (!frame || (frame | address) & 4095 || address < 0x400000 ||
		    address >= (UINT64_C(1) << 47) || ((cursor || i) && address != *next) ||
		    memcmp(row + 8, row + 48, 32))
			return false;
		*next = address + 4096;
	}
	return true;
}

/* 署名済み一覧と凍結済みページの測定値を、同じ申請に属する全区間で照合する。 */
bool ipm_exec_review(ipm_exec_review_t *review, const uint8_t page[4096],
		     ipm_exec_read_fn read_batch, void *context) {
	if (!review || !review->boot_epoch || review->serial == UINT64_MAX || !page || !read_batch)
		return false;

	const uint64_t epoch = review->boot_epoch;
	const uint64_t serial = ++review->serial;
	uint64_t cursor = 0, next = 0, total = 0;
	do {
		const uint64_t count = read_batch(context, cursor, epoch, serial);
		if (!count || count > IpmExecBatch || ipm_read_le64(page + 8) != cursor ||
		    ipm_read_le64(page + 16) != epoch || ipm_read_le64(page + 24) != serial)
			return false;

		if (!cursor) total = ipm_read_le64(page);
		if (total > IpmExecLimit || total != ipm_read_le64(page) || cursor + count > total ||
		    !check_exec_rows(page + IpmExecHeader, cursor, count, &next))
			return false;
		cursor += count;
	} while (cursor < total);
	return true;
}
