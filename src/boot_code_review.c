/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ipm_boot_code.h"
#include "ipm_endian.h"
#include "byte_range.h"

bool ipm_boot_code_review(uint64_t epoch, uint8_t page[4096], uint8_t original[4096],
			  ipm_boot_code_io_t io, void *context) {
	if (!epoch || !page || !original || !io || page == original) return false;

	/* 起動設定は最大8ドメイン。最後に余分な一覧がないことも確認する。 */
	for (uint64_t group = 0; group < 8; ++group) {
		const uint64_t size = io(context, IpmBootCodeInventory, 0, group, epoch, page);
		if (size == 0) return true;
		if (size != 16) return false;

		const uint64_t domain = ipm_read_le64(page);
		const uint64_t count = ipm_read_le64(page + 8);
		if (!domain || !count || count > 8) return false;

		uint64_t previous_end = 0;
		uint64_t total = 0;
		for (uint64_t index = 0; index < count; ++index) {
			if (io(context, IpmBootCodeRange, domain, index, epoch, page) != 16) return false;
			const uint64_t first = ipm_read_le64(page);
			const uint64_t end = ipm_read_le64(page + 8);
			if ((first | end) & 4095 || first >= end || (index && first <= previous_end)) return false;
			const uint64_t pages = (end - first) / 4096;
			if (pages > 131072 - total) return false;
			total += pages;
			previous_end = end;

			for (uint64_t guest_page = first; guest_page < end; guest_page += 4096) {
				if (io(context, IpmBootCodeOriginal, domain, guest_page, epoch, page) != 4096) return false;
				ipm_copy_bytes(original, page, 4096);
				if (io(context, IpmBootCodeLoaded, domain, guest_page, epoch, page) != 4096 ||
				    ipm_compare_bytes(original, page, 4096)) return false;
			}
		}
		if (io(context, IpmBootCodeDecide, domain, total, epoch, page) != 0) return false;
	}
	return io(context, IpmBootCodeInventory, 0, 8, epoch, page) == 0;
}
