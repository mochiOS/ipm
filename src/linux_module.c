/* SPDX-License-Identifier: GPL-3.0-only */
#include "linux_module.h"
#include "ipm_endian.h"

#include <string.h>

enum { Header = 56, PlacedHeader = 64, Row = 72 };

static bool same_image(const ipm_linux_image_t *a, const ipm_linux_image_t *b) {
	return a->guest_start == b->guest_start && a->pages == b->pages &&
	       a->dependencies == b->dependencies &&
	       !memcmp(a->file, b->file, 32) && !memcmp(a->relocated, b->relocated, 32);
}

/* 依存先は一覧の先行行だけ。循環、自己参照、同じファイルの別枠登録を拒否する。 */
static bool valid_row(const uint8_t *rows, uint32_t index) {
	const uint8_t *row = rows + index * Row;
	uint32_t pages = ipm_read_le32(row + 64);
	if (!pages || pages > 512 || ipm_read_le32(row + 68) >= (UINT32_C(1) << index))
		return false;
	for (uint32_t i = 0; i < index; ++i) {
		if (!memcmp(rows + i * Row, row, 32)) return false;
	}
	return true;
}

static bool bind_catalog(ipm_linux_modules_t *table, uint64_t epoch, uint32_t owner, const uint8_t kernel[32],
		    const uint8_t *verified, size_t size, const uint8_t *bounds) {
	if (!table || table->epoch || !epoch || !owner || !kernel || !verified || size < Header ||
	    ipm_read_le32(verified + 16) != owner || memcmp(verified + 24, kernel, 32))
		return false;

	const bool placed = !memcmp(verified, "mBoot-LinuxMod-2", 16);
	if (!placed && memcmp(verified, "mBoot-LinuxMod-1", 16)) return false;
	const size_t header = placed ? PlacedHeader : Header;
	const uint32_t count = ipm_read_le32(verified + 20);
	if (!count || count > IpmLinuxModuleLimit || size != header + count * Row) return false;

	const uint64_t start = placed ? ipm_read_le64(verified + Header) : 0;
	if (placed && (!start || start % 4096)) return false;
	const uint8_t *rows = verified + header;
	uint64_t length = 0;
	for (uint32_t i = 0; i < count; ++i) {
		if (!valid_row(rows, i)) return false;
		length += (uint64_t)ipm_read_le32(rows + i * Row + 64) * 4096;
	}
	if (start > (UINT64_C(1) << 52) - length) return false;
	if (bounds && (!placed || start != ipm_read_le64(bounds) ||
		       start + length != ipm_read_le64(bounds + 8)))
		return false;

	memset(table, 0, sizeof(*table));
	table->owner = owner;
	table->epoch = epoch;
	table->count = count;
	uint64_t address = start;
	for (uint32_t i = 0; i < count; ++i) {
		ipm_linux_image_t *image = &table->images[i];
		const uint8_t *row = rows + i * Row;
		memcpy(image->file, row, 32);
		memcpy(image->relocated, row + 32, 32);
		image->pages = ipm_read_le32(row + 64);
		image->dependencies = ipm_read_le32(row + 68);
		if (placed) {
			image->guest_start = address;
			address += (uint64_t)image->pages * 4096;
		}
	}
	return true;
}

bool ipm_linux_bind(ipm_linux_modules_t *table, uint64_t epoch, uint32_t owner, const uint8_t kernel[32],
		    const uint8_t *verified, size_t size) {
	return bind_catalog(table, epoch, owner, kernel, verified, size, NULL);
}

/* 実際の起動情報と署名済みの一覧が一致するまで、起動世代を確定しない。 */
bool ipm_linux_bind_boot(ipm_linux_modules_t *table, uint64_t epoch, const uint8_t *inventory, size_t size) {
	if (!inventory || size < 64 || size > 4096) return false;
	const uint64_t owner = ipm_read_le64(inventory);
	if (owner > UINT32_MAX) return false;
	return bind_catalog(table, epoch, (uint32_t)owner, inventory + 16, inventory + 64,
			    size - 64, inventory + 48);
}

static uint32_t member(const ipm_linux_modules_t *table, ipm_linux_ticket_t ticket) {
	if (!table || !table->epoch || table->epoch != ticket.epoch || table->owner != ticket.owner ||
	    !ticket.generation || ticket.slot >= table->count)
		return 0;
	return UINT32_C(1) << ticket.slot;
}

static uint32_t current(const ipm_linux_modules_t *table, ipm_linux_ticket_t ticket) {
	uint32_t bit = member(table, ticket);
	if (!bit || table->generations[ticket.slot] != ticket.generation) return 0;
	return bit;
}

bool ipm_linux_prepare(ipm_linux_modules_t *table, ipm_linux_ticket_t ticket,
		       const ipm_linux_image_t *frozen) {
	uint32_t bit = member(table, ticket);
	if (!bit || !frozen || (bit & (table->pending | table->active | table->stopping)) ||
	    ticket.generation <= table->generations[ticket.slot] ||
	    !same_image(&table->images[ticket.slot], frozen) || (frozen->dependencies & ~table->active))
		return false;

	table->generations[ticket.slot] = ticket.generation;
	table->pending |= bit;
	return true;
}

bool ipm_linux_publish(ipm_linux_modules_t *table, ipm_linux_ticket_t ticket) {
	uint32_t bit = current(table, ticket);
	if (!bit || !(table->pending & bit)) return false;
	table->pending &= ~bit;
	table->active |= bit;
	return true;
}

bool ipm_linux_stop(ipm_linux_modules_t *table, ipm_linux_ticket_t ticket) {
	uint32_t bit = current(table, ticket);
	if (!bit || !((table->pending | table->active) & bit)) return false;

	/* 停止要求済みでも、変換キャッシュと実行権限の回収までは依存が残る。 */
	uint32_t held = table->pending | table->active | table->stopping;
	for (uint32_t i = 0; i < table->count; ++i) {
		if ((held & (UINT32_C(1) << i)) && (table->images[i].dependencies & bit))
			return false;
	}
	table->active &= ~bit;
	table->pending &= ~bit;
	table->stopping |= bit;
	return true;
}

bool ipm_linux_retire(ipm_linux_modules_t *table, ipm_linux_ticket_t ticket, bool execution_stopped,
		      bool translations_flushed, bool memory_cleared) {
	uint32_t bit = current(table, ticket);
	if (!bit || !(table->stopping & bit) || !execution_stopped || !translations_flushed || !memory_cleared)
		return false;
	table->stopping &= ~bit;
	return true;
}
