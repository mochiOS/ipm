/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/frame_access.h"
#include "framework/test.h"

static const ipm_memory_backing_t backings[] = {
	{{1, 1}, 4096, 16384}, {{2, 1}, 8191, 1024}, {{3, 1}, 8192, 4096}};
static const ipm_memory_policy_t policy = {.backings = backings, .backing_count = 3};
static const ipm_frame_plan_t code = {{1, 3}, 1, IpmCpuExecute, {{3, 1}, 0, 4096}};
static const ipm_frame_plan_t writes[] = {
	{{2, 3}, 7, IpmCpuWrite, {{1, 1}, 4096, 4096}},
	{{4, 5}, 2, IpmDmaWrite, {{2, 1}, 0, 2}},
	{{6, 1}, 3, IpmMediatedWrite, {{2, 1}, 1, 1}}};

static void registered_alias_blocks_fixed_slot(void) {
	static uint8_t ram[8192] __attribute__((aligned(4096)));
	const ipm_memory_backing_t mapped[] = {
		{{1, 1}, (uintptr_t)ram, 4096}, {{2, 2}, (uintptr_t)(ram + 4095), 4097}};
	ipm_memory_object_t regions[] = {
		{{7, 2}, 1, IpmMemoryRegion, IpmActive, {.region = {{{1, 1}, 0, 4096}, {1, 3}, true}}},
		{{8, 1}, 1, IpmMemoryRegion, IpmActive, {.region = {{{2, 2}, 0, 4096}, {2, 3}, true}}}};
	ipm_memory_policy_t next = {
		.objects = regions, .count = 2, .backings = mapped, .backing_count = 2};
	ipm_frame_table_t table = {0};

	/* 別の資源名でも、末尾の1バイトが重なる間は固定枠を消費しない。 */
	Assert(!ipm_frame_bind(&table, &next, regions, ram, 4096));
	Assert(!next.allocation && !table.sequence);

	regions[1].value.region.claim.start = 2;
	Assert(!ipm_frame_bind(&table, &next, regions, ram, 4096));
	Assert(!next.allocation && !table.sequence);

	next.objects = NULL;
	Assert(!ipm_frame_bind(&table, &next, regions, ram, 4096));
	Assert(!next.allocation && !table.sequence);

	next.objects = regions;
	regions[1].value.region.claim.start = 1;
	Assert(ipm_frame_bind(&table, &next, regions, ram, 4096));
	Assert(next.allocation && table.sequence == 1);
}

static void cpu_stop_does_not_release_aliases(void) {
	ipm_frame_table_t table = {0};
	static uint8_t ram[8192] __attribute__((aligned(4096)));
	const uint64_t first = (uintptr_t)ram >> 12;
	const ipm_memory_backing_t mapped[] = {
		{{1, 1}, (uintptr_t)ram, sizeof(ram)}, {{2, 1}, (uintptr_t)(ram + 4095), 1024},
		{{3, 1}, (uintptr_t)(ram + 4096), 4096}};
	ipm_memory_policy_t next = {.backings = mapped, .backing_count = 3};
	const ipm_memory_object_t region = {
		{7, 2}, 1, IpmMemoryRegion, IpmActive, {.region = {code.range, {1, 3}, true}}};
	ipm_frame_ticket_t tickets[3];
	Assert(ipm_frame_reserve(&table, &next, writes, 3, tickets));
	for (size_t i = 0; i < 3; i++)
		Assert(ipm_frame_close(&table, tickets[i]));

	const ipm_frame_stop_t cpu = {tickets[0], IpmCpuWrite, first + 1, first + 1, true, true, true};
	Assert(ipm_frame_release(&table, &cpu));
	Assert(!ipm_frame_bind(&table, &next, &region, ram + 4096, 4096));

	/* DMA の完了、変換の無効化、キャッシュの同期は相互に代用できない。 */
	for (unsigned bits = 0; bits < 7; bits++) {
		const ipm_frame_stop_t partial = {
			tickets[1], IpmDmaWrite, first, first + 1, bits & 1, bits & 2, bits & 4};
		Assert(!ipm_frame_release(&table, &partial));
		Assert(!ipm_frame_bind(&table, &next, &region, ram + 4096, 4096));
	}

	const ipm_frame_stop_t dma = {tickets[1], IpmDmaWrite, first, first + 1, true, true, true};
	Assert(ipm_frame_release(&table, &dma));
	Assert(!ipm_frame_bind(&table, &next, &region, ram + 4096, 4096));
	const ipm_frame_stop_t alias = {tickets[2], IpmMediatedWrite, first + 1, first + 1, true, true, true};
	Assert(ipm_frame_release(&table, &alias));
	/* 停止後も旧内容が1バイトでも残れば公開しない。範囲外は変更しない。 */
	ram[4095] = 7;
	ram[8191] = 9;
	Assert(!ipm_frame_bind(&table, &next, &region, ram + 4096, 4096));
	Assert(!next.allocation && ram[8191] == 9 && table.sequence == 3);
	Assert(!ipm_frame_bind(&table, &next, &region, ram + 4096, 4095));
	ram[4095] = 0;
	Assert(!ipm_frame_bind(&table, &next, &region, ram, 4096));
	ram[8191] = 0;
	ram[4095] = 7;
	Assert(ipm_frame_bind(&table, &next, &region, ram + 4096, 4096));
	Assert(ram[4095] == 7);
	Assert(!ipm_frame_release(&table, &dma));
}

static void requires_all_stops(void) {
	ipm_frame_table_t table = {0};
	ipm_frame_ticket_t tickets[3], execute;
	Assert(ipm_frame_reserve(&table, &policy, writes, 3, tickets));
	for (size_t i = 0; i < 3; i++) {
		Assert(!ipm_frame_reserve(&table, &policy, &code, 1, &execute));
		ipm_frame_stop_t proof = {
			tickets[i], writes[i].mode, i == 1 ? 1 : 2, 2, true, true, true};
		Assert(!ipm_frame_release(&table, &proof));
		Assert(ipm_frame_close(&table, tickets[i]));
		Assert(!ipm_frame_reserve(&table, &policy, &code, 1, &execute));
		proof.ticket.domain.generation++;
		Assert(!ipm_frame_release(&table, &proof));
		proof.ticket = tickets[i];
		proof.last++;
		Assert(!ipm_frame_release(&table, &proof));
		proof.last--;
		proof.invalidated = false;
		Assert(!ipm_frame_release(&table, &proof));
		proof.invalidated = true;
		Assert(ipm_frame_release(&table, &proof));
		Assert(!ipm_frame_release(&table, &proof));
	}

	Assert(ipm_frame_reserve(&table, &policy, &code, 1, &execute));
	Assert(!ipm_frame_close(&table, tickets[0]));
	Assert(!ipm_frame_reserve(&table, &policy, writes, 3, tickets));
	Assert(ipm_frame_close(&table, execute));
	Assert(!ipm_frame_reserve(&table, &policy, writes, 3, tickets));
}

/* 同じフレームを別のドメインと異なる backing から参照する。 */
static void drain_writers(const unsigned order[3]) {
	ipm_frame_table_t table = {0};
	ipm_frame_ticket_t tickets[3], execute = {0};
	Assert(ipm_frame_reserve(&table, &policy, writes, 3, tickets));
	for (size_t i = 0; i < 3; i++)
		Assert(ipm_frame_close(&table, tickets[i]));

	for (size_t i = 0; i < 3; i++) {
		const unsigned index = order[i];
		ipm_frame_stop_t stop = {
			tickets[index], writes[index].mode, index == 1 ? 1 : 2, 2, true, true, true};
		Assert(!ipm_frame_reserve(&table, &policy, &code, 1, &execute));
		Assert(!execute.sequence && table.sequence == 3);
		Assert(ipm_frame_release(&table, &stop));
	}
	Assert(ipm_frame_reserve(&table, &policy, &code, 1, &execute));
	Assert(execute.sequence == 4);
}

static void writer_stop_order(void) {
	static const unsigned orders[][3] = {
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
	for (size_t i = 0; i < sizeof(orders) / sizeof(orders[0]); i++)
		drain_writers(orders[i]);
}

static void execution_aliases_block_writes(void) {
	ipm_frame_table_t table = {0};
	ipm_frame_plan_t aliases[] = {code, writes[0]};
	aliases[1].mode = IpmCpuExecute;
	ipm_frame_ticket_t tickets[2], renewed, writer;
	Assert(ipm_frame_reserve(&table, &policy, aliases, 2, tickets));
	Assert(ipm_frame_close(&table, tickets[0]));
	const ipm_frame_stop_t first = {tickets[0], IpmCpuExecute, 2, 2, true, true, true};
	Assert(ipm_frame_release(&table, &first));

	/* 同じドメインが同じ世代に再登録しても、旧停止証拠は引き継がない。 */
	Assert(ipm_frame_reserve(&table, &policy, &code, 1, &renewed));
	Assert(renewed.sequence != tickets[0].sequence);
	Assert(ipm_frame_close(&table, renewed));
	Assert(!ipm_frame_release(&table, &first));
	Assert(ipm_frame_close(&table, tickets[1]));
	const ipm_frame_stop_t second = {tickets[1], IpmCpuExecute, 2, 2, true, true, true};
	Assert(ipm_frame_release(&table, &second));
	for (size_t i = 0; i < 3; i++)
		Assert(!ipm_frame_reserve(&table, &policy, &writes[i], 1, &writer));

	const ipm_frame_stop_t last = {renewed, IpmCpuExecute, 2, 2, true, true, true};
	Assert(ipm_frame_release(&table, &last));
	ipm_frame_ticket_t restored[3];
	Assert(ipm_frame_reserve(&table, &policy, writes, 3, restored));
}

static void rejects_whole_batch(void) {
	ipm_frame_table_t table = {0};
	ipm_frame_ticket_t tickets[2] = {0};
	ipm_frame_plan_t batch[] = {code, writes[1]};
	Assert(!ipm_frame_reserve(&table, &policy, batch, 2, tickets));
	Assert(!table.sequence && !tickets[0].sequence && !table.slots[0].ticket.sequence);

	batch[1].range.length = 1;
	batch[1].range.resource.generation++;
	Assert(!ipm_frame_reserve(&table, &policy, batch, 2, tickets));
	batch[1].range.resource.generation--;
	table.sequence = UINT64_MAX - 1;
	Assert(!ipm_frame_reserve(&table, &policy, batch, 2, tickets));
	table.sequence = 0;
	Assert(ipm_frame_reserve(&table, &policy, batch, 2, tickets));
	Assert(tickets[0].sequence == 1 && tickets[1].sequence == 2);
}

static void exhaustion_preserves_stop_path(void) {
	ipm_frame_table_t table = {0};
	ipm_frame_ticket_t ticket = {0}, first = {0};
	for (size_t i = 0; i < IpmFrameSlots; i++) {
		Assert(ipm_frame_reserve(&table, &policy, &code, 1, &ticket));
		if (!i) first = ticket;
	}
	Assert(!ipm_frame_reserve(&table, &policy, &code, 1, &ticket));
	Assert(ipm_frame_close(&table, first));
	const ipm_frame_stop_t proof = {first, IpmCpuExecute, 2, 2, true, true, true};
	Assert(ipm_frame_release(&table, &proof));

	/* 同じ実ページを使う別の実行予約が残っている。 */
	Assert(!ipm_frame_reserve(&table, &policy, writes, 1, &ticket));
	Assert(ipm_frame_reserve(&table, &policy, &code, 1, &ticket));
	Assert(!ipm_frame_close(&table, first));
	Assert(ticket.sequence > first.sequence);
}

#ifdef IPM_TEST_VERIFY_INTERLEAVING
/* 実際の規則照合の途中に別の操作を挟み、スケジューラのタイミングに依存せず検査する。 */
static ipm_frame_table_t *checking;
static const ipm_frame_stop_t *closing;
static size_t checked;

bool __real_ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size);

bool __wrap_ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size) {
	if (checking) {
		ipm_frame_ticket_t ticket;
		ipm_frame_plan_t other = writes[0];
		other.range.start = 12288;

		Assert(!ipm_frame_release(checking, &closing[0]));
		Assert(!ipm_frame_release(checking, &closing[1]));
		Assert(!ipm_frame_reserve(checking, &policy, &writes[1], 1, &ticket));
		Assert(ipm_frame_reserve(checking, &policy, &other, 1, &ticket));
		Assert(ipm_frame_close(checking, ticket));
		const ipm_frame_stop_t stopped = {ticket, IpmCpuWrite, 4, 4, true, true, true};
		Assert(ipm_frame_release(checking, &stopped));
		checked++;
	}

	return __real_ipm_code_matches(page, rule, size);
}
#endif

static void switches_only_complete_batches(void) {
	ipm_frame_table_t table = {0};
	ipm_frame_plan_t plans[] = {writes[0], writes[0]};
	plans[1].range.start += 4096;
	ipm_frame_ticket_t old[2], next[2] = {0}, dma;
	Assert(ipm_frame_reserve(&table, &policy, plans, 2, old));
	Assert(ipm_frame_reserve(&table, &policy, &writes[1], 1, &dma));

	static const uint8_t original[4096] = {0x90};
	static const uint8_t candidate[4096] = {0xcc};
	uint8_t rules[2][102] = {"mBoot-CodeRule-1", "mBoot-CodeRule-1"};
	ipm_frame_code_t pages[2] = {0};
	ipm_frame_stop_t stops[2];
	for (size_t i = 0; i < 2; i++) {
		rules[i][16] = rules[i][48] = rules[i][92] = rules[i][98] = 1;
		rules[i][81] = (uint8_t)((i + 1) * 16);
		rules[i][88] = 2;
		rules[i][100] = original[0];
		rules[i][101] = candidate[0];
		pages[i] = (ipm_frame_code_t){
			.page = {{1}, {1}, (i + 1) * 4096, 2, original, candidate},
			.ticket = old[i], .frame = i + 2, .rule = rules[i], .size = 102};

		plans[i].mode = IpmCpuExecute;
		Assert(ipm_frame_close(&table, old[i]));
		stops[i] = (ipm_frame_stop_t){old[i], IpmCpuWrite, i + 2, i + 2, true, true, true};
	}
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	Assert(ipm_frame_close(&table, dma));
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	const ipm_frame_stop_t drained = {dma, IpmDmaWrite, 1, 2, true, true, true};
	Assert(ipm_frame_release(&table, &drained));

	/* 別ドメインからの1バイトの仲介書込みにも独立した停止証拠が必要。 */
	ipm_frame_ticket_t writer;
	Assert(ipm_frame_reserve(&table, &policy, &writes[2], 1, &writer));
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	Assert(ipm_frame_close(&table, writer));
	Assert(!ipm_frame_release(&table, &drained));
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	const ipm_frame_stop_t finished = {writer, IpmMediatedWrite, 2, 2, true, true, true};
	Assert(ipm_frame_release(&table, &finished));

	Assert(!ipm_frame_switch(&table, &policy, plans, stops, NULL, 2, next));
	pages[1].ticket = old[0];
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	pages[1].ticket = old[1];
	pages[1].frame++;
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	pages[1].frame--;
	rules[1][48] = pages[1].page.profile[0] = 2;
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	rules[1][48] = pages[1].page.profile[0] = 1;
	rules[1][101]++;
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	rules[1][101]--;
	Assert(!table.slots[0].verifying && !table.slots[1].verifying);

	stops[1].coherent = false;
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	stops[1].coherent = true;
	plans[1].epoch++;
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	plans[1].epoch--;
	plans[1].range.start -= 4096;
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	const ipm_frame_stop_t duplicate[] = {stops[0], stops[0]};
	Assert(!ipm_frame_switch(&table, &policy, plans, duplicate, pages, 2, next));
	plans[1].range.start += 4096;
	Assert(!next[0].sequence && !next[1].sequence && table.sequence == 4);

#ifdef IPM_TEST_VERIFY_INTERLEAVING
	checking = &table;
	closing = stops;
	checked = 0;
#endif
	Assert(ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
#ifdef IPM_TEST_VERIFY_INTERLEAVING
	checking = NULL;
	closing = NULL;
	Assert(checked == 2);
#endif
	Assert(!ipm_frame_switch(&table, &policy, plans, stops, pages, 2, next));
	Assert(!ipm_frame_reserve(&table, &policy, &writes[1], 1, &dma));
	Assert(!ipm_frame_reserve(&table, &policy, &writes[2], 1, &writer));
	for (size_t i = 0; i < 2; i++) {
		Assert(!ipm_frame_close(&table, old[i]));
		Assert(ipm_frame_close(&table, next[i]));
		stops[i].ticket = next[i];
		stops[i].mode = IpmCpuExecute;
		plans[i].mode = IpmCpuWrite;
	}
	Assert(ipm_frame_switch(&table, &policy, plans, stops, NULL, 2, old));
	Assert(ipm_frame_reserve(&table, &policy, &writes[1], 1, &dma));
}

int main(void) {
	RunTest(switches_only_complete_batches);
	RunTest(exhaustion_preserves_stop_path);
	RunTest(requires_all_stops);
	RunTest(writer_stop_order);
	RunTest(execution_aliases_block_writes);
	RunTest(registered_alias_blocks_fixed_slot);
	RunTest(cpu_stop_does_not_release_aliases);
	RunTest(rejects_whole_batch);
	return ipm_test_end();
}
