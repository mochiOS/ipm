/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "../src/frame_access.h"
#include "../src/memory_claim.h"
#include "../src/observation.h"
#include "../src/boot_policy.h"
#include "framework/test.h"

static const ipm_memory_backing_t backings[] = {
	{{1, 1}, 4096, 16384}, {{2, 1}, 8191, 1024}, {{3, 1}, 8192, 4096}};
static const ipm_memory_policy_t policy = {.backings = backings, .backing_count = 3};
static const ipm_frame_plan_t code = {{1, 3}, 1, IpmCpuExecute, {{3, 1}, 0, 4096}};
static const ipm_frame_plan_t writes[] = {
	{{2, 3}, 7, IpmCpuWrite, {{1, 1}, 4096, 4096}},
	{{4, 5}, 2, IpmDmaWrite, {{2, 1}, 0, 2}},
	{{6, 1}, 3, IpmMediatedWrite, {{2, 1}, 1, 1}}};

static void overlap_uses_physical_bytes(void) {
	ipm_observation_t view = {.resources = &policy, .remaining = 1000};
	ipm_memory_range_t span = writes[1].range;
	bool overlap = false;

	Assert(ipm_memory_overlap(&view, code.range, span, &overlap) == IpmLookupOk && overlap);
	Assert(view.resource_reads == 6 && !view.reads);
	span.length = 1;
	Assert(ipm_memory_overlap(&view, span, code.range, &overlap) == IpmLookupOk && !overlap);
	Assert(ipm_memory_overlap(&view, span, span, &overlap) == IpmLookupOk && overlap);
	Assert(ipm_memory_overlap(&view, writes[0].range, code.range, &overlap) == IpmLookupOk && overlap);
	Assert(view.resource_reads == 7);
}

static void overlap_failure_is_fatal(void) {
	ipm_observation_t view = {.resources = &policy, .remaining = 1000};
	ipm_memory_range_t stale = code.range;
	stale.resource.generation++;
	bool overlap = true;

	Assert(ipm_memory_overlap(&view, code.range, stale, &overlap) == IpmLookupInvalid);
	Assert(ipm_memory_overlap(&view, code.range, code.range, &overlap) == IpmLookupInvalid);
	Assert(overlap && view.resource_reads == 4);

	const ipm_memory_range_t invalid[] = {
		{{3, 1}, 0, 0}, {{3, 1}, 1, 4096}, {{3, 1}, UINT64_MAX, 2}, {{3, 1}, 0, UINT64_MAX}};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		view = (ipm_observation_t){.resources = &policy, .remaining = 1000};
		Assert(ipm_memory_overlap(&view, invalid[i], code.range, &overlap) == IpmLookupOutOfRange);
		Assert(overlap);
	}
}

static void overlap_charges_before_scanning(void) {
	ipm_observation_t view = {.resources = &policy, .remaining = 1000};
	bool overlap = false;
	Assert(ipm_memory_overlap(&view, code.range, code.range, &overlap) == IpmLookupOk);
	const uint32_t cost = 1000 - view.remaining;
	Assert(cost > 0);

	view = (ipm_observation_t){.resources = &policy, .remaining = cost - 1};
	Assert(ipm_memory_overlap(&view, code.range, code.range, &overlap) == IpmLookupLimitExceeded);
	Assert(!view.resource_reads);
	view = (ipm_observation_t){.resources = &policy, .remaining = cost};
	Assert(ipm_memory_overlap(&view, code.range, code.range, &overlap) == IpmLookupOk);
	Assert(!view.remaining && overlap);
}

/* 台帳の二つの参照を AT で取得し、先頭の1バイトが重なる場合だけ通す。 */
static bool overlap_program(ipm_boot_code_t *code, uint8_t right_type) {
	const uint8_t bytes[] = {
		0x81, 14, 0x83, 16, 16, 1, 7, 0x98, 26,
		0x82, 2, 0, 0x83, 1, 12, 0, 0x83, 0x18, 0x34, 11, 0x81, 15,
		0x82, 3, 1, 0x81, 7,
		0x82, 2, 0, 0x83, 1, 12, 1, 0x83, 0x18, 0x34, 11, 0x81, 15,
		0x82, 3, 2, 0x81, 7,
		0x82, 2, 0, 0x82, 2, 1, 0x83, 1, 12, 0, 0x83, 1, 12, 1,
		0x82, 2, 2, 0x83, 1, 12, 0, 0x83, 1, 12, 1,
		0x83, 0x18, 0x34, 16, 0x82, 15, right_type,
		0x82, 3, 3, 0x81, 7, 0x82, 2, 3, 0x82, 0x18, 0x31, 0x18, 24,
		0x83, 1, 7, 0, 0x81, 0x18, 0x33,
		0x83, 1, 7, 1, 0x81, 0x18, 0x33,
	};
	const ipm_boot_types_t types = {
		.memory_resource = 15, .reference = {[15] = 16, [17] = 18},
		.kind = {[17] = IpmMemoryRegion}, .is_reference = {[16] = true, [18] = true},
	};
	ipm_cbor_reader_t reader = {bytes, sizeof(bytes), 0};
	ipm_boot_function_t function;
	return ipm_boot_declare(&reader, &function) && ipm_cbor_finish(&reader) == IpmCborOk &&
	       ipm_boot_verify_typed(&function, 1, code, &types) && function.reads == 1;
}

static void typed_overlap_requires_registered_memory(void) {
	ipm_boot_code_t code = {0};
	Assert(!overlap_program(&code, 17));
	code.count = 0;
	if (!overlap_program(&code, 15)) {
		Assert(false);
		return;
	}

	ipm_memory_backing_t entries[] = {{{1, 1}, 4096, 1}, {{2, 2}, 4096, 1}};
	const ipm_memory_policy_t memory = {.backings = entries, .backing_count = 2};
	const ipm_certificates_t state = {0};
	/* 24命令、台帳の照合3回、重複の検査1回。走査を省いても論理コストは同じ。 */
	enum { Fuel = 24 + 3 * (16 + 8 * 2) + 32 + 8 * 2 };
	ipm_observation_t view = {.candidate = &state, .resources = &memory, .remaining = Fuel - 1};
	Assert(ipm_boot_call(code.instructions, &view, NULL, NULL) == IpmPolicyLimit);

	view = (ipm_observation_t){.candidate = &state, .resources = &memory, .remaining = Fuel};
	Assert(ipm_boot_call(code.instructions, &view, NULL, NULL) == IpmPolicyPass);
	Assert(view.resource_reads == 3 && !view.remaining);

	ipm_memory_registration_t record = {.initial = {entries[0], entries[1]}, .initial_count = 2};
	ipm_memory_policy_t pinned = memory;
	pinned.registration = &record;
	view = (ipm_observation_t){.candidate = &state, .resources = &pinned, .remaining = Fuel};
	Assert(ipm_boot_call(code.instructions, &view, NULL, NULL) == IpmPolicyPass);
	Assert(!view.remaining);
	record.changed = true;
	view.remaining = Fuel;
	Assert(ipm_boot_call(code.instructions, &view, NULL, NULL) == IpmPolicyError);

	/* 同じ評価記録でも呼び出しをまたいで以前の台帳検査を流用しない。 */
	view = (ipm_observation_t){.candidate = &state, .resources = &memory, .remaining = 2 * Fuel};
	entries[1].base++;
	Assert(ipm_boot_call(code.instructions, &view, NULL, NULL) == IpmPolicyReject);
	entries[1].resource.id = 1;
	Assert(ipm_boot_call(code.instructions, &view, NULL, NULL) == IpmPolicyError);
}

static bool registered_fact(ipm_observation_t *view, const ipm_fact_t *fact) {
	(void)view;
	return fact->kind == IpmMemoryRegion;
}

static void ledger_invariants_recheck_unchanged_logical_state(void) {
	static ipm_boot_rules_t rules;
	if (!overlap_program(&rules.code, 15)) {
		Assert(false);
		return;
	}
	rules.count = 1;
	rules.rules[0] = rules.code.instructions;
	rules.reads[0] = BootLedgerDependency;
	rules.ledger_required = true;

	const ipm_fact_t fact = {.ref = {1, 1}, .kind = IpmMemoryRegion};
	Assert(ipm_certify(&rules.initial, &fact, 1, registered_fact));
	ipm_memory_backing_t entries[] = {{{1, 1}, 4096, 1}, {{2, 2}, 4096, 1}};
	ipm_memory_registration_t record = {.initial = {entries[0], entries[1]}, .initial_count = 2};
	ipm_memory_policy_t memory = {
		.registry = rules.initial, .registration = &record, .backings = entries, .backing_count = 2};
	const ipm_observation_t context = {.resources = &memory};
	const ipm_certificates_t *state = &memory.registry;

	Assert(ipm_boot_check_request(&rules, state, state, &context) == IpmPolicyPass);
	Assert(ipm_boot_check_reissue(&rules, state, &rules.initial, &context) == IpmPolicyPass);
	Assert(ipm_boot_recheck(&rules, state) == IpmPolicyInvalid);
	Assert(ipm_boot_check_resume(&rules, state, state) == IpmPolicyInvalid);
	Assert(ipm_boot_check_repair(&rules, state, state) == IpmPolicyInvalid);

	/* 初回の登録と食い違う場合、重複判定の結果にかかわらず拒否する。 */
	entries[1].resource.generation++;
	Assert(ipm_boot_check_request(&rules, state, state, &context) == IpmPolicyInvalid);
	entries[1] = record.initial[1];
	record.unknown = true;
	Assert(ipm_boot_check_request(&rules, state, state, &context) == IpmPolicyInvalid);
	record.unknown = false;
	record.changed = true;
	Assert(ipm_boot_check_reissue(&rules, state, state, &context) == IpmPolicyInvalid);
	record.changed = false;
	memory.quarantined = true;
	Assert(ipm_boot_check_request(&rules, state, state, &context) == IpmPolicyInvalid);

	/* 別の検証済み台帳でも論理状態の一致だけで以前の合格を流用しない。 */
	memory.quarantined = false;
	entries[1].base++;
	record.initial[1] = entries[1];
	Assert(ipm_boot_check_request(&rules, state, state, &context) == IpmPolicyReject);
	Assert(ipm_boot_check_reissue(&rules, state, &rules.initial, &context) == IpmPolicyReject);
}

static void aliases_are_ordered_by_registration(void) {
	const ipm_memory_backing_t entries[] = {
		{{4, 1}, 80, 20}, {{7, 3}, 72, 12}, {{10, 1}, 83, 2}, {{12, 2}, 100, 1}};
	const ipm_memory_policy_t memory = {.backings = entries, .backing_count = 4};
	ipm_observation_t view = {.resources = &memory, .remaining = 10000};
	ipm_memory_alias_t pair;
	uint64_t count;

	Assert(ipm_memory_aliases(&view, 0, 0, 0, NULL, &count) && count == 3);
	Assert(ipm_memory_aliases(&view, 0, 0, 0, &pair, &count));
	Assert(pair.source == 1 && pair.target == 2);
	Assert(pair.source_offset == 0 && pair.target_offset == 8 && pair.length == 4);

	Assert(ipm_memory_aliases(&view, 1, 0, 1, &pair, &count));
	Assert(pair.source == 1 && pair.target == 3 && pair.length == 2);
	Assert(ipm_memory_aliases(&view, 0, 3, 1, &pair, &count));
	Assert(pair.source == 2 && pair.target == 3);
	Assert(pair.source_offset == 11 && pair.target_offset == 0 && pair.length == 1);
	Assert(ipm_memory_aliases(&view, 2, 3, 0, NULL, &count) && count == 1);
	Assert(ipm_memory_aliases(&view, 3, 2, 0, NULL, &count) && !count);
	Assert(ipm_memory_aliases(&view, 1, 4, 0, NULL, &count) && !count);
	Assert(ipm_memory_aliases(&view, 2, 2, 0, NULL, &count) && !count);
}

static void alias_failure_preserves_first_fault(void) {
	enum { Fuel = 96 + 24 * 3 * 3 };
	ipm_observation_t view = {.resources = &policy, .remaining = Fuel - 1};
	ipm_memory_alias_t pair = {.length = 99};
	uint64_t count = 42;

	Assert(!ipm_memory_aliases(&view, 1, 2, 0, &pair, &count));
	Assert(view.fault == IpmLookupLimitExceeded && count == 42 && pair.length == 99);
	view = (ipm_observation_t){.resources = &policy, .remaining = Fuel};
	Assert(ipm_memory_aliases(&view, 1, 2, 0, &pair, &count));
	Assert(!view.remaining && pair.length == 1024);

	view.remaining = Fuel;
	Assert(!ipm_memory_aliases(&view, 1, 2, 1, &pair, &count));
	Assert(view.fault == IpmLookupOutOfRange && pair.length == 1024);
	Assert(!ipm_memory_aliases(&view, 0, 0, 0, NULL, &count));
	Assert(view.fault == IpmLookupOutOfRange);

	view = (ipm_observation_t){.resources = &policy, .remaining = Fuel};
	Assert(!ipm_memory_aliases(&view, 4, 0, 0, NULL, &count));
	Assert(view.fault == IpmLookupInvalid);
}

static void rejected_registration_keeps_tickets(void) {
	ipm_memory_backing_t entries[] = {backings[0], backings[1], backings[2]};
	ipm_memory_registration_t record = {.initial = {backings[0], backings[1], backings[2]}};
	ipm_memory_policy_t memory = {.registration = &record, .backings = entries, .backing_count = 3};
	ipm_frame_table_t table = {0};
	ipm_frame_ticket_t tickets[3] = {0};

	Assert(!ipm_frame_reserve(&table, &memory, writes, 3, tickets));
	record.initial_count = 3;
	entries[1].base++;
	Assert(!ipm_frame_reserve(&table, &memory, writes, 3, tickets));
	entries[1] = backings[1];
	record.unknown = true;
	Assert(!ipm_frame_reserve(&table, &memory, writes, 3, tickets));
	record.unknown = false;
	record.changed = true;
	Assert(!ipm_frame_reserve(&table, &memory, writes, 3, tickets));
	Assert(!table.sequence && !tickets[0].sequence && !tickets[1].sequence && !tickets[2].sequence);

	record.changed = false;
	Assert(ipm_frame_reserve(&table, &memory, writes, 3, tickets));
	memory.quarantined = true;
	ipm_frame_ticket_t next = {0};
	Assert(!ipm_frame_reserve(&table, &memory, writes, 1, &next));
	Assert(!next.sequence && table.sequence == 3);
	for (size_t i = 0; i < 3; i++) Assert(ipm_frame_close(&table, tickets[i]));
}

struct creation_probe {
	unsigned charges, clears;
	bool dirty;
	uint8_t *ram;
};

static ipm_ea01_reason_t charge_once(ipm_memory_policy_t *memory, size_t count,
				      ipm_memory_object_t *const *charges) {
	struct creation_probe *probe = memory->context;
	if (count != 1 || !charges[0] || probe->charges) return IpmEa01ReasonDenied;
	probe->charges++;
	return IpmEa01ReasonNone;
}

static bool initialize_pages(void *context, ipm_resource_ref_t resource) {
	struct creation_probe *probe = context;
	if (probe->charges != 1 || resource.id != 1 || resource.generation != 1) return false;
	probe->clears++;
	probe->ram[0] = 0;
	probe->ram[12287] = probe->dirty;
	return true;
}

static void creation_reserves_before_charging(void) {
	static uint8_t ram[12288] __attribute__((aligned(4096)));
	const ipm_memory_backing_t backing = {{1, 1}, (uintptr_t)ram, sizeof(ram)};
	ipm_memory_object_t region = {{13, 1}, 1, IpmMemoryRegion, IpmActive,
		{.region = {{{1, 1}, 0, sizeof(ram)}, {1, 1}, true}}};
	ipm_memory_object_t *charges[] = {&region};
	ipm_frame_table_t table = {0};
	struct creation_probe probe = {.ram = ram};
	ipm_creation_t creation = {
		.frames = &table, .window = ram, .size = sizeof(ram), .initialize = initialize_pages};
	ipm_memory_policy_t memory = {
		.backings = &backing, .backing_count = 1, .creation = &creation, .context = &probe};

	/* 最後の1バイトへの DMA も、回数消費や初期化の前に拒否する。 */
	const ipm_frame_plan_t dma = {{4, 1}, 3, IpmDmaWrite, {{1, 1}, sizeof(ram) - 1, 1}};
	ipm_frame_ticket_t ticket;
	ram[0] = 1;
	Assert(ipm_frame_reserve(&table, &memory, &dma, 1, &ticket));
	Assert(ipm_frame_create(&memory, &region, charge_once, 1, charges) == IpmEa01ReasonConflict);
	Assert(!probe.charges && !probe.clears && ram[0] && !memory.allocation && !memory.gate_closed);

	/* 独立した起動で消去が不完全なら、公開せずに実ページを隔離する。 */
	table = (ipm_frame_table_t){0};
	probe.dirty = true;
	Assert(ipm_frame_create(&memory, &region, charge_once, 1, charges) == IpmEa01ReasonResultUnavailable);
	Assert(probe.charges == 1 && probe.clears == 1 && memory.gate_closed && !memory.allocation);
	Assert(table.slots[0].closing && !ipm_frame_reserve(&table, &memory, &dma, 1, &ticket));
	Assert(ipm_frame_create(&memory, &region, charge_once, 1, charges) == IpmEa01ReasonConflict);
	Assert(probe.charges == 1 && probe.clears == 1);
}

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
	ipm_memory_registration_t record = {.unknown = true};
	next.registration = &record;
	Assert(!ipm_frame_bind(&table, &next, regions, ram, 4096));
	record = (ipm_memory_registration_t){.initial = {mapped[0], mapped[1]}, .initial_count = 2};
	record.initial[1].base++;
	Assert(!ipm_frame_bind(&table, &next, regions, ram, 4096));
	Assert(!next.allocation && !table.sequence);

	record = (ipm_memory_registration_t){0};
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

static void closing_blocks_new_aliases(void) {
	const ipm_frame_plan_t plans[] = {writes[0], writes[1], writes[2], code};
	const ipm_frame_plan_t separate = {{2, 3}, 7, IpmCpuWrite, {{1, 1}, 8192, 4096}};

	for (size_t i = 0; i < 4; i++) {
		ipm_frame_table_t table = {0};
		ipm_frame_ticket_t old, other, retry = {0};
		Assert(ipm_frame_reserve(&table, &policy, &plans[i], 1, &old));
		Assert(ipm_frame_close(&table, old));

		/* 新しい世代でも、停止中の実ページを再使用しない。 */
		ipm_frame_plan_t next = plans[i];
		next.domain.generation++;
		next.epoch++;
		const ipm_frame_plan_t batch[] = {separate, next};
		ipm_frame_ticket_t tickets[2] = {0};
		Assert(!ipm_frame_reserve(&table, &policy, batch, 2, tickets));
		Assert(!tickets[0].sequence && !tickets[1].sequence && table.sequence == 1);
		Assert(ipm_frame_reserve(&table, &policy, &separate, 1, &other));

		ipm_frame_stop_t stop = {old, plans[i].mode, i == 1 ? 1 : 2, 2, false, true, true};
		Assert(!ipm_frame_release(&table, &stop));
		Assert(!ipm_frame_reserve(&table, &policy, &next, 1, &retry));
		stop.drained = true;
		Assert(ipm_frame_release(&table, &stop));
		Assert(ipm_frame_reserve(&table, &policy, &next, 1, &retry));
		Assert(retry.sequence == 3 && !ipm_frame_release(&table, &stop));
	}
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
static ipm_memory_registration_t *invalidate;

bool __real_ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size);

bool __wrap_ipm_code_matches(const ipm_code_page_t *page, const uint8_t *rule, size_t size) {
	if (invalidate) invalidate->changed = true;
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
	ipm_frame_ticket_t old[2], next[2] = {0}, dma, writer;
	Assert(ipm_frame_reserve(&table, &policy, plans, 2, old));
	Assert(ipm_frame_reserve(&table, &policy, &writes[1], 1, &dma));
	Assert(ipm_frame_reserve(&table, &policy, &writes[2], 1, &writer));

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

	/* 新規の仲介書込みは拒否し、停止前の1バイトには独立した停止証拠を要求する。 */
	ipm_frame_ticket_t late = {0};
	Assert(!ipm_frame_reserve(&table, &policy, &writes[2], 1, &late));
	Assert(!late.sequence && table.sequence == 4);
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
	/* 検証中に登録が失効した場合、どのページも実行用に切り替えない。 */
	ipm_memory_registration_t record = {.initial = {backings[0], backings[1], backings[2]}, .initial_count = 3};
	ipm_memory_policy_t memory = policy;
	memory.registration = &record;
	invalidate = &record;
	Assert(!ipm_frame_switch(&table, &memory, plans, stops, pages, 2, next));
	invalidate = NULL;
	Assert(record.changed && table.sequence == 4 && !next[0].sequence && !next[1].sequence);
	Assert(!table.slots[0].verifying && !table.slots[1].verifying);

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
	RunTest(aliases_are_ordered_by_registration);
	RunTest(alias_failure_preserves_first_fault);
	RunTest(typed_overlap_requires_registered_memory);
	RunTest(ledger_invariants_recheck_unchanged_logical_state);
	RunTest(overlap_uses_physical_bytes);
	RunTest(overlap_failure_is_fatal);
	RunTest(overlap_charges_before_scanning);
	RunTest(switches_only_complete_batches);
	RunTest(exhaustion_preserves_stop_path);
	RunTest(requires_all_stops);
	RunTest(writer_stop_order);
	RunTest(closing_blocks_new_aliases);
	RunTest(execution_aliases_block_writes);
	RunTest(rejected_registration_keeps_tickets);
	RunTest(creation_reserves_before_charging);
	RunTest(registered_alias_blocks_fixed_slot);
	RunTest(cpu_stop_does_not_release_aliases);
	RunTest(rejects_whole_batch);
	return ipm_test_end();
}
