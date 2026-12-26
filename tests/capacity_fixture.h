/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 全行が発行された版を停止完了まで保持する。 */
static ipm_eap1_ref_t pinned_view;
static uint64_t pinned_revision;

static void fill_control_slots(ipm_eap1_status_session_t *session) {
	/* IPM が通常の受理を閉じた後、mBoot が遮断する直前に追加登録を試す。 */
	if (!mappings.closed || mappings.count != IpmMemoryMaxMappings) finish(70);
	const ipm_memory_mapping_t *mapping = &mappings.rows[mappings.count - 1].mapping;

	ipm_eap1_status_reply_t reply;
	size_t size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok ||
	    !ipm_eap1_can_append(session)) finish(71);

	pinned_revision = reply.state.generation;
	if (ipm_eap1_view_acquire(session, pinned_revision, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok) finish(72);
	pinned_view = reply.view;

	/* 同じ版の二つ目の参照と、別の操作番号による四件目の登録はどちらも枠外。 */
	if (ipm_eap1_view_acquire(session, pinned_revision, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Limit) finish(73);

	ipm_memory_permit_t extra = permit;
	extra.operation.id += mappings.count;
	uint8_t plan[ViewPlanLimit];
	const ipm_cbor_span_t payload = {plan, ipm_memory_plan(mapping, &extra, plan, sizeof(plan))};
	if (!payload.len || ipm_eap1_command_begin(session, IpmEap1PlanRegister, payload,
						   page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Limit) finish(74);
}

static void check_pinned_capacity(ipm_eap1_status_session_t *session) {
	/* 停止前の参照には、各ページの発行位置と当時の範囲が残る。 */
	uint64_t previous = 0;
	for (size_t i = 0; i < IpmMemoryMaxMappings; i++) {
		const uint64_t size = call3(ReadViewPlan, pinned_view.id, pinned_view.generation, i);
		if (size <= ViewHeader + ViewTrailer || size > StatusFrameLimit ||
		    ipm_read_le64(page + 8) != pinned_revision || page[128] || page[129] != 0xff || page[130] != 2)
			finish(75);

		const uint64_t issued = ipm_read_le64(page + 56);
		const uint8_t *tail = page + size - ViewTrailer;
		const ipm_memory_mapping_t *mapping = &mappings.rows[i].mapping;
		if (issued <= previous || issued > pinned_revision || ipm_read_le64(tail) ||
		    ipm_read_le64(tail + 8) != mapping->gpa || ipm_read_le64(tail + 16) != mapping->length)
			finish(76);
		previous = issued;
	}

	size_t size;
	ipm_eap1_status_reply_t reply;
	if (ipm_eap1_view_release(session, pinned_view, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok) finish(77);

	static const char message[] = "EA CONTROL: full plan and view slots; pre-stop ranges preserved\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
