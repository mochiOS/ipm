/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "boot_modules.h"
#include "mapping_delivery.h"
#include "receiver.h"

#ifdef IPM_TEST_BUDGET_STOP
#include "../tests/budget_stop_fixture.h"
#endif

#ifdef IPM_TEST_CODE_RULE
#include "../tests/code_rule_fixture.h"
#endif

static volatile uint8_t window[WindowSize] __attribute__((section(".ea_mapping"), used));

#ifdef IPM_MEMORY_TRANSFER
static bool clear_mapping(void *context, ipm_ea01_ref_t region) {
	const ipm_eap1_status_session_t *session = context;
#ifdef IPM_TEST_TRANSFER
	clear_attempts++;
	/* 停止後、共有していなかった部分にも検査用の値を残す。 */
	for (size_t i = 0; i < sizeof(window); ++i) window[i] = 0xa5;
	if (call3(ClearMapping, session->boot_epoch, region.id, region.generation + 1) == 0) finish(132);
	if (window[0] != 0xa5 || window[sizeof(window) - 1] != 0xa5) finish(133);
#endif
	if (call3(ClearMapping, session->boot_epoch, region.id, region.generation) != 0) return false;
#ifdef IPM_TEST_TRANSFER
	if (call3(ClearMapping, session->boot_epoch, region.id, region.generation) == 0) finish(135);
#ifdef IPM_TEST_TRANSFER_DIRTY
	window[sizeof(window) - 1] = 1;
#endif
#endif
	return true;
}
#endif

#ifdef IPM_TEST_DIRTY_WINDOW
static void test_window_write(uint8_t value) {
	window[sizeof(window) - 1] = value;
}
#endif

static bool measure(const uint8_t *bytes, size_t length, uint8_t digest[32]) {
	if (length == 0 || length > StatusFrameLimit) return false;
	memcpy(page, bytes, length);
	if (call(Measure, length, 0) != 32) return false;
	memcpy(digest, page, 32);
	return true;
}

static uint8_t mapping_epoch = 1;

#if IPM_MAPPING_LIMIT > 1
#include "mapping_view.h"

/* 登録順に計画を再構成する。停止の照合中は同じ参照を保持する。 */
static bool stopped_rows(ipm_eap1_ref_t view, const ipm_eap1_state_t *state, size_t count,
			 struct mapping_progress *progress) {
	for (size_t i = 0; i < count; i++) {
		ipm_memory_permit_t next = permit;
		next.operation.id += i;
		uint8_t plan[ViewPlanLimit];
		const size_t size = ipm_memory_plan(&mappings.rows[i].mapping, &next, plan, sizeof(plan));
		if (!size) return false;

		const uint64_t length = call3(ReadViewPlan, view.id, view.generation, i);
		if (!stopped_row(progress, state, permit.epoch, page, length,
				 (ipm_cbor_span_t){plan, size}, i + 1 == count)) return false;
	}
	return true;
}

static bool has_batch(void) {
	return mappings.count > 1 && mapping_epoch == permit.epoch;
}

static bool stopped_batch(ipm_eap1_status_session_t *session, struct mapping_progress *progress) {
	const size_t count = mappings.count;
	if (count > IPM_MAPPING_LIMIT || !mappings.closed) return false;

	size_t size;
	ipm_eap1_status_reply_t reply;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok ||
	    !reply.state.published || !reply.state.gate_closed) return false;

	if (ipm_eap1_view_acquire(session, reply.state.generation, page, sizeof(page), &size) !=
	    IpmEap1StatusOk || !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok)
		return false;

	/* 照合失敗でも参照を解放する。解放が確認できない状態で再開しない。 */
	const bool stopped = stopped_rows(reply.view, &session->observed, count, progress);
	if (ipm_eap1_view_release(session, reply.view, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok) return false;
	return stopped;
}
#endif

static uint8_t mapping_operation(void) {
#if IPM_MAPPING_LIMIT > 1
	if (mapping_epoch == 2) return (uint8_t)permit.operation.id;
	return (uint8_t)(permit.operation.id + mappings.count - 1);
#else
	return (uint8_t)permit.operation.id;
#endif
}

static bool operation_status(ipm_eap1_status_session_t *session, ipm_eap1_status_reply_t *reply) {
	size_t size;
	const ipm_eap1_status_query_t query = {
		.id = mapping_operation(), .generation = mapping_epoch,
		.has_step = true, .step = permit.step};
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;
	return exchange_control(session, size, reply) && reply->status == IpmEap1Ok;
}

static bool command(ipm_eap1_status_session_t *session, ipm_eap1_kind_t kind,
		    const uint8_t *payload, size_t length, int expected) {
	size_t size;
	if (ipm_eap1_command_begin(session, kind, (ipm_cbor_span_t){payload, length},
				   page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;

	ipm_eap1_status_reply_t reply;
	if (exchange_control(session, size, &reply) && reply.status != IpmEap1Unknown)
		return reply.status == IpmEap1Ok && reply.value.len == 1 &&
		       reply.value.data[0] == expected;

	/* A missing reply does not authorize another registration or execution. */
	if (kind != IpmEap1PlanRegister && kind != IpmEap1Execute) return false;
	return operation_status(session, &reply) &&
	       ipm_eap1_operation_confirmed(&reply, kind, mapping_epoch);
}

#if IPM_MAPPING_LIMIT > 1
/* 候補は発行順の正準引数。最初の一件だけは既存の単一要求形式を保つ。 */
static size_t append_mapping(ipm_eap1_status_session_t *session, ipm_eap1_descriptor_t *descriptor) {
	const size_t count = mappings.count;
	if (!count || count > IPM_MAPPING_LIMIT || mappings.closed) return 0;
	ipm_memory_row_t *row = &mappings.rows[count - 1];
	if (!measure(row->arguments, row->length, row->digest)) return 0;

	uint8_t candidate[1 + IpmMemoryMaxMappings * IpmMemoryArgumentCapacity];
	size_t length = 0;
	if (count > 1) candidate[length++] = (uint8_t)(0x80 + count);
	for (size_t i = 0; i < count; i++) {
		const ipm_memory_row_t *entry = &mappings.rows[i];
		memcpy(candidate + length, entry->arguments, entry->length);
		length += entry->length;
	}

	if (count == 1) {
		memcpy(descriptor->candidate_digest, row->digest, sizeof(row->digest));
	} else {
		/* 前回の登録と引き渡しで進んだ版を取り直す。 */
		size_t size;
		ipm_eap1_status_reply_t reply;
		if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk ||
		    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok ||
		    !ipm_eap1_can_append(session) ||
		    !measure(candidate, length, descriptor->candidate_digest)) return 0;
	}
	descriptor->candidate.id = 2 * count - 1;
	descriptor->projection.id = 2 * count;
	memcpy(page, candidate, length);
	const size_t table = ipm_memory_table(&mappings, &permit, page + length, 3 * StatusFrameLimit - length);
	return table ? length + table : 0;
}
#endif

static size_t single_mapping(ipm_cbor_span_t candidate, const ipm_memory_mapping_t *mapping,
			     const ipm_memory_permit_t *next, ipm_eap1_descriptor_t *descriptor) {
	if (candidate.len >= StatusFrameLimit ||
	    !measure(candidate.data, candidate.len, descriptor->candidate_digest)) return 0;

	memcpy(page, candidate.data, candidate.len);
	const size_t capacity = next->stop ? IpmMemoryResumeCapacity : StatusFrameLimit;
	const size_t length = ipm_memory_projection(mapping, next, descriptor->candidate_digest,
						page + candidate.len, capacity - candidate.len);
	return length ? candidate.len + length : 0;
}

static bool publish(ipm_eap1_status_session_t *session, ipm_cbor_span_t candidate,
		    const ipm_memory_mapping_t *mapping) {
	const ipm_memory_permit_t *next = &permit;
#ifdef IPM_RECOVERY
	if (retired_length) next = &successor;
#endif
	ipm_eap1_descriptor_t descriptor = {
		.candidate = {1, next->epoch}, .projection = {2, next->epoch}};
	size_t sealed_size;
#if IPM_MAPPING_LIMIT > 1
	if (next == &permit) sealed_size = append_mapping(session, &descriptor);
	else sealed_size = single_mapping(candidate, mapping, next, &descriptor);
#else
	sealed_size = single_mapping(candidate, mapping, next, &descriptor);
#endif
	if (!sealed_size) return false;

	/* Seal returns the digest of the validated projection in the control page. */
	const size_t digest_size = sizeof(descriptor.projection_digest);
	uint64_t revision = session->observed.generation;
#ifdef IPM_RECOVERY
	if (next == &successor) {
		revision = call(RecoverySeal, sealed_size, 0);
		if (!revision || revision >= InvalidArgument) return false;
	}
#endif
	if (next == &permit && call(Seal, sealed_size, digest_size) != descriptor.candidate.id)
		return false;
	memcpy(descriptor.projection_digest, page, digest_size);

	size_t size;
	if (ipm_eap1_publish_begin(session, revision, &descriptor, NULL,
				   page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;

	ipm_eap1_status_reply_t reply;
	/* 封印時点では旧世代が停止対象。公開が確認できた時だけ発行世代を進める。 */
	if (exchange_control(session, size, &reply) && reply.status != IpmEap1Unknown) {
		if (reply.publication_confirmed) mapping_epoch = (uint8_t)next->epoch;
		return reply.publication_confirmed;
	}

	/* 応答喪失時は再公開せず、閉鎖済みの場合も公開された世代を照合する。 */
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk)
		return false;
	if (!exchange_control(session, size, &reply) || reply.status != IpmEap1Ok) return false;
#ifdef IPM_TEST_LAST_REVISION
	/* 公開と停止の両順序で、実際の応答から最終版と永久閉鎖を確認する。 */
	if (reply.state.generation != UINT64_MAX || !reply.state.gate_closed || !reply.state.permanent_closed)
		finish(56);
	if (reply.state.published != (IPM_TEST_LAST_REVISION == 1) ||
	    reply.publication_confirmed != reply.state.published)
		finish(57);
	static const char message[] = "EA revision: maximum reached; permanently closed\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
#endif
	if (reply.publication_confirmed || ipm_eap1_pending_stop_matches(session))
		mapping_epoch = (uint8_t)next->epoch;
	return reply.publication_confirmed && !reply.state.gate_closed;
}

enum mapping_stop_cause { MappingRevoked, MappingResultUnavailable };

static bool close_gate(ipm_eap1_status_session_t *session, enum mapping_stop_cause cause) {
#if IPM_MAPPING_LIMIT > 1
	mappings.closed = true;
#endif
	const uint8_t close[] = {0x84, 0x82, 9, mapping_epoch, 0x82, 2, 1, mapping_epoch, (uint8_t)cause};
	return command(session, IpmEap1CloseGate, close, sizeof(close), 0xf6);
}

#ifdef IPM_TEST_CAPACITY
#include "../tests/capacity_fixture.h"
#endif

static bool close_mapping(void *context, ipm_ea01_ref_t target) {
	if (target.id != 10 || target.generation != 1) return false;
#ifdef IPM_TEST_CAPACITY
	fill_control_slots(context);
#endif
#ifdef IPM_TEST_ALIAS_REQUEST_LOSS
	/* 停止前に通信が途絶え、共有が残ったまま監視元が終了する場合。 */
	static const char lost[] = "EA MAP: stop request lost\n";
	call(Console, (uintptr_t)lost, sizeof(lost) - 1);
	return false;
#endif
	const bool closed = close_gate(context, MappingRevoked);
#ifdef IPM_TEST_ALIAS_REPLY_LOSS
	if (!closed) finish(92);
	static const char lost[] = "EA MAP: stop reply lost\n";
	call(Console, (uintptr_t)lost, sizeof(lost) - 1);
	return false;
#elif defined(IPM_TEST_ALIAS_CHANGE)
	/* mBoot で停止が成立した後の最初の完了通知だけを破棄する。 */
	static bool dropped;
	if (closed && !dropped) {
		dropped = true;
		return false;
	}
#endif
	return closed;
}

static bool mapping_stopped(ipm_eap1_status_session_t *session) {
	const ipm_eap1_status_query_t query = {.id = 9, .generation = mapping_epoch};
	const uint8_t stopped[] = {0x84, 0x82, 9, mapping_epoch, 0x82, 2, 1, mapping_epoch, 2};
	ipm_eap1_status_reply_t reply;
	size_t size;
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Ok)
		return false;

	return reply.value.len == sizeof(stopped) && memcmp(reply.value.data, stopped, sizeof(stopped)) == 0;
}

static ipm_ea01_control_phase_t observe_mapping(void *context, ipm_ea01_ref_t target) {
	const ipm_memory_policy_t *policy = context;
	if (target.id != 10 || target.generation != 1 || !mapping_stopped(policy->context))
		return IpmEa01ControlQuarantined;
#ifdef IPM_TEST_CAPACITY
	check_pinned_capacity(policy->context);
#endif
#if IPM_MAPPING_LIMIT > 1
	struct mapping_progress progress = {0};
	if (has_batch() && !stopped_batch(policy->context, &progress)) return IpmEa01ControlQuarantined;
#endif
	return IpmEa01ControlStopped;
}

/* 停止証拠から発行結果を推測せず、旧操作の引き渡し記録も照合する。 */
static enum mapping_delivery mapping_delivery_record(ipm_eap1_status_session_t *session) {
	ipm_eap1_status_reply_t reply;
	if (!operation_status(session, &reply)) return DeliveryUnknown;
	return stopped_delivery(&reply, mapping_epoch);
}

static enum mapping_delivery resolve_delivery(ipm_eap1_status_session_t *session, bool registered) {
	/* 登録が確認できなければ EXECUTE は送っていない。受理済みの予算は戻さない。 */
	if (!registered) return DeliveryCancelled;

#if IPM_MAPPING_LIMIT > 1
	if (has_batch()) {
		struct mapping_progress progress = {0};
		if (!stopped_batch(session, &progress)) return DeliveryUnknown;
		const enum mapping_delivery delivery = mapping_delivery_record(session);
		return consistent_delivery(&progress, delivery) ? delivery : DeliveryUnknown;
	}
#endif
	return mapping_delivery_record(session);
}

/* 応答喪失や遮断時だけ、停止完了と引き渡しを別々に確認する。 */
static __attribute__((cold)) ipm_ea01_result_t resolve_mapping(ipm_eap1_status_session_t *context,
		const ipm_ea01_submit_t *submit, const ipm_memory_mapping_t *mapping, bool registered) {
#ifndef IPM_RECOVERY
	(void)submit;
	(void)mapping;
#endif
	if (!close_gate(context, MappingResultUnavailable)) finish(5);

	const ipm_ea01_result_t unknown = {
		IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	if (!mapping_stopped(context)) return unknown;

	const enum mapping_delivery delivery = resolve_delivery(context, registered);
	if (delivery == DeliveryUnknown) return unknown;

#ifdef IPM_RECOVERY
	if (submit->arguments.len > sizeof(recovery_arguments)) finish(5);
	recovery_length = submit->arguments.len;
	memcpy(recovery_arguments, submit->arguments.data, recovery_length);
	recovery_mapping = *mapping;
	recovery_authority = submit->authority;
	recovery_check_due = true;
#endif
	/* 旧要求には引き渡し時の結果を返す。再開には別の要求が必要。 */
	if (delivery == DeliveryHandedOff)
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
}

#ifdef IPM_TEST_PARENT_CUTOFF
/* 登録済みの子の許可を保持したまま、親から委任権限だけを外す。 */
static void check_parent_cutoff(ipm_eap1_status_session_t *session, const ipm_memory_mapping_t *mapping,
				const uint8_t *execute, size_t length) {
	ipm_eap1_status_reply_t reply;
	if (!operation_status(session, &reply) || reply.operation.permit != 0 ||
	    reply.operation.spent || reply.operation.stopping || reply.operation.issue_epoch != mapping_epoch)
		finish(56);

	/* 系譜は参照番号順。親子の関係は登録済みの子から取得する。 */
	const ipm_memory_object_t *child = &cutoff_policy->objects[4];
	const ipm_ea01_ref_t parent = child->value.capability.parent;
	if (!ipm_memory_reauthorize(cutoff_policy, mapping, child->ref)) finish(59);

	const uint64_t keep = ~(uint64_t)IpmMemoryDelegate;
	if (!ipm_memory_restrict(cutoff_policy, parent, keep) || !mapping_stopped(session))
		finish(57);

	const ipm_memory_object_t *grant = &cutoff_policy->objects[5];
	if (grant->version != 3 || grant->value.capability.mask != keep ||
	    grant->value.capability.remaining != 1 || ipm_memory_reauthorize(cutoff_policy, mapping, child->ref))
		finish(60);

	/* 通信失敗ではなく、旧世代の実行に対する明示的な拒否を要求する。 */
	size_t size;
	const ipm_cbor_span_t payload = {execute, length};
	if (ipm_eap1_command_begin(session, IpmEap1Execute, payload, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Denied ||
	    mapping_delivery_record(session) != DeliveryCancelled)
		finish(58);

	static const char message[] = "EA MAP: reserved child denied after parent restriction; unspent\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
#endif

#ifdef IPM_TEST_RETIRED_MAPPING
#include "../tests/retired_mapping_fixture.h"
#endif

static ipm_ea01_result_t issue_mapping(void *context, const ipm_ea01_submit_t *submit,
				       const ipm_memory_mapping_t *mapping, ipm_cbor_span_t plan) {
	const bool registered = publish(context, submit->arguments, mapping) &&
				command(context, IpmEap1PlanRegister, plan.data, plan.len, 0);
	const uint8_t execute[] = {0x86, 0x82, mapping_operation(), mapping_epoch, 1, mapping_epoch, 0xf6, 0xf6, 0xf6};
#ifdef IPM_TEST_PARENT_CUTOFF
	if (!registered) finish(56);
	/* 複数枠の試験では先頭を通常どおり引き渡し、次の予約で親を制限する。 */
	if (cutoff_policy->objects[5].value.capability.remaining == 1) {
		check_parent_cutoff(context, mapping, execute, sizeof(execute));
		return resolve_mapping(context, submit, mapping, registered);
	}
#endif
#ifdef IPM_TEST_RETIRED_MAPPING
	if (registered) check_retired_mapping(context, IpmEap1PlanRegister);
#endif
	if (registered && command(context, IpmEap1Execute, execute, sizeof(execute), 2)) {
#ifdef IPM_TEST_RETIRED_MAPPING
		check_retired_mapping(context, IpmEap1Execute);
#endif
#ifdef IPM_TEST_HANDOFF_FAULT
		/* 発行済みかつ応答前の障害。読取り専用の時計ページで停止を確認する。 */
		static const char message[] = "EA MAP: IPM fault after handoff\n";
		call(Console, (uintptr_t)message, sizeof(message) - 1);
		*(volatile uint64_t *)(uintptr_t)&clock_page = 0;
		finish(55);
#endif
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	}

	return resolve_mapping(context, submit, mapping, registered);
}

extern const uint8_t __ipm_end[];

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->magic != UINT64_C(0x00004d4f44554e4d) || info->version != 14 ||
	    info->size < sizeof(*info) || info->role != 4 || info->domain != 4 ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);

	if (!ipm_clock_read(&boot_clock, NULL)) finish(49);

#ifdef IPM_TEST_TEXT_WRITE
	extern volatile uint8_t __ipm_text[];
	static const char message[] = "IPM: checking executable page protection\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
	__ipm_text[0] = 0;
	finish(8);
#elif defined(IPM_TEST_DATA_EXECUTE)
	extern uint8_t __ipm_private[];
	static const char message[] = "IPM: checking private page protection\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
	((void (*)(void))(uintptr_t)__ipm_private)();
	finish(8);
#endif

#ifdef IPM_TEST_CODE_RULE
	if (!test_code_rule()) finish(50);
#endif

	if (info->module_start != 0 || info->module_size != 0) {
		if (!info->module_size || info->module_start < (uintptr_t)__ipm_end ||
		    (info->module_start & 4095) != 0 ||
		    info->module_start > info->memory_size ||
		    info->module_size > info->memory_size - info->module_start)
			finish(47);
	}

#ifndef IPM_MEMORY_ALLOCATE
	for (size_t i = 0; i < sizeof(window); i++) window[i] = 0;
#endif
	ipm_eap1_status_session_t session;

	serve(info, window, sizeof(window), &session, &session, issue_mapping, close_mapping, observe_mapping);
	finish(0);
}
