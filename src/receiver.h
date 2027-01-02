/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_RECEIVER_H
#define IPM_RECEIVER_H

#include "abi/frame.h"
#include "block.h"
#include "boot_link.h"
#include "ea01_gate.h"
#ifdef IPM_TEST_PAIR
#include "../tests/boot_pair_fixture.h"
#endif
#ifdef IPM_TEST_SEAL
#include "../tests/boot_seal_fixture.h"
#endif
#include "boot_policy.h"
#ifdef IPM_LOGICAL_REPAIR
#include "boot_query.h"
#endif
#include "clock_page.h"
#include "ea01.h"
#include "ea01_ref.h"
#include "ea01_stream.h"
#include "memory.h"
#include "frame_access.h"
#include "memory_claim.h"
#include "eap1_status.h"
#include "ipm_endian.h"
#include "platform.h"
#ifdef IPM_PRIVATE_APPLICATION
#include "private_endpoint.h"
#endif
#include "status_stream.h"
#ifdef IPM_TEST_QUERY_BUSY
#include "../tests/guest_timing.h"
#endif
#ifdef IPM_TEST_STAGED_REPAIR
#include "../tests/staged_repair_fixture.h"
#endif

#if defined(IPM_LOGICAL_REPAIR) && defined(IPM_SYSTEM_QUERY)
#ifdef IPM_TEST_REPAIR_STOP
static bool first_stop = true;

static void log_accepted_stop(const uint8_t *bytes, size_t length) {
	static const char digits[] = "0123456789abcdef";
	char line[32 + 2 * StatusFrameLimit] = "IPM: accepted stop ";
	size_t end = sizeof("IPM: accepted stop ") - 1;
	for (size_t i = 0; i < length; i++) {
		line[end++] = digits[bytes[i] >> 4];
		line[end++] = digits[bytes[i] & 15];
	}
	line[end++] = '\n';
	call(Console, (uintptr_t)line, end);
}
#endif

#ifdef IPM_TEST_PRIOR_STOP
static void reject_prior_stop(const uint8_t *bytes, size_t length) {
	static const uint8_t prior[] = {
#include "prior_stop.inc"
	};
	/* 起動番号以外の停止条件が同じことを確認してから、前回の原本をそのまま渡す。 */
	ipm_cbor_reader_t old = {.buf = prior, .len = sizeof(prior)};
	ipm_cbor_reader_t current = {.buf = bytes, .len = length};
	const size_t prefix = 2 + sizeof("ipm.stop.v4") - 1;
	if (length < prefix || sizeof(prior) < prefix || memcmp(prior, bytes, prefix)) finish(59);
	old.offset = current.offset = prefix;
	uint64_t previous, now;
	if (ipm_cbor_read_uint(&old, &previous) != IpmCborOk ||
	    ipm_cbor_read_uint(&current, &now) != IpmCborOk || previous == now ||
	    old.len - old.offset != current.len - current.offset ||
	    memcmp(prior + old.offset, bytes + current.offset, old.len - old.offset)) finish(59);

	memcpy(page, prior, sizeof(prior));
	if (call(LogicalStop, sizeof(prior), 0) != InvalidArgument) finish(59);
}
#endif

/* IPM の制御ページを使い、返却待ちの EA01 応答には触れない。 */
static bool record_logical_stop(const uint8_t *bytes, size_t length, uint8_t digest[32]) {
	if (!length || length > StatusFrameLimit) return false;
#ifdef IPM_TEST_PRIOR_STOP
	if (first_stop) reject_prior_stop(bytes, length);
#endif
	memcpy(page, bytes, length);
	if (call(LogicalStop, length, 0) != 32) return false;
	memcpy(digest, page, 32);
#ifdef IPM_TEST_PRIOR_STOP
	if (first_stop) {
		reject_prior_stop(bytes, length);
		static const char rejected[] = "IPM: prior boot stop rejected before and after registration\n";
		call(Console, (uintptr_t)rejected, sizeof(rejected) - 1);
	}
#endif
#ifdef IPM_TEST_REPAIR_STOP
	if (first_stop) log_accepted_stop(bytes, length);
	first_stop = false;
#endif
	return true;
}

/* 公開と照会は論理操作専用の通番を共有する。応答を確認できなければ候補を保持する。 */
static bool logical_reply(ipm_eap1_status_session_t *session, uint64_t received, ipm_eap1_status_reply_t *reply) {
	if (received <= StatusFrameLimit &&
	    ipm_eap1_status_accept(session, session->peer, page, received, reply) == IpmEap1StatusOk)
		return true;
	ipm_eap1_status_cancel(session);
	return false;
}

static bool read_logical_status(ipm_eap1_status_session_t *session, ipm_eap1_status_reply_t *reply) {
	size_t size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk) return false;
	return logical_reply(session, call(LogicalStatus, size, 0), reply) && reply->status == IpmEap1Ok;
}

static bool logical_status(ipm_effect_store_t *store, ipm_eap1_status_session_t *session,
			   const ipm_logical_stop_t *stop) {
	ipm_eap1_status_reply_t reply;
	return read_logical_status(session, &reply) && ipm_boot_confirm_stop(store, session, stop);
}

/* 遮断の応答が消失しても公開の確定と閉鎖を独立に確認する。 */
static inline bool finish_logical_withdraw(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
					   ipm_eap1_status_session_t *session, uint64_t received) {
	ipm_eap1_status_reply_t reply;
	if (logical_reply(session, received, &reply) && reply.status != IpmEap1Ok && reply.status != IpmEap1Unknown)
		return false;
	return read_logical_status(session, &reply) && reply.publication_confirmed &&
	       ipm_boot_retire_resume(store, candidate, session);
}

/* 応答喪失時には同じ候補を再送せず、公開済みの原本を確認する。 */
static inline bool finish_logical_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
					 ipm_eap1_status_session_t *session, uint64_t received,
					 ipm_logical_issue_t *reservation) {
	ipm_eap1_status_reply_t reply;
	if (!logical_reply(session, received, &reply) || reply.status == IpmEap1Unknown) {
		if (!read_logical_status(session, &reply)) return false;
	}
	if (!reply.publication_confirmed) return false;
	if (reservation) return ipm_boot_issue_resume(store, candidate, session, reservation);
	return ipm_boot_adopt_resume(store, candidate, session);
}

static bool logical_descriptor(uint64_t operation, const ipm_resume_candidate_t *candidate, uint8_t digests[64]) {
	const size_t length = candidate->projection_size;
	if (!length || length > StatusFrameLimit) return false;
	memcpy(page, candidate->projection, length);
	const size_t size = ipm_boot_resume_state(candidate, page + length, sizeof(page) - length);
	if (!size || call(operation, length, size) != 64) return false;
	memcpy(digests, page, 64);
	return true;
}

static bool seal_logical_resume(const ipm_resume_candidate_t *candidate, uint8_t digests[64]) {
	return logical_descriptor(SealLogicalResume, candidate, digests);
}

static bool verify_logical_resume(const ipm_resume_candidate_t *candidate, uint8_t digests[64]) {
	return logical_descriptor(VerifyLogicalResume, candidate, digests);
}
#endif

#ifdef IPM_REPAIR_ARGUMENTS
static const uint8_t pinned_arguments[] = {
#include "repair_arguments.inc"
};
#endif

#ifdef IPM_TEST_LOGICAL_PUBLICATION
#include "../tests/logical_publication_fixture.h"
#endif

#ifdef IPM_TEST_REPAIR_STOP
static void test_logical_stop(ipm_effect_store_t *store, ipm_logical_repair_t *contract,
			      ipm_eap1_status_session_t *logical, bool pending_observed, bool stop_recorded) {
	ipm_logical_stop_t stop;
	if (!pending_observed || !stop_recorded || !ipm_boot_read_stop(store, &stop) ||
	    logical->observed.published || logical->observed.generation != stop.version ||
	    stop.stop_revision != 1 || stop.query_ack != 3 || stop.effect_ack != 23 ||
	    stop.query_boundary.cutoff != 4 || stop.effect_boundary.cutoff != 12 ||
	    stop.boot_epoch != logical->boot_epoch ||
	    stop.version != store->version || ipm_boot_query_current(store, stop.version))
		finish(55);
	uint8_t first[32], again[32];
	if (!ipm_boot_measure_stop(store, &stop, first) ||
	    !ipm_boot_measure_stop(store, &stop, again) || memcmp(first, again, sizeof(first)))
		finish(56);

	/* 停止証拠を両行に付けても、修復前の再開表は受理されない。 */
	ipm_logical_stop_t premature = stop;
	premature.repair_epoch = 7;
	const size_t size = ipm_boot_resume_projection(contract, &premature, first, page, StatusFrameLimit);
	if (!size || call(CheckLogicalResume, size, 0) != InvalidArgument) finish(56);

	ipm_resume_candidate_t pending = {
		.stop = premature, .old_epoch = 7, .new_epoch = 8,
		.issued = store->issued, .retired = store->retired,
		.state = store->current};
	memcpy(pending.stop_digest, first, sizeof(first));
	const size_t length = ipm_boot_resume_state(&pending, page + size, sizeof(page) - size);
	if (!length || call(SealLogicalResume, size, length) != InvalidArgument ||
	    call(VerifyLogicalResume, size, length) != InvalidArgument) finish(56);

	ipm_boot_quarantine(store);
	if (ipm_boot_measure_stop(store, &stop, again) ||
	    !ipm_boot_read_stop(store, &stop) || stop.stop_revision != 2 ||
	    !ipm_boot_measure_stop(store, &stop, again) || !memcmp(first, again, sizeof(first)) ||
	    !logical_status(store, logical, &stop) || logical->observed.published)
		finish(57);
	/* 照会専用の通信先では、形式の正しい公開要求も拒否する。 */
	const ipm_eap1_descriptor_t descriptor = {
		.candidate = {BootResumeState, 8}, .projection = {BootResumeProjection, 8}
	};
	size_t request_size;
	if (ipm_eap1_publish_begin(logical, stop.version, &descriptor, NULL, page, sizeof(page),
				   &request_size) != IpmEap1StatusOk) finish(58);
	const uint64_t response_size = call(LogicalStatus, request_size, 0);
	ipm_eap1_status_reply_t denied;
	if (response_size > StatusFrameLimit ||
	    ipm_eap1_status_accept(logical, logical->peer, page, response_size, &denied) != IpmEap1StatusOk ||
	    denied.status != IpmEap1Denied || logical->publication_unknown) finish(58);
	if (ipm_boot_resume_closed(logical, &stop) || !logical_status(store, logical, &stop) ||
	    logical->observed.published) finish(58);

#ifdef IPM_TEST_LOGICAL_PUBLICATION
	test_logical_publication(store, contract, logical, &stop);
#endif
	static const char verified[] = "IPM: logical scopes stopped and retired independently; new stop digest verified\n";
	call(Console, (uintptr_t)verified, sizeof(verified) - 1);
}
#endif

#ifdef IPM_LOGICAL_NOTICE
#include "logical_notice.h"
#ifdef IPM_TEST_REMOTE_REPAIR
#include "../tests/logical_publication_fixture.h"
#endif
#endif

#ifdef IPM_RECOVERY
#include "recovery.h"

static const ipm_memory_permit_t permit;
static const ipm_memory_permit_t successor;
static ipm_memory_stop_t stopped_mapping;
static ipm_memory_mapping_t recovery_mapping;
static uint8_t recovery_arguments[MailboxLimit];
static size_t recovery_length;
static uint8_t retired_plan[128];
static size_t retired_length;
static ipm_ea01_ref_t recovery_authority;
static uint64_t recovery_epoch;
static bool recovery_subscribed;
static bool recovery_check_due;
static bool recovery_pending;
static bool recovery_notified;

static void notify_recovery(void) {
	if (!recovery_subscribed || !recovery_pending || recovery_notified) return;
	recovery_frame(mailbox, RecoveryNotice, recovery_epoch);
	recovery_notified = call(Send, RecoveryPort, RecoverySize) == 0;
}

/* 通常の申請元が終了しても、復旧側の終了を確認するまでポートを監視する。 */
static void close_subscription(void) {
	if (!recovery_subscribed || recovery_pending || recovery_notified) return;
	memcpy(mailbox, subscription_closed, sizeof(subscription_closed));
	if (call(Send, RecoveryPort, sizeof(subscription_closed)) != 0) finish(46);
	recovery_subscribed = false;
}

/* 通知時と受領時の両方で、停止した割り当ての対象と世代を mBoot に照会する。 */
static bool read_recovery_stop(ipm_memory_policy_t *policy, ipm_memory_stop_t *stop) {
	const ipm_ea01_ref_t target = recovery_mapping.region;
	if (!valid_ref(target)) return false;

	/* 旧アクセス停止後、実体を保証できない場合だけ mBoot は世代0を返す。 */
	const uint64_t epoch = call(RecoveryCheck, target.id, target.generation);
	if (!epoch) {
		ipm_memory_observe_backings(policy, NULL, 0);
		return false;
	}
	if (epoch != successor.epoch) return false;

	/* 制御ページは次の通信で再利用する。通知した時点の停止記録を保持する。 */
	*stop = (ipm_memory_stop_t){.control = permit.reservation, .epoch = permit.epoch};
	memcpy(stop->digest, page, sizeof(stop->digest));
	return true;
}

/* 引き渡し結果が確定した後にだけ、障害で閉じた表を復旧候補にする。 */
static void check_mapping_recovery(ipm_memory_policy_t *policy) {
	recovery_check_due = false;
	if (recovery_notified && policy->permit == &successor) {
		/* 再遮断後は引き渡しが成功扱いでも解除できない。元の停止証拠は保持する。 */
		ipm_mapping_closing(policy);
		ipm_memory_stop_t current;
		read_recovery_stop(policy, &current);
		return;
	}

	const ipm_mapping_release_t *release = policy->release;
	if (recovery_notified || recovery_pending || !release || release->released ||
	    (release->phase != IpmMappingUnused && release->phase != IpmMappingLive)) return;

	/* 復旧の判断中は旧参照での解除を受け付けない。 */
	policy->release = NULL;
	recovery_pending = read_recovery_stop(policy, &stopped_mapping);
}

#ifdef IPM_TEST_DIRTY_WINDOW
static void test_window_write(uint8_t value);
#endif

static void receive_recovery(uint64_t size, ipm_memory_policy_t *policy,
			     ipm_mapping_release_t *release, bool active) {
	if (recovery_message(RecoveryDomain, size, subscribe, sizeof(subscribe))) {
		recovery_subscribed = true;
		if (!active) close_subscription();
		notify_recovery();
		return;
	}

	if (!recovery_notified || !recovery_pending) return;
	const uint64_t epoch = recovery_identifier(RecoveryDomain, size, RecoveryRequest);
	if (!epoch) return;

	/* 旧起動の申請は現在の通知も通常権限も消費しない。 */
	if (epoch != recovery_epoch) {
		recovery_frame(mailbox, RecoveryStale, epoch);
		call(Send, RecoveryPort, RecoverySize);
		return;
	}

	recovery_pending = false;
	recovery_frame(mailbox, RecoveryReceived, epoch);
	if (call(Send, RecoveryPort, RecoverySize) != 0) return;
	ipm_memory_stop_t current;
	if (policy->quarantined || !policy->plan_size || !read_recovery_stop(policy, &current)) return;

#ifdef IPM_TEST_CHANGED_STOP
	/* 通知後に同じ世代の停止根拠だけが変わった場合を再現する。 */
	current.digest[sizeof(current.digest) - 1] ^= 1;
#endif
	if (memcmp(current.digest, stopped_mapping.digest, sizeof(current.digest))) {
		static const char changed[] = "EA recovery: stop record changed; mapping remains blocked\n";
		call(Console, (uintptr_t)changed, sizeof(changed) - 1);
		return;
	}

#ifdef IPM_TEST_RETIRED_SPACE
	/* 再認可の直前に、退役した空間の破棄または旧版への巻き戻しを試す。 */
	ipm_memory_object_t *space = &policy->objects[2];
	if (space->type != IpmAddressSpace || space->state != IpmActive ||
	    space->ref.id != recovery_mapping.space.id ||
	    space->ref.generation != recovery_mapping.space.generation) finish(112);
	space->state = IpmRetiring;
	if (!ipm_memory_certify(policy)) finish(113);
#ifdef IPM_TEST_DESTROY_SPACE
	space->state = IpmDestroyed;
	static const char retired[] = "EA recovery: retired space destruction requested before review\n";
#else
	space->state = IpmActive;
	static const char retired[] = "EA recovery: retired space reloaded before review\n";
#endif
	call(Console, (uintptr_t)retired, sizeof(retired) - 1);
#endif

#ifdef IPM_TEST_DIRTY_WINDOW
	test_window_write(1);
	static const char dirty[] = "EA recovery: fixed window changed before review\n";
	call(Console, (uintptr_t)dirty, sizeof(dirty) - 1);
#endif

	/* 再申請の認証と資源を再利用する権限は別々に検査する。 */
	if (ipm_memory_reauthorize(policy, &recovery_mapping, recovery_authority)) {
		retired_length = policy->plan_size;
		memcpy(retired_plan, policy->plan, retired_length);
		policy->plan_size = 0;
		/* 旧表を閉じたまま、障害対象だけを単一の新規計画として再検査する。 */
		policy->batch = NULL;
		policy->permit = &successor;

		/* 停止を確認した旧表を再利用せず、再発行する一件だけに新しい参照を与える。 */
		*release = (ipm_mapping_release_t){
			.mapping = wire_ref((ipm_ea01_ref_t){21, successor.epoch}, release->mapping.generation),
			.receiver = release->receiver, .scope = release->scope,
			.control = release->control, .observe = release->observe};
		policy->release = release;
		static const char pending[] = "EA recovery: new plan required; mapping remains blocked\n";
		call(Console, (uintptr_t)pending, sizeof(pending) - 1);
		return;
	}

#ifdef IPM_TEST_DIRTY_WINDOW
	/* 内容だけを戻しても失われた初期化の証明は戻らない。 */
	test_window_write(0);
	if (!policy->quarantined || ipm_memory_reauthorize(policy, &recovery_mapping, recovery_authority))
		finish(115);
#endif

	static const char message[] = "EA recovery: request verified; access denied; mapping remains blocked\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
#endif

#ifdef IPM_SYSTEM_QUERY
#include "system_query.h"
#ifdef IPM_TEST_EFFECT_PENDING
#include "../tests/system_effect_stop.h"
#endif

#ifdef IPM_LOGICAL_REPAIR
static uint64_t logical_global_epoch(const void *context) {
	const struct system_queries *queries = context;
	const ipm_memory_permit_t *active = queries->policy->permit;
	if (!active || !active->gates || !active->count) return 0;
	const ipm_memory_gate_t global = active->gates[0];
	if (global.kind || !same_ref(global.ref, (ipm_ea01_ref_t){11, 1})) return 0;
	return active->epoch;
}
#endif
#endif

#ifdef IPM_TEST_QUERY
#include "../tests/query_fixture.h"
#ifdef IPM_TEST_NETWORK
#include "../tests/network_fixture.h"
#include "../tests/network_receive_fixture.h"
#endif
#ifdef IPM_TEST_IPC
#include "../tests/ipc_fixture.h"
#endif
#endif

static const volatile ipm_clock_page_t clock_page __attribute__((section(".ea_clock"), used)) = {
	.version = IpmClockRequest};
static ipm_clock_t boot_clock = {.page = &clock_page};

#ifdef IPM_TEST_DELEGATE
#include "../tests/boot_delegation_fixture.h"
#endif

enum { WindowSize = 3 * 4096 };
_Static_assert(StatusFrameLimit == IpmMemoryPublicationCapacity, "memory publication capacity");
#ifdef IPM_TEST_PARENT_CUTOFF
static ipm_memory_policy_t *cutoff_policy;
#endif
#if defined(IPM_MEMORY_TRANSFER) || defined(IPM_TEST_SHARE_MAP) || defined(IPM_TEST_SECOND_USE) || defined(IPM_TEST_SHORTEN) || (defined(IPM_TEST_PARENT_CUTOFF) && IPM_MAPPING_LIMIT == 1)
enum { MappingUses = 2 };
#else
enum { MappingUses = IPM_MAPPING_LIMIT };
#endif

#if IPM_MAPPING_LIMIT > 1
static ipm_memory_batch_t mappings = {.limit = IPM_MAPPING_LIMIT};
#endif

static const ipm_memory_gate_t gates[] = {
	{{11, 1}, 0}, {{12, 1}, 1}, {{13, 1}, 2}, {{14, 1}, 2},
	{{15, 1}, 3}, {{16, 1}, 4}, {{17, 1}, 5}, {{18, 1}, 6}};
#if defined(IPM_TEST_TIMED_PARENT) || defined(IPM_TEST_TIMED_CHILD) || defined(IPM_TEST_TIMED_PLAN)
static const ipm_eap1_deadline_t test_deadline = {.clock_epoch = 1, .expires_at = UINT64_MAX};
#endif

static const ipm_memory_permit_t permit = {
#ifdef IPM_TEST_TIMED_PLAN
	.deadline = &test_deadline,
#endif
	.operation = {7, 1}, .step = 1, .epoch = 1, .reservation = {9, 1},
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

#ifdef IPM_RECOVERY
static const ipm_memory_permit_t successor = {
	.operation = {7, 2}, .step = 1, .epoch = 2, .reservation = {9, 2}, .stop = &stopped_mapping,
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

static ipm_ea01_result_t submit_mapping(void *context, const ipm_ea01_submit_t *request) {
	const ipm_memory_policy_t *policy = context;
	/* 解除は新世代の割り当てと停止資格を照合する。再発行は元の要求に限定する。 */
	if (policy->permit == &successor && !ipm_memory_is_unmap(request) &&
	    (!retired_length || !same_ref(request->authority, recovery_authority) ||
	     !same_ref(request->principal, recovery_mapping.principal) ||
	     request->arguments.len != recovery_length ||
	     memcmp(request->arguments.data, recovery_arguments, recovery_length)))
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};

	return ipm_memory_issue(context, request);
}
#endif

static bool exchange_control(ipm_eap1_status_session_t *session, size_t size,
			     ipm_eap1_status_reply_t *reply) {
	const uint64_t received = call(Control, size, 0);
	if (received <= StatusFrameLimit &&
	    ipm_eap1_status_accept(session, session->peer, page, (size_t)received,
				   reply) == IpmEap1StatusOk)
		return true;

	ipm_eap1_status_cancel(session);
	return false;
}

static ipm_eap1_status_reply_t receive_control(ipm_eap1_status_session_t *session, size_t size) {
	ipm_eap1_status_reply_t reply;
	if (!exchange_control(session, size, &reply) || reply.status != IpmEap1Ok) finish(17);
	return reply;
}

/* One bounded burst per mailbox wakeup. Other ports and disconnects must
 * regain service even if the producer stops or continues writing forever. */
static void serve_stream(ipm_ea01_scope_t *scope, ipm_ea01_source_t source,
			 ipm_stream_t stream, const uint8_t *notice, uint64_t *last) {
	const unsigned count = notice[4];
	const uint64_t first = ipm_read_le64(notice + 8);
	if (notice[5] || notice[6] || notice[7] || !count || count > IpmStreamBurst ||
	    first <= *last || first > UINT64_MAX - (count - 1))
		return;

	*last = first + (count - 1);
	ipm_status_template_t status = {0};

	/* Both vCPUs must exit before mBoot can resume a preempted peer.
	 * Share the wait limit across all tickets, including repeated stalls. */
	enum { Slices = 4, WaitSlice = 65536 / Slices };
	unsigned budget = WaitSlice;
	unsigned retries = Slices - 1;

	for (unsigned i = 0; i < count; i++) {
		const uint64_t ticket = first + i;
		uint8_t request[IpmStreamBytes], reply[IpmEa01ReplyCapacity];
		if (status_is_current(&status, source) &&
		    ipm_stream_expect(stream, ticket, status.request, status.size, &budget)) {
			if (!ipm_stream_repeat(stream, ticket, status.reply, status.length)) return;
			continue;
		}

		const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
		while (retries && !ipm_stream_wait(slot, ticket, &budget)) {
			if (call(Yield, 0, 0) != 0) return;
			budget = WaitSlice;
			retries--;
		}

		const size_t size = ipm_stream_read(stream, ticket, request, &budget);
		if (size < IpmFrameHeaderSize || ipm_read_le64(request + 16) != ticket ||
		    ipm_read_le16(request + 8) != IpmEa01ControlStatus)
			return;
		const size_t length = ipm_ea01_receive(scope, source, request, size, reply,
						       sizeof(reply));
		if (!ipm_stream_publish(stream, ticket, reply, length)) return;
		if (i + 1 < count)
			remember_status(&status, scope, source, request, size, reply, length);
	}
}

#ifdef IPM_TEST_SHORTEN
/* 停止要求の認証と対象照合を通した上で、残り一回を期限付きに制限する。 */
static bool shorten_parent(void *context, ipm_ea01_ref_t target) {
	const ipm_eap1_deadline_t keep = {boot_clock.epoch, 0, UINT64_MAX};
	return ipm_memory_shorten(context, target, keep);
}
#endif

#if IPM_MAPPING_LIMIT > 1
static bool release_mapping_row(void *context, size_t index, uint64_t epoch) {
	const ipm_eap1_status_session_t *session = context;
	if (call3(ReleaseMapping, index, session->boot_epoch, epoch) != 0) return false;
#ifdef IPM_TEST_UNMAP_LOSS
	/* mBoot が復元を確認した直後に応答を失う。 */
	static const char lost[] = "EA unmap: release confirmation lost after restore\n";
	call(Console, (uintptr_t)lost, sizeof(lost) - 1);
	return false;
#else
	return true;
#endif
}
#endif

/* 停止応答を失ったまま次の要求や受信待ちへ進まない。再試行でも不明なら監視を終了する。 */
static void require_memory_stop(ipm_memory_policy_t *policy) {
	if (policy->quarantined && !policy->gate_closed && !ipm_memory_confirm_quarantine(policy))
		finish(91);
}

/* The measured boot registry owns the scope, parent grant and stop record.
 * Only the protected receiver can modify them during this boot. */
#ifdef IPM_TEST_TRANSFER
static unsigned clear_attempts;
#endif
#ifdef IPM_MEMORY_TRANSFER
static bool clear_mapping(void *context, ipm_ea01_ref_t region);
#endif

#ifndef IPM_MEMORY_ALLOCATE
/* 解除用の記録は応答回収後も保持する。参照を返すのは公開が確定した初回だけ。 */
static ipm_ea01_ref_t created_mapping(void *context, const ipm_ea01_submit_t *submit,
				     ipm_ea01_source_t source) {
	const ipm_memory_policy_t *policy = context;
	const ipm_mapping_release_t *release = policy->release;
	const ipm_ea01_ref_t hidden = {0};
	if (!release || !release->receiver || !release->control || release->control->closed ||
	    release->phase != IpmMappingLive || release->released || !ipm_memory_is_map(submit) ||
	    policy->gate_closed || policy->quarantined || !policy->plan_size || !ipm_current_backings(policy))
		return hidden;

	ipm_ea01_scope_t *scope = release->receiver;
	ipm_ea01_ref_t ref = local_ref(release->mapping, scope->config.reference_epoch);
	if (!policy->permit || ref.generation != policy->permit->epoch || !ref.id) return hidden;

	/* ページの位置とは独立に、公開順で解除対象を識別する。 */
	const ipm_memory_mapping_t *issued = &release->single;
	const ipm_memory_batch_t *batch = policy->batch;
	if (batch) {
		if (batch->closed || !batch->count || batch->count > batch->limit ||
		    batch->limit > IpmMemoryMaxMappings) return hidden;
		const size_t index = batch->count - 1;
		const ipm_memory_row_t *row = &batch->rows[index];
		if (ref.id > UINT64_MAX - index || !row->length || row->length != submit->arguments.len ||
		    memcmp(row->arguments, submit->arguments.data, row->length)) return hidden;
		issued = &row->mapping;
		ref.id += index;
	}

	if (!same_ref(source.principal, issued->principal) ||
	    !same_ref(source.reply_endpoint, scope->config.recipient) ||
	    !same_ref(submit->scope, release->scope) || !same_ref(submit->principal, source.principal)) return hidden;

	ipm_ea01_end_handoff(scope);
	if (!ipm_ea01_begin_handoff(scope)) return hidden;
	return ref;
}
#endif

#ifdef IPM_PROCESS_CREATE
#include "process.h"
#endif

#ifdef IPM_MEMORY_ALLOCATE
/* 全量の消去を確認した予約と、確定した所有記録が一致する場合だけ参照を返す。 */
static ipm_ea01_ref_t created_region(void *context, const ipm_ea01_submit_t *submit,
				    ipm_ea01_source_t source) {
	ipm_memory_policy_t *policy = context;
	const ipm_creation_t *creation = policy->creation;
	const ipm_frame_slot_t *slot = policy->allocation;
	const ipm_ea01_ref_t hidden = {0};
	if (!creation || !creation->scope || !slot || slot->closing || slot->owner != policy ||
	    slot->mode != IpmFixedRegion || slot->window != creation->window || !slot->ticket.sequence ||
	    policy->quarantined || !policy->count || policy->count != creation->capacity ||
	    policy->registered_count != policy->count || !ipm_current_backings(policy)) return hidden;

	ipm_ea01_scope_t *scope = creation->scope;
	const ipm_memory_object_t *region = &policy->objects[policy->count - 1];
	if (scope->config.controls.records->closed || !same_ref(source.principal, submit->principal) ||
	    !same_ref(source.reply_endpoint, scope->config.recipient) ||
	    region->type != IpmMemoryRegion || region->state != IpmActive || !region->value.region.initialized ||
	    !same_ref(region->ref, slot->ticket.domain) || region->version != slot->ticket.epoch ||
	    !same_ref(region->value.region.reader, source.principal) || !same_ref(slot->reader, source.principal))
		return hidden;

	ipm_ea01_end_handoff(scope);
	return ipm_ea01_begin_handoff(scope) ? region->ref : hidden;
}

static bool initialize_window(void *context, ipm_resource_ref_t resource) {
	const ipm_eap1_status_session_t *session = context;
	return call3(AllocateWindow, session->boot_epoch, resource.id, resource.generation) == 0;
}
#endif

static ipm_memory_capability_t serve(
	const struct boot_prefix *info, const volatile void *window, size_t window_size,
	ipm_eap1_status_session_t *session, void *context,
	ipm_ea01_result_t (*issue_mapping)(void *, const ipm_ea01_submit_t *,
					  const ipm_memory_mapping_t *, ipm_cbor_span_t),
	bool (*close_mapping)(void *, ipm_ea01_ref_t),
	ipm_ea01_control_phase_t (*observe_mapping)(void *, ipm_ea01_ref_t)) {
	/* 受信者に与える割り当て権限と、提供元の移転権限を分離する。 */
#ifdef IPM_MEMORY_ALLOCATE
	enum { WindowOwner = 1, WindowRights = IpmMemoryCreate,
	       ParentRights = WindowRights | IpmMemoryDelegate };
#elif defined(IPM_TEST_MEMORY_SHARE)
	enum { WindowOwner = 1, WindowRights = IpmMemoryRead | IpmMemoryTransfer | IpmMemoryDelegate,
	       ParentRights = WindowRights };
#elif defined(IPM_TEST_SHARE_MAP)
	enum { WindowOwner = 4, WindowRights = IpmMemoryRead | IpmMemoryMap,
	       ParentRights = WindowRights | IpmMemoryDelegate | IpmMemoryTransfer };
#elif defined(IPM_MEMORY_TRANSFER)
	enum { WindowOwner = 1, WindowRights = IpmMemoryRead | IpmMemoryMap | IpmMemoryTransfer,
	       ParentRights = WindowRights | IpmMemoryDelegate };
#elif defined(IPM_TEST_UNMAP_RIGHTS)
	enum { WindowOwner = 1, WindowRights = IpmMemoryRead | IpmMemoryMap | IpmMemoryUnlink,
	       ParentRights = WindowRights | IpmMemoryDelegate };
#else
	enum { WindowOwner = 1, WindowRights = IpmMemoryRead | IpmMemoryMap,
	       ParentRights = WindowRights | IpmMemoryDelegate };
#endif
	static const ipm_memory_object_t registered[] = {
		{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
#ifdef IPM_MEMORY_ALLOCATE
		{{2, 1}, 1, IpmMemoryRoot, IpmActive,
		 {.root = {{WindowOwner, 1}, {{1, 1}, 0, WindowSize}}}},
#else
		{{2, 1}, 1, IpmMemoryRegion, IpmActive,
		 {.region = {{{1, 1}, 0, WindowSize}, {WindowOwner, 1}, true}}},
#endif
		{{3, 1}, 1, IpmAddressSpace, IpmActive, {.space = {{1, 1}, 0x32000, WindowSize}}},
		{.ref = {4, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{8, 1}, 1, IpmCapability, IpmActive,
		 {.capability = {.holder = {1, 1}, .target = {2, 1}, .parent = {10, 1},
				 .range = {{1, 1}, 0, WindowSize}, .rights = WindowRights,
#ifdef IPM_TEST_TIMED_CHILD
				 .deadline = &test_deadline,
#endif
				 .mask = UINT64_MAX}}},
		{{10, 1}, 2, IpmCapability, IpmActive,
		 {.capability = {.holder = {4, 1}, .target = {2, 1}, .range = {{1, 1}, 0, WindowSize},
				 .rights = ParentRights,
#ifdef IPM_TEST_TIMED_PARENT
				 .deadline = &test_deadline,
#endif
				 .mask = UINT64_MAX, .limited = true, .remaining = MappingUses}}},
#ifdef IPM_MEMORY_ALLOCATE
		{{13, 1}, 1, IpmMemoryRegion, IpmActive,
		 {.region = {{{1, 1}, 0, WindowSize}, {WindowOwner, 1}, true}}},
#endif
	};
	const ipm_memory_backing_t backings[] = {
		{{1, 1}, (uintptr_t)window, WindowSize},
#ifdef IPM_TEST_ALIAS_OFFSET
		/* 同じ領域の一部を別の世代で登録する。割り当てや権限は追加しない。 */
		{{2, 7}, (uintptr_t)window + IPM_TEST_ALIAS_OFFSET, 4096},
#endif
	};
	ipm_memory_object_t objects[sizeof(registered) / sizeof(registered[0])];
	memcpy(objects, registered, sizeof(objects));

	ipm_memory_registration_t registration = {0};
	ipm_memory_policy_t policy = {
		.registration = &registration,
		.registered = registered, .registered_count = sizeof(registered) / sizeof(registered[0]),
		.backings = backings, .backing_count = sizeof(backings) / sizeof(backings[0]),
		.objects = objects, .count = sizeof(objects) / sizeof(objects[0]),
		.permit = &permit, .publish = issue_mapping, .close = close_mapping, .context = context};
#ifdef IPM_TEST_PARENT_CUTOFF
	cutoff_policy = &policy;
#endif
#if IPM_MAPPING_LIMIT > 1
	policy.batch = &mappings;
#endif
	ipm_ea01_record_t records[IPM_MAPPING_LIMIT];
	uint8_t requests[IPM_MAPPING_LIMIT * MailboxLimit];
	ipm_ea01_control_record_t control = {
		.target = {10, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	ipm_ea01_scope_t scope;
	ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {1, 1},
		.records = records, .count = IPM_MAPPING_LIMIT, .envelopes = requests,
		.envelope_capacity = sizeof(requests),
#ifdef IPM_RECOVERY
		.issue = submit_mapping,
#else
		.issue = ipm_memory_issue,
#endif
		.context = &policy,
		.controls = {&control, 1, ipm_memory_revoke, observe_mapping, &policy}};
#ifdef IPM_TEST_SHORTEN
	config.controls.close = shorten_parent;
#endif
	ipm_frame_table_t frames = {0};
	struct desktop_memory desktop;
	if ((uintptr_t)window != registered[2].value.space.gpa) finish(2);
#ifdef IPM_MEMORY_ALLOCATE
	ipm_creation_t creation = {
		.scope = &scope,
		.frames = &frames, .root = registered[1].ref, .window = window, .size = window_size,
		.capacity = policy.count, .initialize = initialize_window};
	policy.creation = &creation;
	policy.count--;
	policy.registered_count--;
#else
	if (!ipm_frame_bind(&frames, &policy, &objects[1], window, window_size)) finish(2);
#endif
	if (!ipm_memory_certify(&policy)) finish(2);
	policy.fallback = control.target;
#ifdef IPM_MEMORY_TRANSFER
	ipm_ownership_t ownership = {.frames = &frames, .recipient = registered[3].ref, .clear = clear_mapping};
	policy.ownership = &ownership;
#endif
#ifdef IPM_TEST_MEMORY_SHARE
	ipm_share_slot_t share = {
		.scope = config.scope,
		.grant = {.sender = registered[0].ref, .recipient = registered[3].ref,
			  .region = registered[1].ref, .version = registered[1].version,
			  .extent = registered[1].value.region.claim, .rights = IpmMemoryRead}};
	policy.share = &share;
#elif defined(IPM_TEST_SHARE_MAP)
	ipm_share_slot_t share = {
		.scope = {19, 1}, .recipient_scope = config.scope,
		.grant = {.sender = registered[3].ref, .recipient = registered[0].ref,
			  .region = registered[1].ref, .version = registered[1].version,
			  .extent = registered[1].value.region.claim, .rights = IpmMemoryRead}};
	policy.share = &share;
#endif
	ipm_boot_rules_t rules;
#if defined(IPM_TEST_SEAL) || defined(IPM_TEST_PAIR) || defined(IPM_EXTERNAL_OBJECTS)
	if (!info || !info->module_size) finish(47);
#endif
	if (info && info->module_size) {
		ipm_boot_profile_t profile = {0};
#ifdef IPM_EXTERNAL_OBJECTS
		static const ipm_boot_object_t external[] = {
#include "external_objects.inc"
		};
		profile.objects = external;
		profile.count = sizeof(external) / sizeof(external[0]);
#endif
#ifdef IPM_TEST_SEAL
		profile.operation = maintenance_operation;
#endif
		const ipm_boot_result_t result = ipm_bind_memory_modules(
			(const uint8_t *)info->module_start, info->module_size, &policy, &rules, profile);
		if (result == IpmBootDependency) finish(48);
		if (result != IpmBootOk) finish(47);
#ifdef IPM_TEST_SEAL
		if (!seal_preserved(&rules, "::ipm::Ops::edit") ||
		    !seal_preserved(&rules, maintenance_operation)) finish(47);
#endif
#ifdef IPM_TEST_PAIR
		if (!pair_preserved(&rules)) finish(47);
		static const char pair[] = "EA pair: unequal and excess rejected; equal total preserved\n";
		call(Console, (uintptr_t)pair, sizeof(pair) - 1);
#endif
	}

#ifdef IPM_TEST_IPC_GENERATION
	/* 項目の番号と値を通信開始前にも照合する。受付の作成は旧世代の解除後に限る。 */
	const ipm_service_rule_t renewal = renewal_rule(boot_clock.boot_epoch);
	if (!ipm_service_renewal_declared(policy.rules, &renewal)) finish(47);
#endif
#ifdef IPM_MEMORY_ALLOCATE
	if (!policy.rules || !rules.resource_count) finish(47);
#endif
#ifdef IPM_MEMORY_TRANSFER
	/* 起動設定の署名と規則の検証がそろうまで要求を受け付けない。 */
	if (!policy.rules || !rules.resource_count || call(TransferReady, boot_clock.boot_epoch, 0) != 1)
		finish(47);
#endif

#ifdef IPM_LOGICAL_REPAIR
	static const struct {
		ipm_cbor_span_t name;
		uint64_t targets;
	} repair =
#include "logical_repair.inc"
	;
	if (!policy.rules || !ipm_boot_register_repair(&rules, repair.name, repair.targets)) finish(47);
#ifdef IPM_TEST_STAGED_REPAIR
	test_staged_repair(&rules);
#endif
#endif

#ifdef IPM_TEST_SHARE_MAP
	/* IPM が自分の固定枠を提供する。System の通信窓からはこの要求を送れない。 */
	static const uint8_t operation[] = "::ea::core::memory_share";
	static const uint8_t args[] = {0x83, 0x82, 2, 1, 0x82, 1, 1, IpmMemoryRead};
	const ipm_ea01_submit_t offer = {
		.scope = share.scope, .serial = 1, .principal = share.grant.sender,
		.authority = control.target, .version = 1,
		.operation = {operation, sizeof(operation) - 1}, .arguments = {args, sizeof(args)}};
	const ipm_ea01_result_t accepted = ipm_memory_issue(&policy, &offer);
	if (accepted.phase != IpmEa01Completed || accepted.outcome != IpmEa01OutcomeSuccess ||
	    share.claim.count != 1 || objects[5].value.capability.remaining != 1 || policy.plan_size)
		finish(123);
	static const char offered[] = "EA share: IPM authorized System; mapping still private\n";
	call(Console, (uintptr_t)offered, sizeof(offered) - 1);
#endif

	/* 初期状態の検査がすべて終わるまで通信を開始しない。 */
	ipm_stream_t stream = {0};
	if (info && info->grant_size >= 2 * IpmStreamPage &&
	    call3(IpmStreamBind, 11, info->grant_start, IpmStreamVersion) == 0)
		stream = ipm_stream_pages(info->grant_start);

	if (ipm_eap1_status_bind(session, (ipm_eap1_peer_t){Control, 1}) != IpmEap1StatusOk)
		finish(2);

	/* 初回の状態応答も、mBoot が読取り専用ページに固定した起動番号と照合する。 */
	session->boot_epoch = boot_clock.boot_epoch;
	if (!session->boot_epoch) finish(49);
	config.reference_epoch = session->boot_epoch;
	/* 復旧の有無にかかわらず、最初の割り当ては起動番号を世代とする。 */
	ipm_mapping_release_t release = {
		.mapping = {21, session->boot_epoch}, .scope = config.scope,
		.control = &control, .observe = observe_mapping};
#if IPM_MAPPING_LIMIT > 1
	release.release_row = release_mapping_row;
#endif
	policy.release = &release;
#ifdef IPM_RECOVERY
	recovery_epoch = boot_clock.recovery_epoch;
	if (!recovery_epoch) finish(49);
#endif

#ifdef IPM_TEST_QUERY
	configure_sample(&config, session->boot_epoch);
#endif
	if (!ipm_ea01_bind(&scope, &config)) finish(2);
	scope.ordered_stop = true;
#ifdef IPM_MEMORY_ALLOCATE
	scope.created = created_region;
#else
	release.receiver = &scope;
	scope.created = created_mapping;
#endif
#ifdef IPM_PROCESS_CREATE
	struct process_root process = {0};
	if (!bind_process(&process, &policy, session->boot_epoch)) finish(47);
#endif

#ifdef IPM_SYSTEM_QUERY
	struct system_queries queries = {0};
	if (!policy.rules || !select_queries(&queries, &rules) || !bind_system_queries(&queries, &policy, session->boot_epoch))
		finish(47);
#ifdef IPM_LOGICAL_REPAIR
	ipm_logical_repair_t contract;
	ipm_cbor_span_t arguments = {0};
#ifdef IPM_REPAIR_ARGUMENTS
	arguments = (ipm_cbor_span_t){pinned_arguments, sizeof(pinned_arguments)};
#endif
	if (!ipm_boot_bind_repair(&queries.store, &contract, &rules, repair.name, repair.targets, arguments))
		finish(arguments.len ? 80 : 47);
	if (queries.targets[rules.repair_index]) finish(47);
	contract.boot_epoch = session->boot_epoch;
	contract.measure = record_logical_stop;
	contract.global_epoch = logical_global_epoch;
	contract.seal_resume = seal_logical_resume;
	contract.verify_resume = verify_logical_resume;
	contract.registry = &policy.registry;
	contract.context = &queries;
	if (!ipm_boot_bind_scopes(&contract, &queries.scope, &queries.effects)) finish(47);
	ipm_eap1_status_session_t logical;
	if (ipm_eap1_status_bind(&logical, (ipm_eap1_peer_t){LogicalStatus, 1}) != IpmEap1StatusOk) finish(47);
	logical.boot_epoch = session->boot_epoch;
	uint64_t recorded_generation = 0;
#ifdef IPM_TEST_REPAIR_STOP
	bool pending_observed = false;
#endif
#endif
#ifdef IPM_TEST_TIMED_OPERATION
	/* 実際の時計ページに遅延保証がない場合を、署名済みの操作で検査する。 */
	ipm_time_limit_t effect_limit = {.clock = boot_clock, .deadline = {boot_clock.epoch, 0, UINT64_MAX}};
	ipm_time_limit_t query_limit = effect_limit;
	queries.store.limit = &effect_limit;
	queries.contract.limit = &query_limit;
#endif
#endif

	size_t state_size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &state_size) != IpmEap1StatusOk)
		finish(41);
	if (!ipm_clock_read(&boot_clock, NULL)) finish(49);
	const uint64_t before = boot_clock.sequence;
	const ipm_eap1_state_t state = receive_control(session, state_size).state;
	if (!ipm_clock_read(&boot_clock, NULL) || boot_clock.sequence <= before) finish(49);
#ifdef IPM_TEST_LAST_REVISION
	const uint64_t initial_revision = UINT64_MAX - 1;
#else
	const uint64_t initial_revision = 1;
#endif
#ifdef IPM_TEST_DELEGATE
	struct delegated_document document = {0};
	if (!policy.rules || !bind_document(&document, &rules, &policy.registry, &clock_page, session->boot_epoch))
		finish(47);
#endif
	ipm_exec_review_t exec;
	ipm_exec_review_t linux_exec = {.boot_epoch = boot_clock.boot_epoch};
	if (!state.gate_closed || state.permanent_closed || state.published ||
	    state.generation != initial_revision || !accept_devices(info, &frames, &desktop, boot_clock.boot_epoch, &exec, &linux_exec))
		finish(42);

	/* mBoot の Ready 応答後に限り、初期準備からの遷移を観測できる。 */
	session->activation_pending = true;
#ifdef IPM_TEST_NETWORK
	exercise_network(session->boot_epoch);
	exercise_network_receive(session->boot_epoch);
#endif
#ifdef IPM_TEST_IPC
	exercise_ipc(session->boot_epoch, &policy);
#endif
	enum block_phase phase = BlockAvailable;
	const uint64_t client = UINT64_C(1) << BlockClient;
	const uint64_t adapter = UINT64_C(1) << BlockAdapter;
	uint64_t connected = client | adapter | (UINT64_C(1) << 11) | (UINT64_C(1) << 12);
#ifdef IPM_PROCESS_CREATE
	connected = UINT64_C(1) << ProcessPort;
#ifdef IPM_APPLICATION_SHARE
	const uint64_t offer_port = process.share.scope.id;
	const uint64_t acceptance_port = process.share.recipient_scope.id;
	connected |= (UINT64_C(1) << offer_port) | (UINT64_C(1) << acceptance_port);
#endif
	if (process_ipc.bound) connected |= (UINT64_C(1) << ChildPort) | (UINT64_C(1) << ParentPort);
#endif
#ifdef IPM_SYSTEM_QUERY
	connected |= UINT64_C(1) << SystemQueryPort;
#ifdef IPM_TEST_TIMED_OPERATION
	/* IPM の時刻検査とは独立に、機密を含まない試験用の一単位で転送側の拒否を確認する。 */
	const uint8_t sample = 0;
	const ipm_cbor_span_t probe = {&sample, sizeof(sample)};
	if (send_query_frame(&query_limit, probe, session->boot_epoch) != InvalidArgument) finish(117);
#endif
#endif
#if defined(IPM_RECOVERY) || defined(IPM_LOGICAL_NOTICE)
	connected |= UINT64_C(1) << RecoveryPort;
#endif
	size_t reply = 0;
	unsigned recipient = 0;
	uint64_t last_ticket = 0;
#ifdef IPM_TEST_QUERY_BUSY
	size_t refused_bytes = 0;
	uint64_t stop_ticks = 0;
	bool received_with_wait = false;
#endif
	while (connected != 0) {
		/* Only defer the last reply. A failed send must not stall other clients. */
		uint64_t ready = InvalidArgument;
		if (reply != 0) {
			ready = call3(SendWait, recipient, reply, connected);
			reply = 0;
		}
		/* ブロック転送では専用の受信処理を使う。旧版の mBoot では通常の待機に戻る。 */
		if (ready == InvalidArgument && (stream.in || !(connected & (client | adapter))))
			ready = call(WaitMailbox, connected, 1);
		if (ready == InvalidArgument) ready = call(WaitMailbox, connected, 0);
#ifdef IPM_PROCESS_CREATE
		if (ready == ApplicationExit) {
			if (!observe_process_exit(&process)) finish(47);
			continue;
		}
#endif
		/* Linux の実行候補は、直接割り当て中も署名済み一覧と全ページを照合する。 */
#ifdef IPM_LINUX_APPLICATION_MIB
		const bool linux_active = process.phase == ProcessRunning && !isolated.count &&
		                          !display_lease && !block_lease && !input_lease && !second_input;
#else
		const bool linux_active = isolated.count || display_lease || (block_lease && phase == BlockConsumed);
#endif
		if (ready == LinuxExecSubmit && linux_active) {
			if (decide_linux_exec(&linux_exec) != 0) finish(42);
			continue;
		}
#if defined(IPM_SYSTEM_QUERY) || defined(IPM_LINUX_APPLICATION_MIB)
		/* System の実行ページは子の Linux とは独立した署名済み一覧で照合する。 */
		if (ready == ExecSubmit && !isolated.count && !block_lease) {
			if (decide_exec(&exec) != 0) finish(42);
			continue;
		}
#endif
#ifdef IPM_SYSTEM_QUERY
		/* mBoot からの起床理由。メールボックスのペイロードとしては受理しない。 */
#ifdef IPM_PRIVATE_APPLICATION
		if (ready == PrivateErased) {
			if (!private_erased()) finish(42);
			continue;
		}
		if (ready == PrivateReview) {
			if (!private_review(session->boot_epoch)) private_stop();
			continue;
		}
#endif
		/* 受信済みの本文を上書きせず、停止・回収・次の照会に先立って前回分を確認する。 */
#ifdef IPM_TEST_QUERY_FAULT
		/* 受信待ちの一単位を残し、停止要求の処理前に時計ページの書込み保護で停止する。 */
		if (queries.ticket) {
			if (queries.ticket != 1 || !queries.grant.uncertain || queries.grant.confirmed ||
			    queries.grant.issued.deliveries != 1 || queries.grant.issued.bytes != 1) finish(109);
			static const char message[] = "IPM: fault with unread disclosure 1\n";
			call(Console, (uintptr_t)message, sizeof(message) - 1);
			*(volatile uint64_t *)(uintptr_t)&clock_page = 0;
			finish(55);
		}
#endif
		if (queries.ticket) ipm_query_poll(&queries.scope, 0);
#endif
		const uint64_t delivered = ready >> MailboxSizeShift;
		ready &= MailboxPorts;
		if (ready == 0 || (ready & ~connected) != 0) finish(46);
		if (delivered && ((ready & (ready - 1)) || (ready & (client | adapter)))) finish(46);

		if ((ready & client) && !block_receive(BlockClient, &phase)) connected &= ~client;
		if ((ready & adapter) && !block_receive(BlockAdapter, &phase)) connected &= ~adapter;
		if (!(connected & adapter) && phase == BlockIssued) finish(45);

		static const unsigned ports[] = {11, 12,
#ifdef IPM_PROCESS_CREATE
			ProcessPort,
#ifdef IPM_APPLICATION_SHARE
			ChildSharePort, ParentSharePort,
#endif
#endif
#if defined(IPM_RECOVERY) || defined(IPM_LOGICAL_NOTICE)
			RecoveryPort,
#endif
#ifdef IPM_SYSTEM_QUERY
			SystemQueryPort,
#endif
		};
		for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
			const unsigned port = ports[i];
			const uint64_t bit = UINT64_C(1) << port;
			if (!(ready & bit)) continue;
			const uint64_t size = delivered ? delivered : call(Receive, port, 0);
			if (size == InvalidArgument) {
				connected &= ~bit;
#ifdef IPM_APPLICATION_SHARE
				if ((port == offer_port || port == acceptance_port) && !ipm_ea01_disconnect(&process.offer)) finish(47);
#endif
				/* 受信側の障害でも、共有元の権限と実ページの公開を残さない。 */
				if (policy.share && port == policy.share->recipient_scope.id &&
				    same_ref(scope.config.scope, policy.share->recipient_scope) &&
				    !ipm_ea01_disconnect(&scope)) finish(124);
#ifdef IPM_RECOVERY
				if (port == 11) close_subscription();
#elif defined(IPM_LOGICAL_NOTICE)
				if (port == SystemQueryPort) deliver_stop(false);
#endif
				continue;
			}
			if (size == 0) continue;
			if (size > MailboxLimit) finish(3);
#ifdef IPM_RECOVERY
			if (port == RecoveryPort) {
				receive_recovery(size, &policy, &release, (connected & (UINT64_C(1) << 11)) != 0);
				require_memory_stop(&policy);
				continue;
			}
#endif
#ifdef IPM_LOGICAL_NOTICE
			if (port == RecoveryPort) {
#ifdef IPM_TEST_REMOTE_REPAIR
				if (logical_notice.phase == NoticeConfirmed) {
					test_remote_repair(size, &queries.store, &contract, &logical);
					continue;
				}
#endif
				receive_receipt(size, (connected & (UINT64_C(1) << SystemQueryPort)) != 0,
						&queries.store, &logical);
				continue;
			}
#endif
#ifdef IPM_TEST_ALIAS_CHANGE
			/* 共有の確認後、再送の処理前に提供元が別名を1バイト訂正する。 */
			if (port == 11 && policy.plan_size && !registration.changed) {
				ipm_memory_backing_t observed[] = {backings[0], backings[1]};
				observed[1].base--;
				if (ipm_memory_observe_backings(&policy, observed, 2) || !policy.quarantined ||
				    policy.gate_closed || policy.registry.rule || registration.conflict_count != 2) finish(90);
				require_memory_stop(&policy);
				if (observe_mapping(&policy, control.target) != IpmEa01ControlStopped) finish(90);
				static const char changed[] = "EA MAP: alias changed; original access stopped\n";
				call(Console, (uintptr_t)changed, sizeof(changed) - 1);
			}
#endif
			const ipm_ea01_ref_t sender = {ipm_read_le64(mailbox),
						       ipm_read_le64(mailbox + 8)};
			const uint8_t *frame = mailbox + MailboxPrefix;

#ifdef IPM_TEST_IPC_RETIRE
			if (port == AppPort && size == 1) {
				queue_unread_reply(sender, frame[0]);
				continue;
			}
#endif
			/* この構成では各ゲストに一つずつ EA01 の通信路を割り当てる。 */
			ipm_ea01_source_t source = {sender, sender};
			if (stream.in && port == 11 && size == IpmStreamNotice &&
			    memcmp(frame, "EAS1", 4) == 0) {
				serve_stream(&scope, source, stream, frame, &last_ticket);
				require_memory_stop(&policy);
				continue;
			}
#ifdef IPM_TEST_QUERY_RANGE
			if (port == 11) settle_sample(&scope);
#endif
			ipm_ea01_scope_t *selected = &scope;
#ifdef IPM_PROCESS_CREATE
			if (port == ProcessPort) {
				selected = &process.scope;
#ifdef IPM_APPLICATION_SHARE
			} else if (port == offer_port && same_ref(sender, process.template)) {
				selected = &process.offer;
				source.principal = selected->config.owner;
			} else if (port == acceptance_port && same_ref(sender, process.holder)) {
				selected = &process.acceptance;
#endif
			} else {
				/* 終了後に親が受信結果を再照会した場合も、未確定の受領票を先に回収する。 */
				const ipm_ipc_peer_t peer = {sender, port};
				if (process.phase == ProcessRequested && process_ipc.awaiting &&
				    ipm_ipc_resolve(&process_ipc, process.epoch, peer) == &process_ipc.receiver)
					retire_process(&process);
				serve_process_ipc(&process, port, sender, frame, size);
				continue;
			}
#endif
#ifdef IPM_TEST_DELEGATE
			/* 振り分け後に送信元と要求全体を各スコープで検査する。 */
			if (port == 12) selected = &document.app.scope;
			ipm_frame_header_t header;
			ipm_ea01_ref_t ref;
			if (port == 11 && request_reference(frame, size, &header, &ref) &&
			    same_ref(ref, document.grant.agent_scope))
				selected = &document.system.scope;
#endif
#ifdef IPM_SYSTEM_QUERY
			if (port == SystemQueryPort) selected = system_scope(&queries, frame, (size_t)size);
#endif
#ifdef IPM_TEST_QUERY_BUSY
			const bool open = selected == &queries.scope && query_control(&queries)->phase != IpmEa01ControlStopped;
			const uint64_t start = timestamp();
#endif
			reply = ipm_ea01_receive(selected, source, frame, (size_t)size, mailbox, MailboxLimit);
#ifdef IPM_PROCESS_CREATE
			if (process.phase == ProcessRequested) retire_process(&process);
#endif
#ifdef IPM_TEST_QUERY_BUSY
			const uint64_t end = timestamp();
			if (open && query_control(&queries)->phase == IpmEa01ControlStopped) {
				if (end <= start || stop_ticks) finish(83);
				stop_ticks = end - start;
			}
#endif
#ifdef IPM_SYSTEM_QUERY
			if (port == SystemQueryPort) {
				if (queries.contract.limit && queries.contract.limit->closed)
					ipm_issue_cutoff(&query_control(&queries)->boundary, IpmStopClock);
				if (queries.store.limit && queries.store.limit->closed)
					ipm_issue_cutoff(&effect_control(&queries)->boundary, IpmStopClock);
			}
#endif
#ifdef IPM_TEST_EFFECT_PENDING
			if (port == SystemQueryPort) check_effect_stop(&queries);
#endif
#ifdef IPM_TEST_QUERY_BUSY
			if (port == SystemQueryPort && delivered) received_with_wait = true;
			if (port == SystemQueryPort && queries.record.serial) {
				const ipm_query_grant_t *grant = &queries.grant;
				if (grant->issued.deliveries != 1 || grant->issued.bytes != 1 ||
				    !grant->cancelled || grant->confirmed || grant->uncertain) finish(81);
				refused_bytes = queries.record.size;
			}
#endif
#if defined(IPM_LOGICAL_REPAIR) && defined(IPM_SYSTEM_QUERY)
			/* 両側の最終 ACK 後だけ記録する。停止の受理で修復や再開は許可しない。 */
			if (port == SystemQueryPort && query_control(&queries)->id.generation != recorded_generation &&
			    query_control(&queries)->phase == IpmEa01ControlStopped &&
			    effect_control(&queries)->phase == IpmEa01ControlStopped) {
				ipm_logical_stop_t notice;
				uint8_t digest[32];
				if (ipm_boot_read_stop(&queries.store, &notice) &&
				    ipm_boot_measure_stop(&queries.store, &notice, digest) && logical_status(&queries.store, &logical, &notice)) {
					recorded_generation = notice.query_control.generation;
#ifdef IPM_TEST_LOGICAL_ISSUE
					if (recorded_generation == 2) {
						if (notice.query_boundary.cutoff != 1 || notice.effect_boundary.cutoff != 1 ||
						    queries.store.repair != &successors[0].contract) finish(75);
						test_logical_publication(&queries.store, &successors[0].contract, &logical, &notice);
					}
#endif
#ifdef IPM_LOGICAL_NOTICE
					notify_logical_stop(digest, port, &reply);
#endif
				}
			}
#endif
#ifdef IPM_TEST_REPAIR_STOP
			/* 停止済みでも ACK 前の開示記録があれば証拠は完成しない。 */
			if (port == SystemQueryPort && query_control(&queries)->phase == IpmEa01ControlStopped &&
			    queries.record.serial) {
				ipm_logical_stop_t stop;
				if (ipm_boot_read_stop(&queries.store, &stop)) finish(54);
				pending_observed = true;
			}
#endif
#ifdef IPM_TEST_LOGICAL_ISSUE
			if (recorded_generation && selected == &queries.effects && !queries.store.issue_epoch)
				test_logical_stop(&queries.store, &contract, &logical, pending_observed, recorded_generation == 1);
#endif
			recipient = port;
#ifdef IPM_RECOVERY
			if (recovery_check_due) check_mapping_recovery(&policy);
			if (recovery_pending && recovery_subscribed && !recovery_notified) {
				if (reply) call(Send, port, reply);
				reply = 0;
				notify_recovery();
			}
#endif
			require_memory_stop(&policy);
			/* 後続ポートで通信ページを再利用する前に返却する。 */
			if (reply != 0 && (ready >> (port + 1))) {
				call(Send, port, reply);
				reply = 0;
			}
		}
	}
#ifdef IPM_TEST_DELEGATE
	if (!document.clock.failed || document.app.record.serial != 2 ||
	    document.app.record.result.phase != IpmEa01NotIssued || document.grant.request.intended.len ||
	    document.grant.consumed || document.store.version || document.system.record.serial) finish(83);
	static const char rejected[] = "IPM: delegation refused without time guarantee\n";
	call(Console, (uintptr_t)rejected, sizeof(rejected) - 1);
#endif
#ifdef IPM_TEST_QUERY_BUSY
	if (!refused_bytes || refused_bytes > sizeof(queries.request) ||
	    queries.record.serial || queries.record.size || queries.record.input_size ||
	    queries.scope.retired_through != 7 ||
	    query_control(&queries)->phase != IpmEa01ControlStopped) finish(82);
	for (size_t i = 0; i < refused_bytes; i++)
		if (queries.request[i]) finish(82);
	if (!stop_ticks || !received_with_wait) finish(83);
	char dispatch[] = "EA stop dispatch ticks: 00000000000000000000\n";
	report_ticks(dispatch, sizeof(dispatch), stop_ticks);
	static const char charged[] = "IPM: refused disclosure charged once without confirmation\n";
	call(Console, (uintptr_t)charged, sizeof(charged) - 1);
#endif
#ifdef IPM_TEST_LOGICAL_ISSUE
	ipm_logical_stop_t last;
	if (recorded_generation != 3 || queries.store.issue_epoch != 3 || !ipm_boot_read_stop(&queries.store, &last) ||
	    last.query_control.generation != 3 || last.effect_control.generation != 3 ||
	    last.query_ack != 5 || last.effect_ack != 27 ||
	    last.query_boundary.cutoff != 1 || last.effect_boundary.cutoff != 1 ||
	    !ipm_boot_resume_closed(&logical, &last))
		finish(75);
	static const char reissued[] = "IPM: successor control records verified\n";
	call(Console, (uintptr_t)reissued, sizeof(reissued) - 1);
#elif defined(IPM_TEST_REPAIR_STOP)
#ifdef IPM_LOGICAL_NOTICE
	if (logical_notice.phase != NoticeConfirmed) finish(76);
	static const char receipt[] = "IPM: logical receipt verified while stopped\n";
	call(Console, (uintptr_t)receipt, sizeof(receipt) - 1);
#endif
#ifdef IPM_TEST_REMOTE_REPAIR
	if (queries.store.repair_serial != 1 || queries.store.issue_epoch) finish(79);
	static const char repaired[] = "IPM: recovery VM repair committed without reopening\n";
	call(Console, (uintptr_t)repaired, sizeof(repaired) - 1);
#endif
	test_logical_stop(&queries.store, &contract, &logical, pending_observed, recorded_generation == 1);
#endif
#ifdef IPM_TEST_TIMED_OPERATION
	if (!effect_limit.clock.failed && !query_limit.clock.failed) finish(51);
	if (queries.store.version != 1 || queries.grant.issued.bytes) finish(52);
	const ipm_ea01_control_record_t *timed = effect_limit.clock.failed
		? effect_control(&queries) : query_control(&queries);
	if (!ipm_issue_stopped(timed->boundary) || timed->boundary.cutoff ||
	    timed->boundary.causes != (IpmStopClock | IpmStopRequested) ||
	    timed->phase != IpmEa01ControlStopped) finish(83);
	static const char combined[] = "IPM: clock and explicit stop retained at first cutoff\n";
	call(Console, (uintptr_t)combined, sizeof(combined) - 1);
#endif
#ifdef IPM_TEST_SHORTEN
	const ipm_memory_capability_t *parent = &objects[5].value.capability;
	if (!parent->time_restricted || parent->closing || parent->remaining != 1 ||
	    parent->mask != UINT64_MAX || objects[5].version != 3) finish(53);
#endif
#if defined(IPM_TEST_CHANGED_STOP) || defined(IPM_TEST_MOVED_BACKING) || \
    defined(IPM_TEST_RETIRED_SPACE) || defined(IPM_TEST_DIRTY_WINDOW)
	if (!recovery_notified || recovery_pending || policy.permit != &permit || retired_length ||
	    !policy.plan_size || objects[5].value.capability.remaining != 1) finish(93);
#endif
#ifdef IPM_TEST_DIRTY_WINDOW
	if (!policy.quarantined || !policy.gate_closed || policy.registry.rule ||
	    registration.changed || !ipm_frame_zeroed(policy.allocation)) finish(116);
	static const char isolated[] = "EA recovery: zeroed window remained quarantined with spare authority\n";
	call(Console, (uintptr_t)isolated, sizeof(isolated) - 1);
#endif
#ifdef IPM_TEST_RETIRED_SPACE
	if (!policy.quarantined || !policy.gate_closed || policy.registry.rule ||
	    policy.lifecycle[2] != IpmRetiring || registration.changed) finish(114);
	static const char blocked[] = "EA recovery: retired space quarantined with spare authority\n";
	call(Console, (uintptr_t)blocked, sizeof(blocked) - 1);
#endif
#ifdef IPM_TEST_PUBLICATION_BACKING
	if (!recovery_notified || recovery_pending || policy.permit != &successor || !retired_length ||
	    !policy.plan_size || objects[5].value.capability.remaining) finish(95);
#endif
#if defined(IPM_TEST_MOVED_BACKING) || defined(IPM_TEST_PUBLICATION_BACKING)
	if (!policy.quarantined || !policy.gate_closed || policy.registry.rule ||
	    !registration.changed || !registration.unknown || registration.conflict_count) finish(94);
	static const char blocked[] = "EA recovery: backing unknown; previous plan quarantined\n";
	call(Console, (uintptr_t)blocked, sizeof(blocked) - 1);
#endif
#ifdef IPM_TEST_PARENT_CUTOFF
	cutoff_policy = NULL;
#endif
#ifdef IPM_TEST_MEMORY_SHARE
	if (!share.closed || share.serial != 7 || share.claim.count != 2 ||
	    !same_ref(share.claim.transfer.recipient, registered[3].ref) ||
	    share.claim.transfer.rights != IpmMemoryRead || share.claim.transfer.extent.length != WindowSize ||
	    objects[5].value.capability.remaining || objects[5].value.capability.mask ||
	    policy.plan_size || !control.closed || control.phase != IpmEa01ControlStopped)
		finish(122);

	static const char retained[] = "EA share: stopped claim retained; parent spent once; no mapping plan\n";
	call(Console, (uintptr_t)retained, sizeof(retained) - 1);
#elif defined(IPM_TEST_SHARE_MAP)
#ifdef IPM_TEST_UNMAP
	if (release.phase != IpmMappingStopped) finish(125);
#endif
	if (!share.closed || share.serial != 1 || share.claim.count != 1 ||
	    objects[5].value.capability.remaining || objects[5].value.capability.mask ||
	    !policy.plan_size || !control.closed || control.phase != IpmEa01ControlStopped)
		finish(124);
	if (!ipm_frame_zeroed(policy.allocation)) finish(124);
	static const char revoked[] = "EA share: recipient mapping stopped; both uses charged\n";
	call(Console, (uintptr_t)revoked, sizeof(revoked) - 1);
#endif
#ifdef IPM_TEST_MULTI_UNMAP
#if defined(IPM_TEST_UNMAP_LOSS)
	enum { ReleasedMask = 0 };
	if (!policy.quarantined || !policy.gate_closed || !mappings.closed ||
	    policy.registry.rule || release.phase != IpmMappingClosing) finish(129);
#elif defined(IPM_TEST_UNMAP_REJECT)
	enum { ReleasedMask = 0 };
#elif defined(IPM_TEST_UNMAP_ALL)
	enum { ReleasedMask = (1u << IPM_MAPPING_LIMIT) - 1 };
#elif defined(IPM_TEST_EARLY_UNMAP)
	enum { ReleasedMask = 1 };
#else
	enum { ReleasedMask = 2 };
#endif
#if defined(IPM_TEST_UNMAP_RIGHTS) && !defined(IPM_TEST_UNMAP_REJECT)
	if (objects[5].value.capability.remaining != MappingUses - 2) finish(127);
	static const char charged[] = "EA unmap: UNLINK and MAP charged once\n";
	call(Console, (uintptr_t)charged, sizeof(charged) - 1);
#elif defined(IPM_TEST_EARLY_UNMAP)
	if (objects[5].value.capability.remaining != MappingUses - 1) finish(128);
	static const char preserved[] = "EA unmap: denial and stop preserved budget\n";
	call(Console, (uintptr_t)preserved, sizeof(preserved) - 1);
#endif
	if (release.released != ReleasedMask || !control.closed || control.phase != IpmEa01ControlStopped)
		finish(126);
#endif
#ifdef IPM_TEST_TRANSFER
	const ipm_memory_object_t *next = &ownership.successor;
	if (!clear_attempts) {
		if (!policy.rules || policy.quarantined || next->ref.id || !control.closed ||
		    control.phase != IpmEa01ControlStopped || objects[5].value.capability.remaining != 1 ||
		    !same_ref(policy.allocation->ticket.domain, registered[1].ref) ||
		    !same_ref(objects[1].ref, registered[1].ref) || !ipm_frame_zeroed(policy.allocation))
			finish(141);
		static const char denied[] = "EA transfer: policy denied before clearing; one use preserved\n";
		call(Console, (uintptr_t)denied, sizeof(denied) - 1);
		return objects[5].value.capability;
	}
	if (clear_attempts != 1 || !policy.gate_closed || !control.closed || control.phase != IpmEa01ControlStopped ||
	    objects[5].value.capability.remaining) finish(131);
	for (size_t i = 4; i <= 5; i++) {
		if (objects[i].state != IpmRetiring || objects[i].value.capability.mask ||
		    !same_ref(objects[i].value.capability.target, registered[1].ref)) finish(137);
	}
	static const char retired[] = "EA transfer: old grants retired without retargeting\n";
	call(Console, (uintptr_t)retired, sizeof(retired) - 1);
#ifdef IPM_TEST_TRANSFER_DIRTY
	if (!policy.quarantined || next->ref.id || ipm_frame_zeroed(policy.allocation) ||
	    !same_ref(policy.allocation->ticket.domain, registered[1].ref)) finish(136);
	static const char moved[] = "EA transfer: last byte changed; no successor published\n";
#else
	if (policy.quarantined || next->ref.id != 2 || next->ref.generation != 2 ||
	    !same_ref(next->value.region.reader, registered[3].ref) || !next->value.region.initialized ||
	    !same_ref(policy.allocation->ticket.domain, next->ref) || !ipm_frame_zeroed(policy.allocation))
		finish(131);
	/* 停止処理で証票を破棄した後も、通常の台帳から新世代だけを引ける。 */
	if (!ipm_memory_certify(&policy)) finish(138);
	ipm_observation_t view = {.candidate = &policy.registry, .remaining = 4096};
	const ipm_fact_t *current = ipm_observe(&view, next->ref);
	if (!current || current->kind != IpmMemoryRegion || current->state != IpmActive ||
	    !same_ref(current->links[0], ownership.recipient) ||
	    ipm_observe(&view, registered[1].ref) || view.fault) finish(139);
#ifdef IPM_TEST_TRANSFER_RELOAD
	objects[1] = registered[1];
	if (ipm_memory_certify(&policy) || !policy.quarantined || policy.registry.rule ||
	    !same_ref(policy.allocation->ticket.domain, next->ref)) finish(140);
	static const char moved[] = "EA transfer: old generation reload quarantined\n";
#else
	static const char moved[] = "EA transfer: generation 2 owned by IPM; full window zeroed\n";
#endif
#endif
	call(Console, (uintptr_t)moved, sizeof(moved) - 1);
#endif
	return objects[5].value.capability;
}

#endif
