/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_RECEIVER_H
#define IPM_RECEIVER_H

#include "abi/frame.h"
#include "block.h"
#include "boot_modules.h"
#include "boot_policy.h"
#include "clock_page.h"
#include "ea01.h"
#include "ea01_stream.h"
#include "memory.h"
#include "frame_access.h"
#include "eap1_status.h"
#include "ipm_endian.h"
#include "platform.h"
#include "status_stream.h"

#ifdef IPM_RECOVERY
#include "recovery.h"
#include "ea01_ref.h"

static const ipm_memory_permit_t successor;
static ipm_memory_mapping_t recovery_mapping;
static uint8_t recovery_arguments[MailboxLimit];
static size_t recovery_length;
static uint8_t retired_plan[128];
static size_t retired_length;
static ipm_ea01_ref_t recovery_authority;
static bool recovery_subscribed;
static bool recovery_pending;
static bool recovery_notified;

static void notify_recovery(void) {
	if (!recovery_subscribed || !recovery_pending || recovery_notified) return;
	memcpy(mailbox, notice, sizeof(notice));
	recovery_notified = call(Send, RecoveryPort, sizeof(notice)) == 0;
}

static void receive_recovery(uint64_t size, ipm_memory_policy_t *policy) {
	if (recovery_message(RecoveryDomain, size, subscribe, sizeof(subscribe))) {
		recovery_subscribed = true;
		notify_recovery();
		return;
	}

	if (!recovery_notified || !recovery_pending ||
	    !recovery_message(RecoveryDomain, size, resume_request, sizeof(resume_request))) return;

	recovery_pending = false;
	memcpy(mailbox, received, sizeof(received));
	if (call(Send, RecoveryPort, sizeof(received)) != 0) return;
	if (policy->quarantined || !policy->plan_size || call(RecoveryCheck, 2, 1) != 2) return;
	/* 再申請の認証と資源を再利用する権限は別々に検査する。 */
	if (ipm_memory_reauthorize(policy, &recovery_mapping, recovery_authority)) {
		retired_length = policy->plan_size;
		memcpy(retired_plan, policy->plan, retired_length);
		policy->plan_size = 0;
		policy->permit = &successor;
		static const char pending[] = "EA recovery: new plan required; mapping remains blocked\n";
		call(Console, (uintptr_t)pending, sizeof(pending) - 1);
		return;
	}

	static const char message[] = "EA recovery: request verified; access denied; mapping remains blocked\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}
#endif

#ifdef IPM_SYSTEM_QUERY
#include "system_query.h"
#endif

#ifdef IPM_TEST_QUERY
#include "../tests/query_fixture.h"
#endif

static const volatile ipm_clock_page_t clock_page __attribute__((section(".ea_clock"), used)) = {
	.version = IpmClockRequest};
static ipm_clock_t boot_clock = {.page = &clock_page};

enum { WindowSize = 3 * 4096 };
_Static_assert(StatusFrameLimit == IpmMemoryPublicationCapacity, "memory publication capacity");
#ifdef IPM_TEST_SECOND_USE
enum { MappingUses = 2 };
#else
enum { MappingUses = 1 };
#endif

static const ipm_memory_gate_t gates[] = {
	{{11, 1}, 0}, {{12, 1}, 1}, {{13, 1}, 2}, {{14, 1}, 2},
	{{15, 1}, 3}, {{16, 1}, 4}, {{17, 1}, 5}, {{18, 1}, 6}};
static const ipm_memory_permit_t permit = {
	.operation = {7, 1}, .step = 1, .epoch = 1, .reservation = {9, 1},
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

#ifdef IPM_RECOVERY
static const ipm_memory_permit_t successor = {
	.operation = {7, 2}, .step = 1, .epoch = 2, .reservation = {9, 2},
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

static ipm_ea01_result_t submit_mapping(void *context, const ipm_ea01_submit_t *request) {
	const ipm_memory_policy_t *policy = context;
	if (policy->permit == &successor &&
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

/* The measured boot registry owns the scope, parent grant and stop record.
 * Only the protected receiver can modify them during this boot. */
static ipm_memory_capability_t serve(
	const struct boot_prefix *info, const volatile void *window, size_t window_size,
	ipm_eap1_status_session_t *session, void *context,
	ipm_ea01_result_t (*issue_mapping)(void *, const ipm_ea01_submit_t *,
					  const ipm_memory_mapping_t *, ipm_cbor_span_t),
	bool (*close_mapping)(void *, ipm_ea01_ref_t),
	ipm_ea01_control_phase_t (*observe_mapping)(void *, ipm_ea01_ref_t)) {
#ifdef IPM_TEST_TIMED_CPU
	static const ipm_eap1_deadline_t parent_deadline = {.clock_epoch = 1, .expires_at = UINT64_MAX};
#endif
	static const ipm_memory_object_t registered[] = {
		{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{2, 1}, 1, IpmMemoryRegion, IpmActive,
		 {.region = {{{1, 1}, 0, WindowSize}, {1, 1}, true}}},
		{{3, 1}, 1, IpmAddressSpace, IpmActive, {.space = {{1, 1}, 0x32000, WindowSize}}},
		{.ref = {4, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{8, 1}, 1, IpmCapability, IpmActive,
		 {.capability = {.holder = {1, 1}, .target = {2, 1}, .parent = {10, 1},
				 .range = {{1, 1}, 0, WindowSize}, .rights = IpmMemoryMap | IpmMemoryRead,
				 .mask = UINT64_MAX}}},
		{{10, 1}, 2, IpmCapability, IpmActive,
		 {.capability = {.holder = {4, 1}, .target = {2, 1}, .range = {{1, 1}, 0, WindowSize},
				 .rights = IpmMemoryMap | IpmMemoryRead | IpmMemoryDelegate,
#ifdef IPM_TEST_TIMED_CPU
				 .deadline = &parent_deadline,
#endif
				 .mask = UINT64_MAX, .limited = true, .remaining = MappingUses}}}};
	const ipm_memory_backing_t window_backing = {{1, 1}, (uintptr_t)window, WindowSize};
	ipm_memory_object_t objects[sizeof(registered) / sizeof(registered[0])];
	memcpy(objects, registered, sizeof(objects));

	ipm_memory_policy_t policy = {
		.registered = registered, .registered_count = sizeof(registered) / sizeof(registered[0]),
		.backings = &window_backing, .backing_count = 1,
		.objects = objects, .count = sizeof(objects) / sizeof(objects[0]),
		.permit = &permit, .publish = issue_mapping, .close = close_mapping, .context = context};
	ipm_ea01_record_t records[1];
	uint8_t requests[MailboxLimit];
	ipm_ea01_control_record_t control = {
		.target = {10, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	ipm_ea01_scope_t scope;
	ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {1, 1},
		.records = records, .count = 1, .envelopes = requests,
		.envelope_capacity = sizeof(requests),
#ifdef IPM_RECOVERY
		.issue = submit_mapping,
#else
		.issue = ipm_memory_issue,
#endif
		.context = &policy,
		.controls = {&control, 1, ipm_memory_revoke, observe_mapping, &policy}};
	ipm_frame_table_t frames = {0};
	if ((uintptr_t)window != registered[2].value.space.gpa ||
	    !ipm_frame_bind(&frames, &policy, &registered[1], window, window_size) ||
	    !ipm_memory_certify(&policy))
		finish(2);
	policy.fallback = control.target;
	ipm_boot_rules_t rules;
	if (info && info->module_size) {
		const ipm_boot_result_t result = ipm_check_boot_modules(
			(const uint8_t *)info->module_start, info->module_size, &policy.registry, &rules);
		if (result == IpmBootDependency) finish(48);
		if (result != IpmBootOk) finish(47);
		policy.rules = &rules;
	}

	/* 初期状態の検査がすべて終わるまで通信を開始しない。 */
	ipm_stream_t stream = {0};
	if (info && info->grant_size >= 2 * IpmStreamPage &&
	    call3(IpmStreamBind, 11, info->grant_start, IpmStreamVersion) == 0)
		stream = ipm_stream_pages(info->grant_start);

	if (ipm_eap1_status_bind(session, (ipm_eap1_peer_t){Control, 1}) != IpmEap1StatusOk)
		finish(2);
#ifdef IPM_TEST_QUERY
	configure_sample(&config);
#endif
	if (!ipm_ea01_bind(&scope, &config)) finish(2);

#ifdef IPM_SYSTEM_QUERY
	struct system_queries queries = {0};
	if (!policy.rules || !select_queries(&queries, &rules) || !bind_system_queries(&queries, &policy))
		finish(47);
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
	if (!state.gate_closed || state.permanent_closed || state.published ||
	    state.generation != 1 || !accept_devices())
		finish(42);

	enum block_phase phase = BlockAvailable;
	const uint64_t client = UINT64_C(1) << BlockClient;
	const uint64_t adapter = UINT64_C(1) << BlockAdapter;
	uint64_t connected = client | adapter | (UINT64_C(1) << 11) | (UINT64_C(1) << 12);
#ifdef IPM_SYSTEM_QUERY
	connected |= UINT64_C(1) << SystemQueryPort;
#endif
#ifdef IPM_RECOVERY
	connected |= UINT64_C(1) << RecoveryPort;
#endif
	size_t reply = 0;
	unsigned recipient = 0;
	uint64_t last_ticket = 0;
	while (connected != 0) {
		/* Only defer the last reply. A failed send must not stall other clients. */
		uint64_t ready = InvalidArgument;
		if (reply != 0) {
			ready = call3(SendWait, recipient, reply, connected);
			reply = 0;
		}
		if (ready == InvalidArgument && stream.in)
			ready = call(WaitMailbox, connected, 1);
		if (ready == InvalidArgument) ready = call(WaitMailbox, connected, 0);
		const uint64_t delivered = ready >> MailboxSizeShift;
		ready &= MailboxPorts;
		if (ready == 0 || (ready & ~connected) != 0) finish(46);
		if (delivered && ((ready & (ready - 1)) || (ready & (client | adapter)))) finish(46);

		if ((ready & client) && !block_receive(BlockClient, &phase)) connected &= ~client;
		if ((ready & adapter) && !block_receive(BlockAdapter, &phase)) connected &= ~adapter;
		if (!(connected & adapter) && phase == BlockIssued) finish(45);

		static const unsigned ports[] = {11, 12,
#ifdef IPM_RECOVERY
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
#ifdef IPM_RECOVERY
				if (port == 11 && !recovery_pending)
					connected &= ~(UINT64_C(1) << RecoveryPort);
#endif
				continue;
			}
			if (size == 0) continue;
			if (size > MailboxLimit) finish(3);
#ifdef IPM_RECOVERY
			if (port == RecoveryPort) {
				receive_recovery(size, &policy);
				continue;
			}
#endif
			const ipm_ea01_ref_t sender = {ipm_read_le64(mailbox),
						       ipm_read_le64(mailbox + 8)};
			const uint8_t *frame = mailbox + MailboxPrefix;

			/* This manifest assigns each guest exactly one EA01 channel. */
			const ipm_ea01_source_t source = {sender, sender};
			if (stream.in && port == 11 && size == IpmStreamNotice &&
			    memcmp(frame, "EAS1", 4) == 0) {
				serve_stream(&scope, source, stream, frame, &last_ticket);
				continue;
			}
			ipm_ea01_scope_t *selected = &scope;
#ifdef IPM_SYSTEM_QUERY
			if (port == SystemQueryPort) selected = system_scope(&queries, frame, (size_t)size);
#endif
			reply = ipm_ea01_receive(selected, source, frame, (size_t)size, mailbox, MailboxLimit);
			recipient = port;
#ifdef IPM_RECOVERY
			if (recovery_pending && recovery_subscribed && !recovery_notified) {
				if (reply) call(Send, port, reply);
				reply = 0;
				notify_recovery();
			}
#endif
			/* 後続ポートで通信ページを再利用する前に返却する。 */
			if (reply != 0 && (ready >> (port + 1))) {
				call(Send, port, reply);
				reply = 0;
			}
		}
	}
#ifdef IPM_TEST_TIMED_OPERATION
	if (!effect_limit.clock.failed && !query_limit.clock.failed) finish(51);
	if (queries.store.version != 1 || queries.grant.issued.bytes) finish(52);
#endif
	return objects[5].value.capability;
}

#endif
