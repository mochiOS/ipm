/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_H
#define IPM_PROCESS_H

#include "process_share.h"

enum { ProcessPort = 20, ApplicationDomain = 3, ProcessAuthority = 14, ApplicationPrincipal = 13 };

enum { ProcessControl = 1u << 12, ProcessDestroy = 1u << 5 };
enum process_phase {
	ProcessReserved, ProcessCreated, ProcessRunning, ProcessSuspended,
	ProcessRequested, ProcessDestroyed, ProcessUnknown
};

/* 生成権限と子の実行権限は別の寿命を持つ。System には保存状態を渡さない。 */
struct process_root {
#ifdef IPM_APPLICATION_SHARE
	ipm_ea01_scope_t offer, acceptance;
	uint8_t offer_digest[32];
	uint64_t map_serial;
	ipm_share_slot_t share;
#endif
	ipm_ea01_scope_t scope;
	ipm_ea01_control_record_t control;
	ipm_ea01_record_t record;
	uint8_t envelope[MailboxLimit];
	uint64_t epoch, entry, stack;
	ipm_ea01_ref_t holder, authority, code, template;
	uint64_t rights;
	enum process_phase phase;
	ipm_ea01_ref_t control_authority, destroy_holder;
	uint64_t control_rights, destroy_rights;
	ipm_ea01_ref_t thread_authority, stack_region;
	uint64_t thread_rights;
	const ipm_boot_rules_t *rules;
	ipm_certificates_t state;
};

static bool close_process_grant(void *context, ipm_ea01_ref_t target) {
	struct process_root *root = context;
	if (!same_ref(target, root->authority)) return false;
#ifdef IPM_APPLICATION_SHARE
	if (!ipm_ea01_disconnect(&root->offer)) return false;
#endif
	root->rights = 0;
	root->thread_rights = 0;
	root->control_rights = 0;
	return true;
}

static ipm_ea01_control_phase_t observe_process_grant(void *context, ipm_ea01_ref_t target) {
	const struct process_root *root = context;
	return !root->rights && !root->thread_rights && !root->control_rights && same_ref(target, root->authority) ? IpmEa01ControlStopped : IpmEa01ControlBlocked;
}

static bool process_arguments(const struct process_root *root, ipm_cbor_span_t arguments) {
	ipm_cbor_reader_t reader = {.buf = arguments.data, .len = arguments.len};
#ifdef IPM_LINUX_APPLICATION_MIB
	static const char image[] = "linux-application";
#else
	static const char image[] = "bootstrap";
#endif
	ipm_cbor_span_t name;
	ipm_ea01_ref_t parent, code;
	uint64_t count;
	return arguments.data && ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 3 &&
	       read_ref(&reader, &parent) && same_ref(parent, root->holder) &&
	       ipm_cbor_read_text(&reader, &name) == IpmCborOk && name.len == sizeof(image) - 1 &&
	       !memcmp(name.data, image, sizeof(image) - 1) &&
	       read_ref(&reader, &code) && same_ref(code, wire_ref(root->code, root->epoch)) &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

static ipm_ea01_result_t create_process(void *context, const ipm_ea01_submit_t *submit) {
	static const char operation[] = "::ea::core::process_create";
	struct process_root *root = context;
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (root->phase != ProcessReserved || root->control.closed || submit->delegated || !submit->serial ||
	    root->rights != (IpmMemoryCreate | IpmMemoryExecute) || !same_ref(submit->authority, root->authority) ||
	    !same_ref(submit->principal, root->holder) || submit->version != 1 ||
	    submit->operation.len != sizeof(operation) - 1 || !submit->operation.data ||
	    memcmp(submit->operation.data, operation, sizeof(operation) - 1) ||
	    !process_arguments(root, submit->arguments) || root->state.count >= IpmInvariantCapacity)
		return denied;

	ipm_fact_t facts[IpmInvariantCapacity];
	memcpy(facts, root->state.facts, root->state.count * sizeof(*facts));
	facts[root->state.count] = (ipm_fact_t){
		.ref = {ApplicationPrincipal, 1}, .kind = IpmPrincipal, .state = IpmActive};
	ipm_certificates_t next = {0};
	const ipm_observation_t view = {.request = submit};
	if (!ipm_certify(&next, facts, root->state.count + 1, root->state.rule) ||
	    ipm_boot_check_request(root->rules, &root->state, &next, &view) != IpmPolicyPass)
		return denied;

	if (!ipm_ea01_begin_handoff(&root->scope)) return denied;
	root->phase = ProcessUnknown;
	root->rights = 0;
	if (call3(CreateProcess, root->epoch, root->template.id, root->template.generation) != 0)
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	root->state = next;
	root->phase = ProcessCreated;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

#include "process_ipc.h"
#include "process_control.h"
#ifdef IPM_APPLICATION_SHARE
#include "process_offer.h"
#endif

/* 初回のスレッドだけを許可する。保存レジスタの値は受け取らない。 */
static ipm_ea01_result_t submit_process(void *context, const ipm_ea01_submit_t *submit) {
	static const char operation[] = "::ea::core::thread_create";
	struct process_root *root = context;
	if (same_ref(submit->authority, root->control_authority)) return control_process(root, submit);
	if (!same_ref(submit->authority, root->thread_authority)) return create_process(context, submit);

	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (root->phase != ProcessCreated || root->control.closed || submit->delegated ||
	    root->thread_rights != (IpmMemoryCreate | IpmMemoryExecute) ||
	    !same_ref(submit->principal, root->holder) || submit->version != 1 ||
	    !submit->operation.data || submit->operation.len != sizeof(operation) - 1 ||
	    memcmp(submit->operation.data, operation, sizeof(operation) - 1)) return denied;

	ipm_cbor_reader_t reader = {.buf = submit->arguments.data, .len = submit->arguments.len};
	ipm_ea01_ref_t principal, stack;
	uint64_t count;
#ifdef IPM_LINUX_APPLICATION_MIB
	const bool linux_pvh = true;
#else
	const bool linux_pvh = false;
#endif
	if (!submit->arguments.data || ipm_cbor_read_array(&reader, &count) != IpmCborOk || count != 3 ||
	    !read_ref(&reader, &principal) || principal.id != ApplicationPrincipal || principal.generation != root->epoch ||
	    !ipm_process_entry(&reader, root->entry, linux_pvh) ||
	    !read_ref(&reader, &stack) || !same_ref(stack, wire_ref(root->stack_region, root->epoch)) ||
	    ipm_cbor_finish(&reader) != IpmCborOk) return denied;

	/* 入口を検査した初期コードと専用スタックを、起動世代の実行記録に固定する。 */
	if (root->state.count >= IpmInvariantCapacity) return denied;
	ipm_fact_t facts[IpmInvariantCapacity];
	memcpy(facts, root->state.facts, root->state.count * sizeof(*facts));
	facts[root->state.count] = (ipm_fact_t){
		.ref = {InitialThread, root->epoch}, .kind = IpmExecutionContext,
		.state = ThreadRunning, .links = {local_ref(principal, root->epoch), root->code, root->stack_region}};
	ipm_certificates_t next = {0};
	const ipm_observation_t view = {.request = submit};
	if (!ipm_certify(&next, facts, root->state.count + 1, root->state.rule) ||
	    ipm_boot_check_request(root->rules, &root->state, &next, &view) != IpmPolicyPass)
		return denied;

	if (!ipm_ea01_begin_handoff(&root->scope)) return denied;
	root->phase = ProcessUnknown;
	root->thread_rights = 0;
	if (call3(StartThread, root->epoch, root->template.id, root->template.generation) != 0)
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	root->state = next;
	root->phase = ProcessRunning;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* 確定済みの末尾だけを返す。生成権限を消費した後も、停止が先なら開示しない。 */
static ipm_ea01_ref_t created_process_object(void *context, const ipm_ea01_submit_t *submit,
					     ipm_ea01_source_t source) {
	struct process_root *root = context;
	const ipm_ea01_ref_t hidden = {0};
	if (!same_ref(source.principal, root->holder) || !same_ref(source.reply_endpoint, root->holder) ||
	    root->control.closed || !root->state.count || root->state.count > IpmInvariantCapacity) return hidden;

	const ipm_fact_t *fact = &root->state.facts[root->state.count - 1];
	ipm_ea01_ref_t result;
	if (root->phase == ProcessCreated && same_ref(submit->authority, root->authority) &&
	    fact->kind == IpmPrincipal && fact->state == IpmActive &&
	    same_ref(fact->ref, (ipm_ea01_ref_t){ApplicationPrincipal, 1})) {
		result = fact->ref;
	} else if (root->phase == ProcessRunning && same_ref(submit->authority, root->thread_authority) &&
		   process_pair(root, ThreadRunning)) {
		result = local_ref(fact->ref, root->epoch);
	} else {
		return hidden;
	}

	ipm_ea01_end_handoff(&root->scope);
	return ipm_ea01_begin_handoff(&root->scope) ? result : hidden;
}

static bool bind_process(struct process_root *root, const ipm_memory_policy_t *policy, uint64_t epoch) {
	static const uint8_t digest[32] = {
#include "process_image.inc"
	};
	if (!epoch || !policy->rules || !policy->rules->resource_count) return false;
	const uint64_t size = call3(DescribeProcess, epoch, ApplicationDomain, 1);
#ifdef IPM_LINUX_APPLICATION_MIB
	static const uint8_t archive[32] = {
#include "process_archive.inc"
	};
	if (!ipm_linux_process_layout(page, size, IPM_LINUX_APPLICATION_MIB, archive)) return false;
#elif defined(IPM_APPLICATION_SHARE)
	if (!ipm_process_layout(page, size, true)) return false;
#else
	if (!ipm_process_layout(page, size, false)) return false;
#endif
	if (ipm_read_le64(page) != epoch || ipm_read_le64(page + 8) != ApplicationDomain ||
	    memcmp(page + 32, digest, sizeof(digest))) return false;

	if (size >= 72) {
		if (ipm_read_le64(page + 64) != ProcessControl) return false;
		root->control_authority = (ipm_ea01_ref_t){19, 1};
		root->control_rights = ProcessControl;
		root->destroy_holder = (ipm_ea01_ref_t){4, 1};
		root->destroy_rights = ProcessDestroy;
	}
	root->epoch = epoch;
	root->entry = ipm_read_le64(page + 16);
	root->stack = ipm_read_le64(page + 24);
#ifndef IPM_LINUX_APPLICATION_MIB
	/* 40 MiB の VM から共有枠32 MiB、機器枠256 KiB、初期余白16バイトを除く。 */
	const uint64_t entry = size >= 112 ? 0x35000 : size == 88 ? 0x31000 : 0x10000;
	if (root->entry != entry || root->stack != 0x7bfff0) return false;
#endif
	if ((size == 88 || size == 128 || size == IpmLinuxProcessSize) && !bind_process_ipc(root, ipm_read_le64(page + 72), ipm_read_le64(page + 80)))
		return false;

	root->holder = (ipm_ea01_ref_t){1, 1};
	root->authority = (ipm_ea01_ref_t){ProcessAuthority, 1};
	root->template = (ipm_ea01_ref_t){ApplicationDomain, 1};
	root->code = (ipm_ea01_ref_t){15, 1};
	root->rights = IpmMemoryCreate | IpmMemoryExecute;
	root->thread_authority = (ipm_ea01_ref_t){17, 1};
	root->stack_region = (ipm_ea01_ref_t){18, 1};
	root->thread_rights = IpmMemoryCreate | IpmMemoryExecute;
	root->rules = policy->rules;
	root->state = policy->registry;
	root->control = (ipm_ea01_control_record_t){
		.target = root->authority, .id = {16, 1}, .stopper = {4, 1}, .observer = root->holder};
	const ipm_ea01_scope_config_t config = {
		.scope = {ProcessPort, 1}, .owner = root->holder, .recipient = root->holder,
		.reference_epoch = epoch, .records = &root->record, .count = 1,
		.envelopes = root->envelope, .envelope_capacity = sizeof(root->envelope),
		.issue = submit_process, .context = root,
		.controls = {&root->control, 1, close_process_grant, observe_process_grant, root}};
	if (!ipm_ea01_bind(&root->scope, &config)) return false;
	root->scope.ordered_stop = true;
	root->scope.created = created_process_object;
#ifdef IPM_APPLICATION_SHARE
	return bind_process_offer(root);
#else
	return true;
#endif
}

#endif
