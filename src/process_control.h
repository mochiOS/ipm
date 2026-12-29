/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_CONTROL_H
#define IPM_PROCESS_CONTROL_H

/* 主体と初期スレッドは同じ起動世代の組として保持し、一緒に破棄する。 */
static bool process_pair(const struct process_root *root, uint64_t state) {
	if (root->state.count < 2 || root->state.count > IpmInvariantCapacity) return false;
	const ipm_fact_t *child = &root->state.facts[root->state.count - 2];
	const ipm_fact_t *thread = child + 1;
	return child->ref.id == ApplicationPrincipal && child->ref.generation == 1 &&
	       child->kind == IpmPrincipal && child->state == (state == ThreadStopped ? IpmRetiring : IpmActive) &&
	       thread->kind == IpmExecutionContext && thread->state == state &&
	       thread->ref.id == InitialThread && thread->ref.generation == root->epoch &&
	       same_ref(thread->links[0], child->ref) && same_ref(thread->links[1], root->code) &&
	       same_ref(thread->links[2], root->stack_region);
}

static bool process_target(const struct process_root *root, ipm_cbor_span_t arguments, bool ending) {
	ipm_cbor_reader_t reader = {.buf = arguments.data, .len = arguments.len};
	ipm_ea01_ref_t target;
	uint64_t count;
	if (!arguments.data || ipm_cbor_read_array(&reader, &count) != IpmCborOk ||
	    count != 1 || !read_ref(&reader, &target) || ipm_cbor_finish(&reader) != IpmCborOk) return false;
	if (!process_pair(root, root->phase == ProcessRunning ? ThreadRunning : ThreadSuspended)) return false;

	const ipm_fact_t *thread = &root->state.facts[root->state.count - 1];
	return same_ref(target, wire_ref(thread->links[0], root->epoch)) || (!ending && same_ref(target, thread->ref));
}

static bool process_operation(ipm_cbor_span_t name, const char *expected, size_t size) {
	return name.data && name.len == size && !memcmp(name.data, expected, size);
}

static bool certify_process_stop(const struct process_root *root, bool ending, ipm_certificates_t *next) {
	ipm_fact_t facts[IpmInvariantCapacity];
	memcpy(facts, root->state.facts, root->state.count * sizeof(*facts));
	facts[root->state.count - 1].state = ending ? ThreadStopped : ThreadSuspended;
	if (ending) facts[root->state.count - 2].state = IpmRetiring;
	return ipm_certify(next, facts, root->state.count, root->state.rule);
}

static ipm_ea01_result_t control_process(struct process_root *root, const ipm_ea01_submit_t *submit) {
	static const char suspend[] = "::ea::core::execution_suspend";
	static const char terminate[] = "::ea::core::process_terminate";
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (root->control_rights != ProcessControl || root->control.closed || submit->delegated ||
	    !submit->serial || submit->version != 1 || !same_ref(submit->principal, root->holder)) return denied;

	const bool ending = process_operation(submit->operation, terminate, sizeof(terminate) - 1);
	if (!ending && !process_operation(submit->operation, suspend, sizeof(suspend) - 1)) return denied;
	if (root->phase != ProcessRunning && !(ending && root->phase == ProcessSuspended)) return denied;

	if (!process_target(root, submit->arguments, ending)) return denied;

	ipm_certificates_t next = {0};
	const ipm_observation_t view = {.request = submit};
	if (!certify_process_stop(root, ending, &next) ||
	    ipm_boot_check_request(root->rules, &root->state, &next, &view) != IpmPolicyPass) return denied;

#ifdef IPM_APPLICATION_SHARE
	if (!ipm_ea01_disconnect(&root->offer)) return denied;
#endif
	/* 停止を証明できない間は新しい発行も破棄も行わない。 */
	root->phase = ProcessUnknown;
	if (call3(ending ? TerminateProcess : SuspendExecution, root->epoch,
		  root->template.id, root->template.generation) != 0)
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	if (ending) root->control_rights = 0;
	root->state = next;
	root->phase = ending ? ProcessRequested : ProcessSuspended;
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
}

/* 終了要求とは独立に、IPM 自身が停止と依存解消を確認して論理寿命を閉じる。 */
static void retire_process(struct process_root *root) {
	if (root->phase != ProcessRequested || stop_process_ipc() != ProcessIpcStopped) return;
#ifdef IPM_APPLICATION_SHARE
	if (!root->share.closed || !ipm_ea01_disconnect(&root->offer)) return;
#endif
	if (root->rights || root->thread_rights || root->control_rights ||
	    root->destroy_rights != ProcessDestroy || root->destroy_holder.id != 4 ||
	    root->destroy_holder.generation != 1 || !process_pair(root, ThreadStopped) ||
	    (root->rules->no_destroy & (1u << IpmPrincipal))) return;
	const size_t last = root->state.count - 2;
	const ipm_fact_t *child = &root->state.facts[last];
	const ipm_fact_t *thread = child + 1;
	for (size_t i = 0; i < last; i++) {
		const ipm_fact_t *fact = &root->state.facts[i];
		for (size_t j = 0; j < 3; j++)
			if (same_ref(fact->links[j], child->ref) || same_ref(fact->links[j], thread->ref)) return;
	}

	ipm_certificates_t next = {0};
	if (!ipm_certify(&next, root->state.facts, last, root->state.rule) ||
	    ipm_boot_check_candidate(root->rules, &root->state, &next) != IpmPolicyPass ||
	    call3(ConfirmProcessStop, root->epoch, root->template.id, root->template.generation) != 0 ||
	    !release_process_sender(root)) return;
	root->destroy_rights = 0;
	root->phase = ProcessDestroyed;
	root->state = next;
	static const char done[] = "IPM application record retired\n";
	call(Console, (uintptr_t)done, sizeof(done) - 1);
}

/* 強制停止を規則の可否に依存させない。停止を再確認できなければ記録は破棄しない。 */
static bool observe_process_exit(struct process_root *root) {
	if (root->phase != ProcessRunning || !process_pair(root, ThreadRunning)) return false;
	root->phase = ProcessUnknown;
	root->control_rights = 0;
#ifdef IPM_APPLICATION_SHARE
	if (!ipm_ea01_disconnect(&root->offer)) return false;
#endif
	/* 実行停止の確認と受領の確定を分け、回収中は主体記録を残す。 */
	const enum process_ipc_stop ipc = stop_process_ipc();
	if (ipc == ProcessIpcFailed ||
	    call3(ConfirmProcessStop, root->epoch, root->template.id, root->template.generation) != 0)
		return false;

	ipm_certificates_t next = {0};
	if (!certify_process_stop(root, true, &next) ||
	    ipm_boot_check_candidate(root->rules, &root->state, &next) != IpmPolicyPass) return false;
	root->state = next;
	root->phase = ProcessRequested;
	if (ipc == ProcessIpcStopped) retire_process(root);
	return true;
}

#endif
