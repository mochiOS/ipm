/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PROCESS_CONTROL_H
#define IPM_PROCESS_CONTROL_H

/* この構成では生成した主体を末尾に一つだけ登録する。 */
static bool process_target(const struct process_root *root, ipm_cbor_span_t arguments) {
	ipm_cbor_reader_t reader = {.buf = arguments.data, .len = arguments.len};
	ipm_ea01_ref_t target;
	uint64_t count;
	if (!root->state.count || !arguments.data || ipm_cbor_read_array(&reader, &count) != IpmCborOk ||
	    count != 1 || !read_ref(&reader, &target) || ipm_cbor_finish(&reader) != IpmCborOk) return false;
	const ipm_fact_t *child = &root->state.facts[root->state.count - 1];
	return target.id == ApplicationPrincipal && target.generation == 1 &&
	       child->kind == IpmPrincipal && child->state == IpmActive && same_ref(child->ref, target);
}

static bool process_operation(ipm_cbor_span_t name, const char *expected, size_t size) {
	return name.data && name.len == size && !memcmp(name.data, expected, size);
}

static ipm_ea01_result_t control_process(struct process_root *root, const ipm_ea01_submit_t *submit) {
	static const char suspend[] = "::ea::core::execution_suspend";
	static const char terminate[] = "::ea::core::process_terminate";
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (root->control_rights != ProcessControl || root->control.closed || submit->delegated ||
	    !submit->serial || submit->version != 1 || !same_ref(submit->principal, root->holder) ||
	    !process_target(root, submit->arguments)) return denied;

	const bool ending = process_operation(submit->operation, terminate, sizeof(terminate) - 1);
	if (!ending && !process_operation(submit->operation, suspend, sizeof(suspend) - 1)) return denied;
	if (root->phase != ProcessRunning && !(ending && root->phase == ProcessSuspended)) return denied;

	ipm_certificates_t next = {0};
	ipm_fact_t facts[IpmInvariantCapacity];
	memcpy(facts, root->state.facts, root->state.count * sizeof(*facts));
	if (ending) facts[root->state.count - 1].state = IpmRetiring;
	const ipm_observation_t view = {.request = submit};
	if (!ipm_certify(&next, facts, root->state.count, root->state.rule) ||
	    ipm_boot_check_request(root->rules, &root->state, &next, &view) != IpmPolicyPass) return denied;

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
	if (root->phase != ProcessRequested || root->rights || root->thread_rights || root->control_rights ||
	    root->destroy_rights != ProcessDestroy || root->destroy_holder.id != 4 ||
	    root->destroy_holder.generation != 1 || !root->state.count ||
	    (root->rules->no_destroy & (1u << IpmPrincipal))) return;
	if (process_ipc.bound && !ipm_ipc_stop(&process_ipc)) return;
	const size_t last = root->state.count - 1;
	const ipm_fact_t *child = &root->state.facts[last];
	if (child->ref.id != ApplicationPrincipal || child->ref.generation != 1 ||
	    child->kind != IpmPrincipal || child->state != IpmRetiring) return;
	for (size_t i = 0; i < last; i++) {
		const ipm_fact_t *fact = &root->state.facts[i];
		for (size_t j = 0; j < 3; j++)
			if (same_ref(fact->links[j], child->ref)) return;
	}

	ipm_certificates_t next = {0};
	if (!ipm_certify(&next, root->state.facts, last, root->state.rule) ||
	    ipm_boot_check_candidate(root->rules, &root->state, &next) != IpmPolicyPass ||
	    call3(ConfirmProcessStop, root->epoch, root->template.id, root->template.generation) != 0) return;
	root->destroy_rights = 0;
	root->phase = ProcessDestroyed;
	root->state = next;
	static const char done[] = "IPM application record retired\n";
	call(Console, (uintptr_t)done, sizeof(done) - 1);
}

#endif
