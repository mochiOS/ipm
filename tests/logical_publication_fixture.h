/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_LOGICAL_PUBLICATION_FIXTURE_H
#define IPM_LOGICAL_PUBLICATION_FIXTURE_H

/* 試験イメージに固定した操作と引数。通信相手から変更値を受け取らない。 */
#ifdef IPM_TEST_REMOTE_REPAIR
enum { FixturePrincipal = RecoveryDomain };
static const ipm_cbor_span_t fixture_arguments = {pinned_arguments, sizeof(pinned_arguments)};
#else
enum { FixturePrincipal = 4 };
static const uint8_t repair_args[] = {0x82, 1, 8};
static const ipm_cbor_span_t fixture_arguments = {repair_args, sizeof(repair_args)};
#endif
static const uint8_t repair_name[] = "::ipm::Ops::put";
static const ipm_logical_stop_t *fixture_stop;
static ipm_eap1_status_session_t *fixture_session;

static bool fixture_closed(uint64_t epoch) {
	return fixture_stop && epoch == fixture_stop->query_control.generation &&
	       epoch == fixture_stop->effect_control.generation && ipm_boot_resume_closed(fixture_session, fixture_stop);
}

static bool fixture_repair(const ipm_ea01_submit_t *request, uint64_t epoch) {
	return fixture_closed(epoch) && request->serial == 1 && request->version == 1 &&
	       request->principal.id == FixturePrincipal && request->principal.generation == 1 &&
	       request->authority.id == 44 && request->authority.generation == epoch &&
	       request->operation.len == sizeof(repair_name) - 1 &&
	       !memcmp(request->operation.data, repair_name, request->operation.len) &&
	       request->arguments.len == fixture_arguments.len &&
	       !memcmp(request->arguments.data, fixture_arguments.data, fixture_arguments.len);
}

#ifdef IPM_TEST_REMOTE_REPAIR
static bool repaired_values(const ipm_certificates_t *current) {
	bool first = false, second = false;
	for (size_t i = 0; i < current->count; i++) {
		const ipm_fact_t *fact = &current->facts[i];
		if (fact->ref.id == 32) first = fact->state == 11;
		if (fact->ref.id != 95 || fact->state > 9) continue;
		char message[] = "IPM: repaired object 95 value=0\n";
		message[sizeof(message) - 3] = (char)('0' + fact->state);
		call(Console, (uintptr_t)message, sizeof(message) - 1);
		second = true;
	}
	return first && second;
}

/* 修復後の全件検査と封印に成功しても、再開の認可がなければ公開要求を作れない。 */
static void check_repaired_closure(ipm_effect_store_t *store, ipm_logical_repair_t *contract,
				    ipm_eap1_status_session_t *session, const ipm_logical_stop_t *stop) {
	ipm_resume_candidate_t candidate;
	if (contract->authorize_resume || contract->authorize_issue ||
	    ipm_boot_prepare_resume(store, 1, stop, &candidate) != IpmPolicyPass ||
	    ipm_boot_recheck_resume(store, &candidate) != IpmPolicyPass) finish(83);

	size_t length = 1;
	const uint64_t sequence = session->next_sequence;
	if (ipm_boot_begin_resume(store, &candidate, session, page, sizeof(page), &length) ||
	    length || session->next_sequence != sequence || session->publication_unknown ||
	    !logical_status(store, session, stop) || session->observed.published || store->issue_epoch ||
	    !ipm_boot_effect_stopped(store) || ipm_boot_query_current(store, store->version)) finish(84);

	static const char message[] = "IPM: repaired candidate sealed; separate resume authority required\n";
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}

/* 認証済みの通知先が同じ停止記録に対して一度だけ申請する。 */
static void test_remote_repair(uint64_t size, ipm_effect_store_t *store, ipm_logical_repair_t *contract,
			       ipm_eap1_status_session_t *session) {
	ipm_logical_stop_t stop;
	if (logical_notice.phase != NoticeConfirmed || store->repair_serial ||
	    !matches_notice(TestRepair, size, store, session, &stop) ||
	    stop.targets != ((UINT64_C(1) << 63) | 1) ||
	    stop.query_control.generation != 1 || stop.effect_control.generation != 1) {
		deny_receipt();
		return;
	}

	const ipm_ea01_submit_t request = {
		.operation = {repair_name, sizeof(repair_name) - 1}, .version = 1,
		.arguments = contract->arguments, .serial = 1,
		.principal = {ipm_read_le64(mailbox), ipm_read_le64(mailbox + 8)}, .authority = {44, 1}};
	uint8_t digest[32];
	fixture_stop = &stop;
	fixture_session = session;
	contract->closed = fixture_closed;
	contract->authorize = fixture_repair;
	const ipm_policy_result_t result = ipm_boot_repair(store, 1, &stop, &request);
	contract->authorize = NULL;
	if (result != IpmPolicyPass || !repaired_values(&store->current) ||
	    store->version != stop.version + 1 || store->repair_serial != 1 ||
	    !ipm_boot_read_stop(store, &stop) || !ipm_boot_measure_stop(store, &stop, digest) ||
	    !memcmp(digest, logical_notice.digest, 32) || !logical_status(store, session, &stop) ||
	    session->observed.published || !ipm_boot_effect_stopped(store) ||
	    ipm_boot_query_current(store, store->version)) finish(77);

	/* 修復で生じた別の停止記録に受領済みの通知を流用しない。 */
	if (remember_stop(digest) || logical_notice.phase != NoticeConfirmed ||
	    !memcmp(digest, logical_notice.digest, sizeof(digest))) finish(85);
	check_repaired_closure(store, contract, session, &stop);
	contract->closed = NULL;
	fixture_stop = NULL;
	fixture_session = NULL;

	notice_frame(mailbox, TestRepaired, logical_notice.digest);
	if (call(Send, RecoveryPort, NoticeSize)) finish(78);
}
#else
static bool fixture_generation(const ipm_resume_candidate_t *candidate) {
	if (candidate->old_epoch == 1 && candidate->new_epoch == 2)
		return candidate->stop.query_ack == 3 && candidate->stop.effect_ack == 23;
#ifdef IPM_TEST_LOGICAL_ISSUE
	if (candidate->old_epoch == 2 && candidate->new_epoch == 3)
		return candidate->stop.query_ack == 4 && candidate->stop.effect_ack == 25;
#endif
	return false;
}

static bool fixture_resume(const ipm_resume_candidate_t *candidate) {
	return fixture_closed(candidate->old_epoch) && fixture_generation(candidate) &&
	       candidate->repair_serial == 1 && candidate->stop.targets == ((UINT64_C(1) << 63) | 1);
}

#ifdef IPM_TEST_LOGICAL_ISSUE
static ipm_logical_issue_t successors[2];

static bool fixture_issue(const ipm_resume_candidate_t *candidate) {
	return ipm_boot_resume_published(fixture_session, candidate) && fixture_generation(candidate);
}
#endif

static void test_logical_publication(ipm_effect_store_t *store, ipm_logical_repair_t *contract,
				     ipm_eap1_status_session_t *session, ipm_logical_stop_t *stop) {
	fixture_stop = stop;
	fixture_session = session;
	contract->closed = fixture_closed;
	contract->authorize = fixture_repair;
	contract->authorize_resume = fixture_resume;
	const uint64_t epoch = stop->query_control.generation;
	const ipm_ea01_submit_t request = {
		.operation = {repair_name, sizeof(repair_name) - 1}, .version = 1,
		.arguments = {repair_args, sizeof(repair_args)}, .serial = 1,
		.principal = {4, 1}, .authority = {44, epoch}};
	if (ipm_boot_repair(store, epoch, stop, &request) != IpmPolicyPass) finish(60);

	uint8_t digest[32];
	if (!ipm_boot_read_stop(store, stop) || !ipm_boot_measure_stop(store, stop, digest) ||
	    !logical_status(store, session, stop)) finish(61);
	ipm_resume_candidate_t candidate;
	if (ipm_boot_prepare_resume(store, epoch, stop, &candidate) != IpmPolicyPass) finish(62);
	size_t size;
	if (!ipm_boot_begin_resume(store, &candidate, session, page, sizeof(page), &size)) finish(63);
	uint64_t received = call(LogicalPublish, size, 0);
#if defined(IPM_TEST_LOGICAL_LOSS) || defined(IPM_TEST_LOGICAL_CUTOFF)
	/* 要求は本物の mBoot に届け、返ったフレームだけを破棄する。 */
	if (!received || received > StatusFrameLimit) finish(66);
	memset(page, 0, received);
	received = 0;
#endif
#ifdef IPM_TEST_LOGICAL_CUTOFF
	if (!ipm_boot_withdraw_resume(store, &candidate, session, page, sizeof(page), &size)) finish(70);
	received = call(LogicalPublish, size, 0);
#ifdef IPM_TEST_CLOSE_LOSS
	if (!received || received > StatusFrameLimit) finish(72);
	memset(page, 0, received);
	received = 0;
	static const char lost[] = "IPM: both replies discarded\n";
	call(Console, (uintptr_t)lost, sizeof(lost) - 1);
#endif
	if (!finish_logical_withdraw(store, &candidate, session, received) || session->publication_unknown ||
	    !session->observed.gate_closed || ipm_boot_adopt_resume(store, &candidate, session)) finish(71);
#else
#ifdef IPM_TEST_LOGICAL_ISSUE
	if (epoch != 1 && epoch != 2) finish(73);
	ipm_logical_issue_t *successor = &successors[epoch - 1];
	contract->authorize_issue = fixture_issue;
	if (!finish_logical_resume(store, &candidate, session, received, successor) ||
	    !ipm_boot_query_current(store, store->version) || ipm_boot_effect_stopped(store)) finish(73);
	successor->contract.authorize_issue = NULL;
	successor->contract.authorize_resume = NULL;
	successor->contract.authorize = NULL;
	successor->contract.closed = NULL;
	fixture_stop = NULL;
	fixture_session = NULL;
	return;
#else
	if (!finish_logical_resume(store, &candidate, session, received, NULL)) finish(63);
#endif
#ifdef IPM_TEST_LOGICAL_LOSS
	static const char resolved[] = "IPM: lost publication resolved by status\n";
	call(Console, (uintptr_t)resolved, sizeof(resolved) - 1);
#endif
#endif
	if (store->issue_epoch != 2 || store->version != stop->version + 1 ||
	    !ipm_boot_effect_stopped(store) || ipm_boot_query_current(store, store->version)) finish(64);

#ifndef IPM_TEST_LOGICAL_CUTOFF
	/* 一方の不一致で原本を壊さず、正しい組だけを照合できる。 */
	uint8_t measured[64];
	candidate.projection[0] ^= 1;
	if (verify_logical_resume(&candidate, measured)) finish(67);
	candidate.projection[0] ^= 1;
	candidate.issued ^= 1;
	if (verify_logical_resume(&candidate, measured)) finish(68);
	candidate.issued ^= 1;
	if (!verify_logical_resume(&candidate, measured) || memcmp(measured, candidate.digests, 64)) finish(69);

#endif
	/* 新世代の権限を発行せず再遮断し、直近の公開記録だけが残ることを確認する。 */
	if (!ipm_boot_read_stop(store, stop) || !ipm_boot_measure_stop(store, stop, digest) ||
	    !logical_status(store, session, stop) || !session->observed.published ||
	    verify_logical_resume(&candidate, candidate.digests)) finish(65);
#ifdef IPM_TEST_LOGICAL_CUTOFF
	static const char message[] = "IPM: publication closed before status and retired without grants\n";
#else
	static const char message[] = "IPM: publication verified and retired at epoch 2\n";
#endif
	call(Console, (uintptr_t)message, sizeof(message) - 1);
}

#endif
#endif
