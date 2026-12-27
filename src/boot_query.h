/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_QUERY_H
#define IPM_BOOT_QUERY_H

#include "boot_policy.h"
#include "eap1_status.h"
#include "query.h"
#include "issue_boundary.h"

const ipm_boot_query_t *ipm_boot_lookup(const ipm_boot_rules_t *rules, const ipm_ea01_submit_t *request);
bool ipm_boot_arguments(const ipm_boot_rules_t *rules, const ipm_boot_query_t *operation,
			const ipm_ea01_submit_t *request, ipm_boot_value_t *args);
ipm_policy_result_t ipm_boot_check_operation(const ipm_boot_rules_t *rules,
					    const ipm_boot_query_t *operation,
					    ipm_observation_t *view, const ipm_boot_value_t *args);

/* 起動時に登録する System の独立した照会・変更スコープ。 */
static const ipm_ea01_ref_t system_peer = {1, 1};
enum {
	BootOperationGeneration = 1,
	BootQueryAuthority = 19, BootQueryControl = 20, BootQueryScope = 21,
	BootEffectScope = 22, BootEffectAuthority = 23, BootEffectControl = 24,
	BootResumeState = 25, BootResumeProjection = 26,
	LogicalStatus = 0x4541012e
};

/* IPM の登録表にあるゲートと、その停止を担当する制御参照。 */
typedef struct ipm_resume_gate {
	ipm_ea01_ref_t gate, control;
} ipm_resume_gate_t;

/* 起動時に固定する内部契約。停止証拠は全影響範囲と同じ遮断世代を対象とする。 */
struct ipm_resume_candidate;
typedef struct ipm_logical_repair {
	const ipm_boot_rules_t *rules;
	const ipm_boot_query_t *operation;
	ipm_cbor_span_t arguments;
	uint64_t targets;
	uint64_t boot_epoch;
	const ipm_certificates_t *registry;
	ipm_ea01_scope_t *queries, *effects;
	struct ipm_logical_issue *history;
	const ipm_resume_gate_t *gates;
	size_t gate_count;
	const void *context;
	bool (*measure)(const uint8_t *, size_t, uint8_t *);
	uint64_t (*global_epoch)(const void *);
	bool (*seal_resume)(const struct ipm_resume_candidate *, uint8_t digests[64]);
	bool (*verify_resume)(const struct ipm_resume_candidate *, uint8_t digests[64]);
	bool (*authorize_issue)(const struct ipm_resume_candidate *);
	bool (*authorize_resume)(const struct ipm_resume_candidate *);
	bool (*closed)(uint64_t epoch);
	bool (*authorize)(const ipm_ea01_submit_t *request, uint64_t epoch);
} ipm_logical_repair_t;

/* 発行枠は起動中保持する。旧世代の停止結果は新しい枠から順にたどる。 */
typedef struct ipm_logical_issue {
	ipm_ea01_control_record_t controls[2];
	ipm_ea01_scope_t previous[2];
	struct ipm_logical_issue *older;
	ipm_resume_gate_t gates[2];
	ipm_logical_repair_t contract;
} ipm_logical_issue_t;

ipm_ea01_scope_t *ipm_boot_stopped_control(const ipm_logical_repair_t *contract, ipm_ea01_ref_t ref);

typedef struct ipm_effect_store {
	ipm_certificates_t current;
	uint64_t retired, issued;
	uint64_t version;
	uint64_t access;
	struct ipm_time_limit *limit;
	const ipm_logical_repair_t *repair;
	uint64_t issue_epoch, repair_epoch, repair_serial;
	uint64_t repair_boot_epoch, repair_query_ack, repair_effect_ack;
	uint64_t repair_index, repair_targets;
} ipm_effect_store_t;

/* 起動時に固定する委任専用の操作と対象。本人用の権限表からは取得しない。 */
typedef struct ipm_logical_delegation {
	struct ipm_clock *clock;
	const ipm_boot_rules_t *rules;
	const ipm_boot_query_t *operation;
	const ipm_query_t *query;
	const ipm_certificates_t *registry;
	ipm_effect_store_t *store;
	uint64_t targets;
} ipm_logical_delegation_t;

bool ipm_boot_delegation_valid(const ipm_logical_delegation_t *binding);
bool ipm_boot_delegable(const ipm_logical_delegation_t *binding, const ipm_ea01_submit_t *request);
void ipm_boot_delegate_effect(struct ipm_delegation *grant, const ipm_ea01_submit_t *request,
			      ipm_ea01_record_t *record);

/* 受信処理が保持する停止時点の記録。ACK の上限は照会と変更で独立する。 */
typedef struct ipm_logical_stop {
	uint64_t boot_epoch, version;
	uint32_t stop_revision;
	uint64_t repair_epoch, repair_serial, operation_index, targets;
	ipm_ea01_ref_t query_scope, effect_scope;
	ipm_ea01_ref_t query_control, effect_control;
	uint64_t query_ack, effect_ack;
	ipm_issue_boundary_t query_boundary, effect_boundary;
} ipm_logical_stop_t;

bool ipm_boot_bind_scopes(ipm_logical_repair_t *contract, ipm_ea01_scope_t *queries,
			  ipm_ea01_scope_t *effects);
bool ipm_boot_read_stop(ipm_effect_store_t *store, ipm_logical_stop_t *stop);
bool ipm_boot_measure_stop(ipm_effect_store_t *store, const ipm_logical_stop_t *notice,
			   uint8_t digest[32]);

/* 正準形式への変換だけを行う。停止・修復の証明は発行しない。 */
size_t ipm_boot_resume_projection(const ipm_logical_repair_t *contract, const ipm_logical_stop_t *stop,
				  const uint8_t digest[32], uint8_t *buffer, size_t capacity);

/* 検査済みの内部候補。権限や発行記録を新世代に引き継がない。 */
typedef struct ipm_resume_candidate {
	const ipm_effect_store_t *owner;
	uint64_t old_epoch, new_epoch, repair_serial;
	uint64_t retired, issued;
	ipm_logical_stop_t stop;
	uint8_t stop_digest[32];
	/* ゲート3行、空の許可表、再開2行。制御ページの1フレーム内に収める。 */
	uint8_t projection[256];
	size_t projection_size;
	uint8_t digests[64];
	ipm_eap1_deadline_t deadline;
	ipm_certificates_t state;
} ipm_resume_candidate_t;

size_t ipm_boot_resume_state(const ipm_resume_candidate_t *candidate, uint8_t *buffer, size_t capacity);

ipm_policy_result_t ipm_boot_prepare_resume(ipm_effect_store_t *store, uint64_t epoch,
					    const ipm_logical_stop_t *stop, ipm_resume_candidate_t *candidate);

/* 再検査は申請の認可や公開を行わない。一致しなかった候補は破棄する。 */
ipm_policy_result_t ipm_boot_recheck_resume(ipm_effect_store_t *store, ipm_resume_candidate_t *candidate);

bool ipm_boot_resume_closed(const ipm_eap1_status_session_t *session, const ipm_logical_stop_t *stop);
bool ipm_boot_confirm_stop(ipm_effect_store_t *store, const ipm_eap1_status_session_t *session,
			   const ipm_logical_stop_t *stop);

/* 公開の観測だけを行う。ローカルの遮断解除や権限の発行は別の手続きで行う。 */
bool ipm_boot_resume_published(const ipm_eap1_status_session_t *session, const ipm_resume_candidate_t *candidate);

/* 送信前に候補を再構築する。公開結果が判明するまでは次の要求を受け付けない。 */
bool ipm_boot_begin_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			   ipm_eap1_status_session_t *session, uint8_t *frame, size_t capacity, size_t *size);

/* 公開済みの版を取り込む。旧スコープは停止したまま、新たな発行は行わない。 */
bool ipm_boot_adopt_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			   const ipm_eap1_status_session_t *session);

bool ipm_boot_issue_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			   const ipm_eap1_status_session_t *session, ipm_logical_issue_t *reservation);

bool ipm_boot_withdraw_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			      ipm_eap1_status_session_t *session, uint8_t *frame, size_t capacity, size_t *size);

/* 応答を失った公開が既に閉じた場合、証票を移さず世代だけを退役させる。 */
bool ipm_boot_retire_resume(ipm_effect_store_t *store, const ipm_resume_candidate_t *candidate,
			    const ipm_eap1_status_session_t *session);

/* 受信処理の私有領域にだけ保持する。版が異なる場合は最新状態で再評価する。 */
typedef struct ipm_effect_candidate {
	const ipm_effect_store_t *owner;
	uint64_t version, retired, issued;
	ipm_certificates_t state;
} ipm_effect_candidate_t;

bool ipm_boot_register_repair(ipm_boot_rules_t *rules, ipm_cbor_span_t operation, uint64_t targets);
bool ipm_boot_bind_repair(ipm_effect_store_t *store, ipm_logical_repair_t *contract,
			  const ipm_boot_rules_t *rules, ipm_cbor_span_t name, uint64_t targets,
			  ipm_cbor_span_t arguments);
bool ipm_boot_query_current(ipm_effect_store_t *store, uint64_t version);
bool ipm_boot_snapshot(ipm_effect_store_t *store, ipm_effect_store_t *snapshot);
void ipm_boot_quarantine(ipm_effect_store_t *store);
bool ipm_boot_drain_closed(ipm_effect_store_t *store, const ipm_ea01_scope_t *scope);
/* 申請元に提示した停止記録を使う。受理時に最新の記録で置き換えない。 */
ipm_policy_result_t ipm_boot_repair(ipm_effect_store_t *store, uint64_t epoch, const ipm_logical_stop_t *stop,
				    const ipm_ea01_submit_t *request);
/* 閉鎖中の版を指定した再検査。成功しても再開の権限や通常の利用許可は発行しない。 */
ipm_policy_result_t ipm_boot_review_repaired(ipm_effect_store_t *store, uint64_t epoch, uint64_t version);

void ipm_boot_close_effect(ipm_effect_store_t *store);
bool ipm_boot_effect_stopped(const ipm_effect_store_t *store);

ipm_policy_result_t ipm_boot_prepare_effect(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
					   const ipm_ea01_submit_t *request, uint64_t targets,
					   ipm_effect_candidate_t *candidate);
ipm_policy_result_t ipm_boot_commit_effect(ipm_effect_store_t *store, ipm_effect_candidate_t *candidate);

ipm_policy_result_t ipm_boot_apply(const ipm_boot_rules_t *rules, ipm_effect_store_t *store,
				    const ipm_ea01_submit_t *request, uint64_t targets);

bool ipm_boot_system_query_current(const struct ipm_memory_policy *policy, const ipm_ea01_submit_t *request);

/* System 専用。出力が NULL なら送出前の再認可だけを行う。 */
ipm_ea01_reason_t ipm_boot_system_query(const struct ipm_memory_policy *policy,
					const ipm_certificates_t *state,
					const ipm_ea01_submit_t *request, ipm_query_value_t *out);

/* 呼出し元が固定した対象と版のもとで、認可済みの応答だけを構築する。 */
ipm_ea01_reason_t ipm_boot_query_read(const ipm_boot_rules_t *rules,
					const ipm_certificates_t *state,
					const ipm_ea01_submit_t *request, ipm_query_value_t *out);
bool ipm_boot_query_permits(const ipm_boot_rules_t *rules, const ipm_certificates_t *state,
			    const ipm_ea01_submit_t *request);

#endif
