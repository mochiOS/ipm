/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 新しい通番で旧内容を送る。応答喪失やフレーム形式の誤りは拒否証拠にしない。 */
static void require_denied(ipm_eap1_status_session_t *session, ipm_eap1_kind_t kind,
			   const uint8_t *bytes, size_t length) {
	size_t size;
	ipm_eap1_status_reply_t reply;
	const ipm_cbor_span_t payload = {bytes, length};
	if (ipm_eap1_command_begin(session, kind, payload, page, sizeof(page), &size) != IpmEap1StatusOk ||
	    !exchange_control(session, size, &reply) || reply.status != IpmEap1Denied) finish(61);
}

static void reject_old_execution(ipm_eap1_status_session_t *session, uint8_t operation) {
	const uint8_t old = (uint8_t)permit.epoch;
	uint8_t execute[] = {0x86, 0x82, operation, old, 1, old, 0xf6, 0xf6, 0xf6};
	require_denied(session, IpmEap1Execute, execute, sizeof(execute));
	execute[5] = mapping_epoch;
	require_denied(session, IpmEap1Execute, execute, sizeof(execute));
}

static void check_retired_mapping(ipm_eap1_status_session_t *session, ipm_eap1_kind_t stage) {
	if (mapping_epoch != successor.epoch) return;

	require_denied(session, IpmEap1PlanRegister, retired_plan, retired_length);
	reject_old_execution(session, (uint8_t)permit.operation.id);
#if IPM_MAPPING_LIMIT > 1
	/* 先頭と障害対象の両方を再提示する。障害は登録前と引き渡し後の二通り。 */
	reject_old_execution(session, (uint8_t)(permit.operation.id + 1));
#endif

	const uint8_t old = (uint8_t)permit.epoch;
	uint8_t close[] = {0x84, 0x82, (uint8_t)permit.reservation.id, old, 0x82, 2, 1, old, MappingRevoked};
	require_denied(session, IpmEap1CloseGate, close, sizeof(close));
	close[7] = mapping_epoch;
	require_denied(session, IpmEap1CloseGate, close, sizeof(close));

	ipm_eap1_status_reply_t reply;
	if (!operation_status(session, &reply) ||
	    !ipm_eap1_operation_confirmed(&reply, stage, mapping_epoch)) finish(62);

	static const char reserved[] = "EA recovery: retired requests denied; new permit reserved\n";
	static const char spent[] = "EA recovery: retired requests denied; new permit spent\n";
	if (stage == IpmEap1PlanRegister) call(Console, (uintptr_t)reserved, sizeof(reserved) - 1);
	else call(Console, (uintptr_t)spent, sizeof(spent) - 1);
}
