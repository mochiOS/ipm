/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_gen_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_gen_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	const ea_ipm_Logical_t item = {request->value};
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_create(transition, &item, &ref) != Ok)
		return Error;

	const ea_ipm_Watch_t holder = {0u, ref};
	ea_ipm_WatchRef_t watch;
	if (ea_ipm_Watch_create(transition, &holder, &watch) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_use_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_use_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_WatchRef_t watch;
	ea_ipm_LogicalRef_t target;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &target) != Ok)
		return Error;
	const ea_ipm_Watch_t attrs = {request->value, target};
	if (ea_ipm_Watch_create(transition, &attrs, &watch) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_zap_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_zap_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_WatchRef_t watch;
	if (ea_ipm_Watch_ref_at(ea_context_before(ctx), 0u, &watch) != Ok)
		return Error;
	if (ea_ipm_Watch_destroy(transition, watch) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_cut_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_cut_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_WatchRef_t watch;
	if (ea_ipm_Watch_ref_at(ea_context_before(ctx), 0u, &watch) != Ok)
		return Error;
	if (ea_ipm_Watch_destroy(transition, watch) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_del_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_del_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	if (ea_ipm_Logical_destroy(transition, ref) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_get_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_get_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	*value = count;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_preserve_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(ea_context_before(ctx), &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_ipm_LogicalRef_t first;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 0u, &first) != Ok)
		return Error;
	if (ea_ipm_Logical_read(ea_context_before(ctx), first, &item) != Ok)
		return Error;
	bool present = false;
	if (ea_ipm_Logical_exists(ea_context_after(ctx), first, &present) != Ok)
		return Error;
	if (item.state == 12u && !present)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_single_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count > 1u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_aud_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_aud_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_WatchRef_t target;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;
	if (ea_ipm_Watch_ref_at(ea_context_before(ctx), 0u, &target) != Ok)
		return Error;

	ea_ipm_AuditRef_t edge;
	const ea_ipm_Audit_t attrs = {request->value};
	if (ea_ipm_Audit_link(transition, source, target, &attrs, &edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_dep_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_dep_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;

	ea_ipm_WaitRef_t edge;
	const ea_ipm_Wait_t attrs = {request->value};
	if (ea_ipm_Wait_link(transition, source, source, &attrs, &edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_off_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_off_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_WaitRef_t edge;
	ea_ipm_Wait_t attrs;
	if (ea_ipm_Wait_ref_at(ea_context_before(ctx), NULL, NULL, request->index,
			      &edge, &source, &target, &attrs) != Ok)
		return Error;
	if (ea_ipm_Wait_unlink(transition, edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_pin_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_pin_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_WatchRef_t source;
	if (ea_ipm_Watch_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;

	ea_ipm_GuardRef_t edge;
	const ea_ipm_Guard_t attrs = {request->value};
	if (ea_ipm_Guard_link(transition, source, source, &attrs, &edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_rel_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_rel_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_WatchRef_t source;
	ea_ipm_WatchRef_t target;
	ea_ipm_GuardRef_t edge;
	ea_ipm_Guard_t attrs;
	if (ea_ipm_Guard_ref_at(ea_context_before(ctx), NULL, NULL, request->index,
			      &edge, &source, &target, &attrs) != Ok)
		return Error;
	if (ea_ipm_Guard_unlink(transition, edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_end_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_end_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	if (ea_ipm_Logical_destroy(transition, ref) != Ok)
		return Error;
	return Pass;
}
