/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

ea_policy_result_t ea_ipm_Ops_add_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->value > 20u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_add_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	const ea_ipm_Logical_t item = {request->value};
	ea_ipm_LogicalRef_t created;
	if (ea_ipm_Logical_create(transition, &item, &created) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_duo_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_duo_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	const ea_ipm_Logical_t first = {request->value};
	const ea_ipm_Logical_t second = {request->index};
	ea_ipm_LogicalRef_t left;
	ea_ipm_LogicalRef_t right;
	if (ea_ipm_Logical_create(transition, &first, &left) != Ok)
		return Error;
	if (ea_ipm_Logical_create(transition, &second, &right) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_set_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	return ea_authority_check(ctx, ea_ipm_Logical_ref_erase(ref), 2u);
}

ea_policy_result_t ea_ipm_Ops_set_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	const ea_ipm_Logical_t item = {request->value};
	if (ea_ipm_Logical_update(transition, ref, &item) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_put_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_put_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t first;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 0u, &first) != Ok)
		return Error;
	const ea_ipm_Logical_t next = {11u};
	if (ea_ipm_Logical_update(transition, first, &next) != Ok)
		return Error;

	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	const ea_ipm_Logical_t item = {request->value};
	if (ea_ipm_Logical_update(transition, ref, &item) != Ok)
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
	/* 試験用の状態 15 は書込み可能だが照会では非公開とする。 */
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(ea_context_before(ctx), ref, &item) != Ok)
		return Error;
	if (item.state == 15u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_get_query(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, uint64_t *value)
{
	ea_ipm_LogicalRef_t ref;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &ref) != Ok)
		return Error;
	const ea_object_ref_t identity = ea_ipm_Logical_ref_erase(ref);
	ea_ipm_LogicalRef_t checked;
	if (ea_ipm_Logical_ref_check(ea_context_before(ctx), identity, &checked) != Ok)
		return Error;
	if (!ea_ipm_LogicalRef_equal(ref, checked))
		return Error;
	if (!ea_object_ref_equal(identity, ea_ipm_Logical_ref_erase(checked)))
		return Error;

	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(ea_context_before(ctx), checked, &item) != Ok)
		return Error;
	*value = item.state;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_bound_constraint(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	if (request->value > 15u)
		return Reject;
	return Pass;
}

/* 先頭の論理対象を設定として扱う。監査対象の端点に含まれなくても制約を適用する。 */
ea_policy_result_t ea_ipm_Ops_audit_setting_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_EdgeAudit_count(ea_context_after(ctx), NULL, NULL, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_ipm_LogicalRef_t setting;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_ref_at(ea_context_after(ctx), 0u, &setting) != Ok)
		return Error;
	if (ea_ipm_Logical_read(ea_context_after(ctx), setting, &item) != Ok)
		return Error;
	if (item.state == 14u)
		return Reject;
	return Pass;
}

/* 試験用の関係が残る間は、先頭の辺の終点を状態14にできない。 */
ea_policy_result_t ea_ipm_Ops_endpoint_constraint(const ea_context_t *ctx)
{
	uint64_t count = 0u;
	if (ea_ipm_Edge_count(ea_context_after(ctx), NULL, NULL, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_ipm_EdgeRef_t edge;
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_Edge_t attrs;
	if (ea_ipm_Edge_ref_at(ea_context_after(ctx), NULL, NULL, 0u, &edge, &source, &target, &attrs) != Ok)
		return Error;

	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(ea_context_after(ctx), target, &item) != Ok)
		return Error;
	if (item.state == 14u)
		return Reject;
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
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), 0u, &first) != Ok)
		return Error;
	bool present = false;
	if (ea_ipm_Logical_exists(ea_context_after(ctx), first, &present) != Ok)
		return Error;
	if (!present)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_capacity_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Logical_count(state, &count) != Ok)
		return Error;
	if (count > 2u)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_tie_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_tie_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_EdgeRef_t edge;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->value, &target) != Ok)
		return Error;

	const ea_ipm_Edge_t attrs = {1u};
	if (ea_ipm_Edge_link(transition, source, target, &attrs, &edge) != Ok)
		return Error;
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
	ea_ipm_LogicalRef_t target;
	ea_ipm_EdgeAuditRef_t edge;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->value, &target) != Ok)
		return Error;

	const ea_ipm_EdgeAudit_t attrs = {11u};
	if (ea_ipm_EdgeAudit_link(transition, source, target, &attrs, &edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_own_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_own_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_EdgeOwnerRef_t edge;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->value, &target) != Ok)
		return Error;

	const ea_ipm_EdgeOwner_t attrs = {3u};
	if (ea_ipm_EdgeOwner_link(transition, source, target, &attrs, &edge) != Ok)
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
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_EdgeRef_t edge;
	ea_ipm_Edge_t attrs;
	if (ea_ipm_Edge_ref_at(ea_context_before(ctx), NULL, NULL, request->index,
			      &edge, &source, &target, &attrs) != Ok)
		return Error;
	if (ea_ipm_Edge_unlink(transition, edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_rev_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_rev_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_EdgeRef_t edge;
	ea_ipm_Edge_t attrs;
	if (ea_ipm_Edge_ref_at(ea_context_before(ctx), NULL, NULL, request->index,
			      &edge, &source, &target, &attrs) != Ok)
		return Error;
	const ea_ipm_Edge_t next = {request->value};
	if (ea_ipm_Edge_update(transition, edge, &next) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_links_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Edge_count(state, NULL, NULL, &count) != Ok)
		return Error;
	if (count > 2u)
		return Reject;
	if (count == 0u)
		return Pass;

	ea_ipm_LogicalRef_t source;
	ea_ipm_LogicalRef_t target;
	ea_ipm_EdgeRef_t edge;
	ea_ipm_Edge_t attrs;
	if (ea_ipm_Edge_ref_at(state, NULL, NULL, 0u, &edge, &source, &target, &attrs) != Ok)
		return Error;
	if (ea_ipm_Edge_count(state, &source, &target, &count) != Ok)
		return Error;
	if (count == 0u || attrs.state > 10u)
		return Reject;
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

ea_policy_result_t ea_ipm_Ops_via_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_via_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_WatchRef_t watch;
	if (ea_ipm_Watch_ref_at(ea_context_before(ctx), 0u, &watch) != Ok)
		return Error;
	ea_ipm_LogicalRef_t target;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &target) != Ok)
		return Error;
	const ea_ipm_Watch_t attrs = {request->value, target};
	if (ea_ipm_Watch_update(transition, watch, &attrs) != Ok)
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

ea_policy_result_t ea_ipm_Ops_watch_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;
	if (ea_ipm_Watch_count(state, &count) != Ok)
		return Error;
	if (count == 0u)
		return Pass;

	ea_ipm_WatchRef_t ref;
	if (ea_ipm_Watch_ref_at(state, 0u, &ref) != Ok)
		return Error;
	ea_ipm_LogicalRef_t target;
	if (ea_ipm_Logical_ref_at(state, 0u, &target) != Ok)
		return Error;
	ea_ipm_Watch_t watch = {0u, target};
	if (ea_ipm_Watch_read(state, ref, &watch) != Ok)
		return Error;
	ea_ipm_Logical_t item = {0u};
	if (ea_ipm_Logical_read(state, watch.target, &item) != Ok)
		return Error;
	if (watch.state != item.state)
		return Reject;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_pin_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_pin_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_WatchRef_t target;
	if (ea_ipm_Logical_ref_at(ea_context_before(ctx), request->index, &source) != Ok)
		return Error;
	if (ea_ipm_Watch_ref_at(ea_context_before(ctx), 0u, &target) != Ok)
		return Error;

	ea_ipm_WatchLinkRef_t edge;
	const ea_ipm_WatchLink_t attrs = {request->value};
	if (ea_ipm_WatchLink_link(transition, source, target, &attrs, &edge) != Ok)
		return Error;
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_pop_authorize(const ea_context_t *ctx, const ea_ipm_Request_t *request)
{
	return Pass;
}

ea_policy_result_t ea_ipm_Ops_pop_transition(
	const ea_context_t *ctx, const ea_ipm_Request_t *request, ea_transition_t *transition)
{
	ea_ipm_LogicalRef_t source;
	ea_ipm_WatchRef_t target;
	ea_ipm_WatchLinkRef_t edge;
	ea_ipm_WatchLink_t attrs;
	if (ea_ipm_WatchLink_ref_at(ea_context_before(ctx), NULL, NULL, 0u,
				    &edge, &source, &target, &attrs) != Ok)
		return Error;

	uint64_t count = 0u;
	if (ea_ipm_WatchLink_count(ea_context_before(ctx), NULL, &target, &count) != Ok)
		return Error;
	if (count != 1u || attrs.state != request->value)
		return Reject;
	if (ea_ipm_WatchLink_unlink(transition, edge) != Ok)
		return Error;
	return Pass;
}
