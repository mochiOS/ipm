/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <effect.h>

/* 試験の再登録は初代のサービス一件だけ。受信権限とは別の権限を要求する。 */
ea_policy_result_t ea_contract_Rules_renewal_invariant(const ea_state_t *state)
{
	uint64_t count = 0u;

	ea_contract_RenewalServiceRef_t service_ref;
	ea_contract_RenewalService_t service = {0u};
	if (ea_contract_RenewalService_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	if (ea_contract_RenewalService_ref_at(state, 0u, &service_ref) != Ok)
		return Error;
	if (ea_contract_RenewalService_read(state, service_ref, &service) != Ok)
		return Error;
	if (service.state != 20u)
		return Reject;

	ea_contract_RenewalGenerationRef_t generation_ref;
	ea_contract_RenewalGeneration_t generation = {0u};
	if (ea_contract_RenewalGeneration_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	if (ea_contract_RenewalGeneration_ref_at(state, 0u, &generation_ref) != Ok)
		return Error;
	if (ea_contract_RenewalGeneration_read(state, generation_ref, &generation) != Ok)
		return Error;
	if (generation.state != 1u)
		return Reject;

	ea_contract_RenewalHolderRef_t holder_ref;
	ea_contract_RenewalHolder_t holder = {0u};
	if (ea_contract_RenewalHolder_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	if (ea_contract_RenewalHolder_ref_at(state, 0u, &holder_ref) != Ok)
		return Error;
	if (ea_contract_RenewalHolder_read(state, holder_ref, &holder) != Ok)
		return Error;
	if (holder.state != 1u)
		return Reject;

	ea_contract_RenewalAuthorityRef_t authority_ref;
	ea_contract_RenewalAuthority_t authority = {0u};
	if (ea_contract_RenewalAuthority_count(state, &count) != Ok)
		return Error;
	if (count != 1u)
		return Reject;
	if (ea_contract_RenewalAuthority_ref_at(state, 0u, &authority_ref) != Ok)
		return Error;
	if (ea_contract_RenewalAuthority_read(state, authority_ref, &authority) != Ok)
		return Error;
	if (authority.state != 22u)
		return Reject;
	return Pass;
}
