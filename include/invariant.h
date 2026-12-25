/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_INVARIANT_H
#define IPM_INVARIANT_H

#include "ea01_dispatch.h"

#define IpmInvariantCapacity 16u

/* 規則に公開する射影。証票や評価の進行状態は含めない。 */
typedef struct ipm_fact {
	ipm_ea01_ref_t ref;
	uint64_t kind;
	uint64_t state;
	ipm_ea01_ref_t links[3];
	bool exhausted;
} ipm_fact_t;

typedef struct ipm_observation ipm_observation_t;
typedef bool (*ipm_invariant_t)(ipm_observation_t *, const ipm_fact_t *);

const ipm_fact_t *ipm_observe(ipm_observation_t *view, ipm_ea01_ref_t ref);
const ipm_fact_t *ipm_enumerate(ipm_observation_t *view, uint64_t kind, size_t position);

/* EA の COUNT / AT に対応する射影上の戻り値。 */
typedef enum ipm_lookup_status {
	IpmLookupOk = 0,
	IpmLookupInvalid = 2,
	IpmLookupOutOfRange = 3,
	IpmLookupLimitExceeded = 5,
} ipm_lookup_status_t;

ipm_lookup_status_t ipm_count(ipm_observation_t *view, uint64_t kind, uint64_t *count);
ipm_lookup_status_t ipm_ref_at(ipm_observation_t *view, uint64_t kind, uint64_t position,
			      ipm_ea01_ref_t *ref);

typedef struct ipm_certificates {
	ipm_invariant_t rule;
	size_t count;
	ipm_fact_t facts[IpmInvariantCapacity];
	uint32_t dependencies[IpmInvariantCapacity];
	uint32_t cost[IpmInvariantCapacity];
} ipm_certificates_t;

/* 保護状態の所有者が直列化した区間でだけ使用する。 */
bool ipm_certify(ipm_certificates_t *current, const ipm_fact_t *facts, size_t count,
		 ipm_invariant_t rule);
bool ipm_certify_bounded(ipm_certificates_t *current, const ipm_fact_t *facts, size_t count,
			 ipm_invariant_t rule, uint32_t fuel);
void ipm_invalidate(ipm_certificates_t *current);

#endif
