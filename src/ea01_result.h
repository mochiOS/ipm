/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_RESULT_H
#define IPM_EA01_RESULT_H

#include "ea01_dispatch.h"

static inline ipm_ea01_result_t ipm_normalize_result(const ipm_ea01_result_t result) {
	if ((unsigned)result.reason <= IpmEa01ReasonUnsupported) {
		switch (result.phase) {
		case IpmEa01NotIssued:
			if (result.outcome == IpmEa01OutcomeFailure) return result;
			break;
		case IpmEa01Completed:
			if (result.outcome == IpmEa01OutcomeSuccess ||
			    result.outcome == IpmEa01OutcomeFailure) return result;
			break;
		case IpmEa01InProgress:
		case IpmEa01IssuedUnknown:
			if (result.outcome == IpmEa01OutcomeNone) return result;
			break;
		default: break;
		}
	}
	return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone,
				  IpmEa01ReasonResultUnavailable};
}

/* 発行先が未発行を確定しても、受理済みの要求は失敗として終える。 */
static inline ipm_ea01_result_t ipm_accepted_result(ipm_ea01_result_t result) {
	result = ipm_normalize_result(result);
	if (result.phase == IpmEa01NotIssued) result.phase = IpmEa01Completed;
	return result;
}

#endif
