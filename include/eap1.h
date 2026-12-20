/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_EAP1_H
#define IPM_EAP1_H

typedef enum ipm_eap1_kind {
	IpmEap1PlanRegister = 1,
	IpmEap1Execute = 2,
	IpmEap1CloseGate = 3,
	IpmEap1Status = 4,
	IpmEap1Observation = 5,
	IpmEap1Reply = 6,
	IpmEap1Publish = 7,
	IpmEap1StateStatus = 8,
	IpmEap1ViewAcquire = 9,
	IpmEap1ViewRelease = 10,
} ipm_eap1_kind_t;

typedef enum ipm_eap1_status {
	IpmEap1Ok = 0,
	IpmEap1Denied = 1,
	IpmEap1Invalid = 2,
	IpmEap1Conflict = 3,
	IpmEap1Limit = 4,
	IpmEap1Unknown = 5,
} ipm_eap1_status_t;

#endif // IPM_EAP1_H
