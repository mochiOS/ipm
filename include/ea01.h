/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_EA01_H
#define IPM_EA01_H

typedef enum ipm_ea01_kind {
	IpmEa01Submit = 1,
	IpmEa01Status = 2,
	IpmEa01ControlStop = 3,
	IpmEa01ControlStatus = 4,
	IpmEa01Reply = 5,
	IpmEa01Delegate = 6,
	IpmEa01Ack = 7,
} ipm_ea01_kind_t;

#endif // IPM_EA01_H
