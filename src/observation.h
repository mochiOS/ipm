/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_OBSERVATION_H
#define IPM_OBSERVATION_H

#include "invariant.h"

/* 検査中の状態と残りの燃料は IPM 内だけで共有する。 */
struct ipm_observation {
	const ipm_certificates_t *candidate;
	const ipm_certificates_t *before;
	struct ipm_boot_change *change;
	uint32_t reads;
	uint32_t remaining;
	bool fault;
};

#endif
