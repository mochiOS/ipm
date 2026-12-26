/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MAPPING_DELIVERY_H
#define IPM_MAPPING_DELIVERY_H

#include "eap1_status.h"

enum mapping_delivery { DeliveryUnknown, DeliveryCancelled, DeliveryHandedOff };

/* 操作の引き渡しと停止完了は同じ STATUS 応答で確認する。 */
static inline enum mapping_delivery stopped_delivery(const ipm_eap1_status_reply_t *reply, uint64_t epoch) {
	const ipm_eap1_operation_t *operation = &reply->operation;
	if (reply->status != IpmEap1Ok || !epoch || operation->issue_epoch != epoch ||
	    !operation->stopping || !operation->stopped) return DeliveryUnknown;

	if (!operation->spent && operation->permit == 5) return DeliveryCancelled;
	if (operation->spent && operation->permit == 2) return DeliveryHandedOff;
	return DeliveryUnknown;
}

#endif
