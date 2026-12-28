/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_NETWORK_ROUTE_H
#define IPM_NETWORK_ROUTE_H

#include "ea01_ref.h"
#include "network_open.h"

/* 開設後も同じ受付世代・主体・受取先に限って発行する。 */
static inline bool ipm_network_same_scope(const ipm_network_route_t *route, const ipm_ea01_scope_config_t *config) {
	return same_ref(route->scope, config->scope) && same_ref(route->owner, config->owner) &&
	       same_ref(route->recipient, config->recipient) && route->reference_epoch == config->reference_epoch;
}

/* 通常の閉鎖は登録した主体と端点に限定する。通信経路が変わっても旧端点の停止は妨げない。 */
static inline bool ipm_network_close_target(const ipm_network_registration_t *slot,
					    const ipm_ea01_scope_config_t *config,
					    ipm_ea01_ref_t endpoint, uint8_t direction) {
	return slot->active && slot->route.direction == direction &&
	       same_ref(slot->route.endpoint, endpoint) && ipm_network_same_scope(&slot->route, config);
}

/* 残量の引き下げは許す。登録した総量から消費済みの分を取り戻すことはできない。 */
static inline bool ipm_network_within_budget(const ipm_network_registration_t *slot, uint64_t packets, uint64_t bytes) {
	return packets <= slot->route.packets && slot->charged_packets <= slot->route.packets - packets &&
	       bytes <= slot->route.bytes && slot->charged_bytes <= slot->route.bytes - bytes;
}

/* 発行枠を保持し、送信の引き渡しまたは受信の開示を確定する直前に一度だけ呼ぶ。 */
static inline void ipm_network_charge(ipm_network_registration_t *slot, uint64_t *packets, uint64_t *bytes,
				      uint64_t length) {
	--*packets;
	*bytes -= length;
	slot->charged_packets++;
	slot->charged_bytes += length;
}

#endif
