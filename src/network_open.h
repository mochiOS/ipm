/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_NETWORK_OPEN_H
#define IPM_NETWORK_OPEN_H

#include "ea01_dispatch.h"

enum { IpmDatagramLimit = 1200, IpmUdp = 17, IpmInbound = 1, IpmOutbound = 2 };

enum { IpmIPv4 = 4, IpmIPv6 = 6 };

typedef struct ipm_network_address {
	uint8_t family;
	uint8_t bytes[16];
} ipm_network_address_t;

bool ipm_network_address_valid(const ipm_network_address_t *);
bool ipm_network_address_equal(const ipm_network_address_t *, const ipm_network_address_t *);

/* 端点と停止枠は登録時に予約し、開設要求から経路や残量を指定させない。 */
typedef struct ipm_network_route {
	ipm_ea01_ref_t scope, owner, recipient, endpoint, adapter;
	uint64_t reference_epoch, packets, bytes;
	ipm_network_address_t address;
	uint16_t port;
	uint8_t direction;
} ipm_network_route_t;

typedef enum ipm_network_boundary {
	IpmNetworkCreate, IpmNetworkConfigure, IpmNetworkDisclose,
} ipm_network_boundary_t;

typedef struct ipm_network_open_policy {
	ipm_ea01_ref_t root;
	bool (*authorize)(void *, ipm_network_boundary_t, ipm_ea01_ref_t root,
			  const ipm_ea01_submit_t *, const ipm_network_route_t *);
	struct ipm_time_limit *limit;
	void *context;
} ipm_network_open_policy_t;

typedef struct ipm_network_registration {
	ipm_network_route_t route;
	ipm_network_open_policy_t policy;
	uint64_t charged_packets, charged_bytes;
	bool (*current)(const void *);
	bool active;
} ipm_network_registration_t;

bool ipm_network_valid_open(const ipm_network_open_policy_t *, ipm_ea01_ref_t endpoint);
bool ipm_network_open_request(const ipm_ea01_submit_t *);
ipm_ea01_result_t ipm_network_open(ipm_network_registration_t *, ipm_ea01_scope_t *, const ipm_ea01_submit_t *);
ipm_ea01_ref_t ipm_network_created(ipm_network_registration_t *, ipm_ea01_scope_t *,
				   const ipm_ea01_submit_t *, ipm_ea01_source_t);

#endif
