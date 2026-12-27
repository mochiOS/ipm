/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_BOOT_LINK_H
#define IPM_BOOT_LINK_H

#include "boot_modules.h"
#include "cbor.h"
#include <stdbool.h>

/* 追加登録できる変更操作を一つに限定する。実行権限は別途検査する。 */
ipm_boot_result_t ipm_check_boot_operation(const uint8_t *image, size_t size,
					   const struct ipm_certificates *initial,
					   struct ipm_boot_rules *rules, const char *operation);

struct ipm_memory_policy;
typedef struct ipm_boot_object {
	ipm_cbor_span_t type;
	uint64_t id, state;
} ipm_boot_object_t;

typedef struct ipm_boot_profile {
	const char *operation;
	const ipm_boot_object_t *objects;
	size_t count;
} ipm_boot_profile_t;

ipm_boot_result_t ipm_bind_memory_modules(const uint8_t *image, size_t size,
					  struct ipm_memory_policy *policy,
					  struct ipm_boot_rules *rules, ipm_boot_profile_t profile);

enum { MaxBootModules = 64 };

typedef struct ipm_boot_module {
	ipm_cbor_span_t name;
	uint16_t version[3];
	bool imported;
	bool defines_value;
	const uint8_t *digest;
	ipm_cbor_reader_t definitions;
	uint64_t imports;
	ipm_cbor_span_t declarations;
} ipm_boot_module_t;

typedef struct ipm_boot_set {
	ipm_boot_module_t modules[MaxBootModules];
	uint8_t order[MaxBootModules];
	size_t count;
} ipm_boot_set_t;

const ipm_boot_module_t *ipm_boot_type_owner(const ipm_boot_set_t *set,
					     const ipm_boot_module_t *subject,
					     ipm_cbor_span_t name, ipm_cbor_span_t descriptor);

/* The set borrows the immutable, authenticated image until initial validation ends. */
ipm_boot_result_t ipm_link_boot_modules(const uint8_t *image, size_t size, ipm_boot_set_t *set);

#endif
