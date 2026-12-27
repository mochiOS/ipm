/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_ABI_REPLY_H
#define IPM_ABI_REPLY_H

#include "cbor.h"
#include "eap1.h"

#include <stdbool.h>

#define IpmMaxEncodedValue 65536u

/* 応答の先頭を共通に検査する。値の型と末尾は呼出側が確認する。 */
static inline bool ipm_read_reply_prefix(ipm_cbor_reader_t *reader, ipm_eap1_status_t *status) {
	uint64_t count, code;
	if (ipm_cbor_read_array(reader, &count) != IpmCborOk || count != 2 ||
	    ipm_cbor_read_uint(reader, &code) != IpmCborOk || code > IpmEap1Unknown ||
	    reader->len - reader->offset > IpmMaxEncodedValue)
		return false;

	*status = (ipm_eap1_status_t)code;
	return true;
}

#endif
