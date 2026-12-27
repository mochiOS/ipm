/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage_internal.h"
#include "clock_page.h"
#include "data_volume.h"
#include "ea01_ref.h"

#include <string.h>

/* 要求はファイル先頭からのバイト位置。端のブロックの余分な部分は開示しない。 */
static bool read_range(ipm_cbor_reader_t *reader, ipm_storage_ticket_t *ticket) {
	if (ipm_cbor_read_uint(reader, &ticket->offset) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &ticket->length) != IpmCborOk ||
	    !read_ref(reader, &ticket->recipient) || ipm_cbor_finish(reader) != IpmCborOk ||
	    !ticket->length || ticket->length > IpmStorageLimit || ticket->offset > UINT64_MAX - ticket->length)
		return false;

	const uint64_t first = ticket->offset / IpmStorageBlock;
	const uint64_t last = (ticket->offset + ticket->length - 1) / IpmStorageBlock;
	if (last >= ticket->extent_blocks) return false;
	ticket->first_block = ticket->extent_start + first;
	ticket->blocks = last - first + 1;
	return true;
}

static bool current(const ipm_storage_t *storage, const ipm_storage_ticket_t *ticket) {
	return storage->phase == IpmStorageReading && ipm_storage_open(storage) &&
	       ipm_storage_current(storage, ticket) &&
	       same_ref(ticket->recipient, storage->scope->config.recipient);
}

static bool permitted(ipm_storage_t *storage, ipm_time_limit_t *limit, ipm_storage_boundary_t boundary,
		      const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	if (storage->limit != limit || !current(storage, ticket)) return false;
	if (!storage->authorize(storage->context, boundary, submit, ticket)) return false;
	return storage->limit == limit && current(storage, ticket) && ipm_time_permits(limit);
}

/* 読み取り後に確認を失っても内容を残さない。保持するのは発行記録だけ。 */
static void clear_snapshot(ipm_storage_t *storage, size_t size) {
	volatile uint8_t *bytes = storage->snapshot;
	for (size_t i = 0; i < size; ++i) bytes[i] = 0;
}

/* 未認可の前後のバイトもブロックの照合にだけ使用し、受取先には渡さない。 */
static bool matches(const ipm_storage_t *storage, const ipm_storage_ticket_t *ticket) {
	const ipm_storage_reader_t *reader = &storage->reader;
	const uint64_t start = ticket->first_block - ticket->extent_start;
	for (size_t i = 0; i < ticket->blocks; ++i) {
		ipm_storage_digest_t observed;
		const uint8_t *block = storage->snapshot + i * IpmStorageBlock;
		if (!reader->measure(block, IpmStorageBlock, observed.bytes) ||
		    memcmp(observed.bytes, reader->digests[start + i].bytes, sizeof(observed.bytes))) return false;
	}
	return true;
}

static ipm_ea01_result_t deliver(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				 const ipm_storage_ticket_t *ticket) {
	storage->ticket = *ticket;
	storage->request = *submit;
	storage->phase = IpmStorageDelivering;
	const size_t skip = ticket->offset % IpmStorageBlock;
	const ipm_cbor_span_t bytes = {storage->snapshot + skip, (size_t)ticket->length};
	const ipm_storage_delivery_t result = storage->reader.deliver(storage->context, ticket, bytes);
	if (result != IpmStorageDelivered && result != IpmStorageNotDelivered) {
		storage->phase = IpmStorageUnconfirmed;
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
	}

	if (result == IpmStorageDelivered)
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
}

/* 末尾だけの読み取りや重複分で、まだ見ていない区間を確認済みにしない。 */
static void record_verified(ipm_storage_t *storage, const ipm_storage_ticket_t *ticket) {
	if (!storage->unverified_blocks) return;
	const uint64_t first = ticket->first_block - ticket->extent_start;
	const uint64_t next = storage->blocks - storage->unverified_blocks;
	if (first <= next && first + ticket->blocks > next)
		storage->unverified_blocks = storage->blocks - first - ticket->blocks;
}

static ipm_ea01_result_t disclose(ipm_storage_t *storage, ipm_time_limit_t *limit,
				  const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	const ipm_ea01_result_t denied = {IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (!current(storage, ticket)) return denied;
	if (!matches(storage, ticket)) {
		storage->closed = true;
		storage->phase = IpmStorageQuarantined;
		if (storage->registry->volume) ipm_data_reject_read(storage->registry->volume);
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
	}

	if (!permitted(storage, limit, IpmStorageDisclose, submit, ticket) ||
	    !ipm_storage_begin_handoff(storage)) return denied;
	record_verified(storage, ticket);
	return deliver(storage, submit, ticket);
}

ipm_ea01_result_t ipm_storage_read(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				    ipm_cbor_reader_t *reader, ipm_storage_ticket_t ticket) {
	const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
	if (!ticket.version || !storage->reader.deliver ||
	    !read_range(reader, &ticket) || !same_ref(ticket.recipient, storage->scope->config.recipient))
		return denied;

	ipm_ea01_scope_t *const scope = storage->scope;
	ipm_time_limit_t *const limit = storage->limit;
	ticket.serial = submit->serial;
	storage->phase = IpmStorageReading;
	if (!permitted(storage, limit, IpmStorageRead, submit, &ticket) ||
	    storage->scope != scope || !ipm_storage_begin_handoff(storage)) {
		if (storage->phase == IpmStorageReading) storage->phase = IpmStorageReady;
		return denied;
	}

	const size_t size = (size_t)ticket.blocks * IpmStorageBlock;
	memset(storage->snapshot, 0, size);
	ipm_data_fetch_t fetched = IpmFetchDenied;
	if (storage->registry->volume) {
		fetched = ipm_data_read_file(storage, &ticket);
	} else if (storage->reader.fetch) {
		const size_t received = storage->reader.fetch(storage->context, &ticket, storage->snapshot, size);
		fetched = received == size ? IpmFetchComplete : IpmFetchFailed;
	}
	ipm_ea01_end_handoff(scope);

	ipm_ea01_result_t result = {IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};
	if (fetched == IpmFetchDenied) result = denied;
	if (fetched == IpmFetchComplete && storage->scope == scope) result = disclose(storage, limit, submit, &ticket);

	clear_snapshot(storage, size);
	if (storage->phase == IpmStorageReading || storage->phase == IpmStorageDelivering)
		storage->phase = ipm_storage_registered(storage) ? IpmStorageReady : IpmStorageQuarantined;
	return result;
}
