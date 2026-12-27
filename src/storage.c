/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage.h"
#include "clock_page.h"
#include "ea01_ref.h"
#include "ea01_pending.h"
#include "transition.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
static const ipm_ea01_result_t success = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
static const ipm_ea01_result_t failure = {
	IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};

static bool bound(const ipm_storage_t *storage) {
	if (!storage || !storage->scope || !storage->authorize || !storage->handoff ||
	    !valid_ref(storage->file) || !valid_ref(storage->medium) || !valid_ref(storage->adapter) ||
	    !storage->version || !storage->blocks || storage->blocks > UINT64_MAX - storage->first_block)
		return false;

	const ipm_ea01_scope_config_t *config = &storage->scope->config;
	return config->context == storage && config->issue == ipm_storage_issue &&
	       config->controls.count == 1 && config->controls.records && config->controls.context == storage &&
	       config->controls.close == ipm_storage_close && config->controls.observe == ipm_storage_stop_status &&
	       same_ref(config->controls.records[0].target, storage->file);
}

/* 同じ媒体の別世代は、旧世代の停止と再初期化の証拠なしに併存させない。 */
static bool disjoint(const ipm_storage_t *a, const ipm_storage_t *b) {
	if (a->file.id == b->file.id || a->scope->config.scope.id == b->scope->config.scope.id)
		return false;
	if (a->medium.id != b->medium.id) return true;
	if (a->medium.generation != b->medium.generation) return false;

	return a->first_block + a->blocks <= b->first_block ||
	       b->first_block + b->blocks <= a->first_block;
}

static bool available(const ipm_storage_t *file, const ipm_storage_extent_t *entries, size_t count) {
	if (!bound(file) || file->registry || file->closed || file->phase != IpmStorageReady ||
	    !valid_ref(file->scope->config.scope) || !valid_ref(file->scope->config.owner) ||
	    file->scope->config.controls.records[0].closed)
		return false;

	for (size_t i = 0; i < count; ++i) {
		if (!disjoint(file, entries[i].storage)) return false;
	}
	return true;
}

bool ipm_storage_register(ipm_storage_registry_t *registry, ipm_storage_extent_t *entries, size_t count) {
	if (!registry || registry->entries || registry->count || !entries || !count) return false;

	/* 検査中はどの受付先にも公開しない。末尾の候補で失敗しても先頭に予約を残さない。 */
	for (size_t i = 0; i < count; ++i) {
		if (!available(entries[i].storage, entries, i)) return false;
	}
	for (size_t i = 0; i < count; ++i) {
		ipm_storage_t *file = entries[i].storage;
		entries[i] = (ipm_storage_extent_t){
			.storage = file, .receiver = file->scope, .scope = file->scope->config.scope,
			.owner = file->scope->config.owner, .recipient = file->scope->config.recipient,
			.file = file->file, .medium = file->medium, .adapter = file->adapter,
			.first_block = file->first_block, .blocks = file->blocks,
			.authorize = file->authorize, .handoff = file->handoff, .context = file->context};
		file->registry = registry;
		file->slot = i;
	}
	*registry = (ipm_storage_registry_t){entries, count};
	return true;
}

/* 登録時の対応だけを照合する。書き込みや公開のたびに媒体全体を走査しない。 */
static bool registered(const ipm_storage_t *file) {
	const ipm_storage_registry_t *registry = file->registry;
	if (!registry || !registry->entries || file->slot >= registry->count) return false;

	const ipm_storage_extent_t *entry = &registry->entries[file->slot];
	const ipm_ea01_scope_config_t *config = &file->scope->config;
	return entry->storage == file && entry->receiver == file->scope &&
	       same_ref(entry->scope, config->scope) && same_ref(entry->owner, config->owner) &&
	       same_ref(entry->recipient, config->recipient) && same_ref(entry->file, file->file) &&
	       same_ref(entry->medium, file->medium) && same_ref(entry->adapter, file->adapter) &&
	       entry->first_block == file->first_block && entry->blocks == file->blocks &&
	       entry->authorize == file->authorize && entry->handoff == file->handoff &&
	       entry->context == file->context;
}

static bool open_file(const ipm_storage_t *storage) {
	return bound(storage) && registered(storage) && !storage->closed &&
	       !storage->scope->config.controls.records[0].closed;
}

bool ipm_storage_visible(const ipm_storage_t *storage, ipm_ea01_ref_t file, uint64_t version) {
	return open_file(storage) && storage->phase == IpmStorageReady &&
	       same_ref(storage->file, file) && version == storage->version;
}

static ipm_write_ticket_t binding(const ipm_storage_t *storage) {
	return (ipm_write_ticket_t){
		.scope = storage->scope->config.scope, .file = storage->file, .medium = storage->medium,
		.adapter = storage->adapter, .version = storage->version,
		.extent_start = storage->first_block, .extent_blocks = storage->blocks};
}

static bool current_binding(const ipm_storage_t *storage, const ipm_write_ticket_t *ticket) {
	return same_ref(ticket->scope, storage->scope->config.scope) &&
	       same_ref(ticket->file, storage->file) && same_ref(ticket->medium, storage->medium) &&
	       same_ref(ticket->adapter, storage->adapter) && ticket->version == storage->version &&
	       ticket->extent_start == storage->first_block && ticket->extent_blocks == storage->blocks;
}

static bool permitted(ipm_storage_t *storage, ipm_storage_boundary_t boundary,
		      const ipm_ea01_submit_t *submit, const ipm_write_ticket_t *ticket) {
	return open_file(storage) && !storage->sealed &&
	       storage->authorize(storage->context, boundary, submit, boundary == IpmStorageSeal ? NULL : ticket) &&
	       open_file(storage) && !storage->sealed &&
	       same_ref(submit->principal, storage->scope->config.owner) &&
	       current_binding(storage, ticket) && ipm_time_permits(storage->limit);
}

static bool valid_seal(const ipm_change_t *change, size_t count) {
	return count == 1 && change->after == 1;
}

static bool first_seal(const ipm_change_t *change, size_t count) {
	return valid_seal(change, count) && !change->before;
}

static ipm_ea01_result_t seal(ipm_storage_t *storage, const ipm_ea01_submit_t *submit) {
	const ipm_transition_t resource = {
		.fields = {&storage->sealed}, .count = 1, .invariant = valid_seal, .constraint = first_seal};
	const ipm_change_t change = {0, 1};
	const ipm_write_ticket_t target = binding(storage);
	if (!permitted(storage, IpmStorageSeal, submit, &target) || storage->phase != IpmStorageReady)
		return denied;

	return ipm_transition_commit(&resource, &change, 1, first_seal) ? success : denied;
}

static bool operation(ipm_cbor_span_t name, const char *expected, size_t size) {
	return name.data && name.len == size && !memcmp(name.data, expected, name.len);
}

/* 受付台帳の原本は ACK まで保持される。結果不明時も同じキーで再発行しない。 */
static ipm_ea01_result_t write_extent(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				      ipm_cbor_reader_t *reader) {
	ipm_ea01_ref_t buffer;
	uint64_t offset, size;
	if (ipm_cbor_read_uint(reader, &offset) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &size) != IpmCborOk || !read_ref(reader, &buffer) ||
	    ipm_cbor_finish(reader) != IpmCborOk || !same_ref(buffer, storage->buffer) ||
	    !storage->input.data || !storage->input_version || storage->version == UINT64_MAX ||
	    !size || size > IpmStorageLimit || size > storage->input.len ||
	    offset > UINT64_MAX - size || (offset | size) % IpmStorageBlock ||
	    (offset + size) / IpmStorageBlock > storage->blocks)
		return denied;

	ipm_write_ticket_t ticket = binding(storage);
	ticket.buffer = buffer;
	ticket.serial = submit->serial;
	ticket.input_version = storage->input_version;
	ticket.first_block = storage->first_block + offset / IpmStorageBlock;
	ticket.blocks = size / IpmStorageBlock;
	memcpy(storage->snapshot, storage->input.data, (size_t)size);

	/* 認可が終わるまで、写しの元の世代と内容版を固定する。発行後は ticket で照合する。 */
	if (!permitted(storage, IpmStorageWrite, submit, &ticket) || storage->phase != IpmStorageReady ||
	    !same_ref(storage->buffer, ticket.buffer) || storage->input_version != ticket.input_version)
		return denied;

	storage->request = *submit;
	storage->ticket = ticket;
	storage->phase = IpmStorageWriting;
	if (!storage->handoff(storage->context, &storage->ticket, storage->snapshot, (size_t)size))
		return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone,
					  IpmEa01ReasonResultUnavailable};
	return (ipm_ea01_result_t){IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone};
}

ipm_ea01_result_t ipm_storage_issue(void *context, const ipm_ea01_submit_t *submit) {
	ipm_storage_t *storage = context;
	if (!open_file(storage) || !submit || !submit->serial || submit->version != 1 ||
	    !submit->arguments.data || storage->sealed ||
	    storage->phase != IpmStorageReady || !same_ref(submit->principal, storage->scope->config.owner) ||
	    !ipm_ea01_pending(storage->scope, submit))
		return denied;

	ipm_cbor_reader_t reader = {submit->arguments.data, submit->arguments.len, 0};
	ipm_ea01_ref_t file;
	uint64_t count;
	if (ipm_cbor_read_array(&reader, &count) != IpmCborOk ||
	    !read_ref(&reader, &file) || !same_ref(file, storage->file))
		return denied;
	static const char seal_name[] = "::ea::core::file_seal";
	static const char write_name[] = "::ea::core::file_write";
	if (count == 1 && operation(submit->operation, seal_name, sizeof(seal_name) - 1) &&
	    ipm_cbor_finish(&reader) == IpmCborOk)
		return seal(storage, submit);
	if (count == 4 && operation(submit->operation, write_name, sizeof(write_name) - 1))
		return write_extent(storage, submit, &reader);
	return denied;
}

static bool same_write(const ipm_write_ticket_t *a, const ipm_write_ticket_t *b) {
	return same_ref(a->scope, b->scope) && same_ref(a->file, b->file) &&
	       same_ref(a->medium, b->medium) && same_ref(a->buffer, b->buffer) &&
	       a->serial == b->serial && a->version == b->version && a->input_version == b->input_version &&
	       same_ref(a->adapter, b->adapter) && a->extent_start == b->extent_start &&
	       a->extent_blocks == b->extent_blocks && a->first_block == b->first_block && a->blocks == b->blocks;
}

static ipm_ea01_record_t *issued(ipm_storage_t *storage) {
	const ipm_ea01_scope_config_t *config = &storage->scope->config;
	if (storage->request.serial != storage->ticket.serial ||
	    !same_ref(storage->request.principal, config->owner) ||
	    !same_ref(storage->ticket.scope, config->scope)) return NULL;
	return ipm_ea01_pending(storage->scope, &storage->request);
}

static bool quarantine(ipm_storage_t *storage, ipm_ea01_record_t *record) {
	storage->phase = IpmStorageQuarantined;
	storage->closed = true;
	if (record) record->result = failure;
	return false;
}

bool ipm_storage_observe(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			 const ipm_write_ticket_t *ticket, uint64_t written, bool durable) {
	if (!bound(storage) || storage->phase != IpmStorageWriting || !ticket ||
	    !same_ref(sender, storage->ticket.adapter) || !same_write(ticket, &storage->ticket))
		return false;

	ipm_ea01_record_t *record = issued(storage);
	if (!record || !registered(storage) || !current_binding(storage, ticket) ||
	    !durable || written != ticket->blocks * IpmStorageBlock)
		return quarantine(storage, record);

	storage->phase = IpmStorageRecorded;
	return true;
}

bool ipm_storage_publish(ipm_storage_t *storage) {
	if (!bound(storage) || storage->phase != IpmStorageRecorded) return false;
	ipm_ea01_record_t *record = issued(storage);
	const ipm_write_ticket_t *ticket = &storage->ticket;
	if (!record || !current_binding(storage, ticket) ||
	    !permitted(storage, IpmStoragePublish, &storage->request, ticket))
		return quarantine(storage, record);

	storage->version++;
	storage->phase = IpmStorageReady;
	record->result = success;
	return true;
}

bool ipm_storage_close(void *context, ipm_ea01_ref_t file) {
	ipm_storage_t *storage = context;
	if (!storage || !same_ref(file, storage->file)) return false;
	storage->closed = true;
	return true;
}

ipm_ea01_control_phase_t ipm_storage_stop_status(void *context, ipm_ea01_ref_t file) {
	const ipm_storage_t *storage = context;
	if (!storage || !storage->closed || !same_ref(file, storage->file)) return IpmEa01ControlBlocked;
	if (storage->phase == IpmStorageQuarantined) return IpmEa01ControlQuarantined;
	return storage->phase == IpmStorageReady ? IpmEa01ControlStopped : IpmEa01ControlDraining;
}
