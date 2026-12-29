/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "storage_internal.h"
#include "data_volume.h"
#include "directory_internal.h"
#include "clock_page.h"
#include "ea01_gate.h"
#include "ea01_ref.h"
#include "ea01_pending.h"
#include "transition.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
static const ipm_ea01_result_t success = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};
static const ipm_ea01_result_t failure = {
	IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};

static const ipm_ea01_result_t unknown_write = {
	IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};

static bool bound(const ipm_storage_t *storage) {
	if (!storage || !storage->scope || !storage->authorize || !storage->handoff ||
	    !valid_ref(storage->file) || !valid_ref(storage->medium) || !valid_ref(storage->adapter) ||
	    (!storage->directory && !storage->version) || !storage->blocks ||
	    storage->blocks > UINT64_MAX - storage->first_block)
		return false;

	const ipm_ea01_scope_config_t *config = &storage->scope->config;
	return config->context == storage && config->issue == ipm_storage_issue &&
	       config->controls.count == 1 && config->controls.records && config->controls.context == storage &&
	       config->controls.close == ipm_storage_close && config->controls.observe == ipm_storage_stop_status &&
	       same_ref(config->controls.records[0].target, storage->file);
}

static bool same_resource(ipm_resource_ref_t a, ipm_resource_ref_t b) {
	return a.id == b.id && a.generation == b.generation;
}

static bool same_backing(const ipm_storage_backing_t *a, const ipm_storage_backing_t *b) {
	return same_resource(a->space, b->space) && same_resource(a->resource, b->resource) &&
	       a->base == b->base && a->blocks == b->blocks;
}

/* 区画全体とファイルの包含を先に検証し、後続の半開区間の計算を保証する。 */
static bool covers(const ipm_storage_backing_t *map, uint64_t first, uint64_t blocks) {
	return map->space.id && map->space.generation && map->resource.id && map->resource.generation &&
	       map->blocks && map->blocks <= UINT64_MAX - map->base &&
	       first <= map->blocks && blocks <= map->blocks - first;
}

static uint64_t extent_start(const ipm_storage_t *file) {
	return file->backing.base + file->first_block;
}

/* 識別子や担当が異なっても、同じ空間で比較できない範囲は受け付けない。 */
static bool disjoint(const ipm_storage_t *a, const ipm_storage_t *b) {
	if (a->file.id == b->file.id || a->scope->config.scope.id == b->scope->config.scope.id)
		return false;
	if (!same_resource(a->backing.space, b->backing.space)) return false;
	if (a->medium.id == b->medium.id && !same_ref(a->medium, b->medium)) return false;
	if ((a->medium.id == b->medium.id || a->backing.resource.id == b->backing.resource.id) &&
	    !same_backing(&a->backing, &b->backing))
		return false;

	const uint64_t left = extent_start(a), right = extent_start(b);
	return left + a->blocks <= right || right + b->blocks <= left;
}

static ipm_directory_entry_t *directory_entry(const ipm_storage_t *file) {
	return ipm_directory_file(file->directory, file->file, file->scope->config.owner);
}

static bool valid_reader(const ipm_storage_t *file) {
	const ipm_storage_reader_t *reader = &file->reader;
	if (!reader->deliver)
		return !reader->fetch && !reader->measure && !reader->digests && !reader->count;

	return reader->measure && reader->digests && reader->count == file->blocks &&
	       reader->count <= (UINTPTR_MAX - (uintptr_t)reader->digests) / sizeof(*reader->digests);
}

/* 媒体の範囲が別でも、片方の更新で他方の照合値が変わる登録は拒む。 */
static bool separate_tables(const ipm_storage_reader_t *a, const ipm_storage_reader_t *b) {
	if (!a->count || !b->count) return true;
	const uintptr_t left = (uintptr_t)a->digests, right = (uintptr_t)b->digests;
	return left + a->count * sizeof(*a->digests) <= right || right + b->count * sizeof(*b->digests) <= left;
}

static bool available(const ipm_storage_t *file, const ipm_storage_extent_t *entries, size_t count) {
	if (!bound(file) || !covers(&file->backing, file->first_block, file->blocks) ||
	    !valid_reader(file) ||
	    file->registry || file->closed || file->phase != IpmStorageReady ||
	    !valid_ref(file->scope->config.scope) || !valid_ref(file->scope->config.owner) ||
	    file->scope->config.controls.records[0].closed)
		return false;

	for (size_t i = 0; i < count; ++i) {
		const ipm_storage_t *other = entries[i].storage;
		if (!disjoint(file, other) || !separate_tables(&file->reader, &other->reader) ||
		    !ipm_ea01_independent(file->scope, other->scope))
			return false;
	}
	return true;
}

static bool initial_file(const ipm_storage_t *file, const ipm_directory_t *parent, size_t index) {
	const ipm_directory_entry_t *entry = &parent->slot->entries[index];
	return file->directory == parent && file->version && file->sealed <= 1 &&
	       !file->initialized_blocks && file->reader.digests && !file->reader.fetch &&
	       same_ref(file->file, entry->file) && same_ref(file->scope->config.owner, entry->owner) &&
	       ipm_directory_initial(parent, index);
}

static bool new_file(const ipm_storage_t *file) {
	const ipm_directory_entry_t *entry = directory_entry(file);
	return !file->version && !file->initialized_blocks && !file->sealed &&
	       entry && !entry->reservation && !entry->bound;
}

static bool register_files(ipm_storage_registry_t *registry, ipm_storage_extent_t *entries,
			   size_t count, ipm_directory_t *parent) {
	if (!registry || registry->changed || registry->entries || registry->count || !entries || !count) return false;

	/* 検査中はどの受付先にも公開しない。末尾の候補で失敗しても先頭に予約を残さない。 */
	for (size_t i = 0; i < count; ++i) {
		const ipm_storage_t *file = entries[i].storage;
		if (!available(file, entries, i)) return false;
		if (parent ? !initial_file(file, parent, i) : file->directory && !new_file(file)) return false;
	}
	for (size_t i = 0; i < count; ++i) {
		ipm_storage_t *file = entries[i].storage;
		entries[i] = (ipm_storage_extent_t){
			.storage = file, .directory = file->directory, .receiver = file->scope, .scope = file->scope->config.scope,
			.owner = file->scope->config.owner, .recipient = file->scope->config.recipient,
			.file = file->file, .medium = file->medium, .adapter = file->adapter,
			.backing = file->backing, .first_block = file->first_block, .blocks = file->blocks,
			.authorize = file->authorize, .handoff = file->handoff,
			.reader = file->reader, .context = file->context};
		if (parent) {
			ipm_directory_entry_t *entry = &parent->slot->entries[i];
			entry->reservation = file;
			entry->linked = entry->bound = true;
			file->unverified_blocks = file->blocks;
		} else if (file->directory) {
			directory_entry(file)->reservation = file;
		}
		file->scope->ordered_stop = true;
		file->registry = registry;
		file->slot = i;
	}
	*registry = (ipm_storage_registry_t){.entries = entries, .count = count};
	if (parent) {
		parent->version = parent->slot->entries[count - 1].file.generation;
		__atomic_store_n(&parent->count, count, __ATOMIC_RELEASE);
	}
	return true;
}

bool ipm_storage_register(ipm_storage_registry_t *registry, ipm_storage_extent_t *entries, size_t count) {
	return register_files(registry, entries, count, NULL);
}

bool ipm_storage_register_initial(ipm_storage_registry_t *registry, ipm_storage_extent_t *entries,
				  size_t count, ipm_directory_t *parent) {
	if (!parent || !ipm_directory_registered(parent) || parent->closed || parent->slot->stop->closed ||
	    parent->count || parent->version || count > parent->slot->capacity) return false;
	return register_files(registry, entries, count, parent);
}

/* 登録時の対応だけを照合する。書き込みや公開のたびに媒体全体を走査しない。 */
bool ipm_storage_registered(const ipm_storage_t *file) {
	if (!file || !file->scope || !file->scope->ordered_stop) return false;
	const ipm_storage_registry_t *registry = file->registry;
	if (!registry || __atomic_load_n(&registry->changed, __ATOMIC_ACQUIRE) || !registry->entries || file->slot >= registry->count) return false;

	const ipm_storage_extent_t *entry = &registry->entries[file->slot];
	const ipm_ea01_scope_config_t *config = &file->scope->config;
	return entry->storage == file && entry->directory == file->directory && entry->receiver == file->scope &&
	       same_ref(entry->scope, config->scope) && same_ref(entry->owner, config->owner) &&
	       same_ref(entry->recipient, config->recipient) && same_ref(entry->file, file->file) &&
	       same_ref(entry->medium, file->medium) && same_ref(entry->adapter, file->adapter) &&
	       same_backing(&entry->backing, &file->backing) &&
	       entry->first_block == file->first_block && entry->blocks == file->blocks &&
	       entry->authorize == file->authorize && entry->handoff == file->handoff &&
	       entry->reader.fetch == file->reader.fetch && entry->reader.deliver == file->reader.deliver &&
	       entry->reader.measure == file->reader.measure && entry->reader.digests == file->reader.digests &&
	       entry->reader.count == file->reader.count && entry->context == file->context;
}

/* 媒体の版や封印とは別に、両方の受付が今回の起動で発行されたことを確認する。 */
bool ipm_storage_boot_scope(const ipm_storage_t *storage, uint64_t epoch) {
	if (!epoch || !ipm_storage_registered(storage) || storage->scope->config.scope.generation != epoch)
		return false;

	const ipm_directory_t *parent = storage->directory;
	if (!parent) return true;
	if (!ipm_directory_registered(parent)) return false;
	const ipm_ea01_scope_config_t *receiver = &parent->scope.config;
	return wire_ref(receiver->scope, receiver->reference_epoch).generation == epoch &&
	       (!receiver->reference_epoch || receiver->reference_epoch == epoch);
}

bool ipm_storage_open(const ipm_storage_t *storage) {
	if (!bound(storage) || !ipm_storage_registered(storage) || storage->closed ||
	    storage->scope->config.controls.records[0].closed) return false;
	const ipm_data_volume_t *volume = storage->registry->volume;
	if (volume && __atomic_load_n(&volume->metadata_pending, __ATOMIC_ACQUIRE)) return false;
	if (!storage->directory) return true;
	const ipm_directory_entry_t *entry = directory_entry(storage);
	return entry && entry->reservation == storage && entry->bound == (storage->version != 0);
}

bool ipm_storage_visible(const ipm_storage_t *storage, ipm_ea01_ref_t file, uint64_t version) {
	return version && ipm_storage_open(storage) && !storage->unverified_blocks && storage->phase == IpmStorageReady &&
	       same_ref(storage->file, file) && version == storage->version;
}

static ipm_storage_ticket_t binding(const ipm_storage_t *storage) {
	return (ipm_storage_ticket_t){
		.scope = storage->scope->config.scope, .file = storage->file, .medium = storage->medium,
		.adapter = storage->adapter, .version = storage->version,
		.backing = storage->backing, .extent_start = extent_start(storage), .extent_blocks = storage->blocks};
}

bool ipm_storage_current(const ipm_storage_t *storage, const ipm_storage_ticket_t *ticket) {
	return same_ref(ticket->scope, storage->scope->config.scope) &&
	       same_ref(ticket->file, storage->file) && same_ref(ticket->medium, storage->medium) &&
	       same_ref(ticket->adapter, storage->adapter) && ticket->version == storage->version &&
	       same_backing(&ticket->backing, &storage->backing) &&
	       ticket->extent_start == extent_start(storage) && ticket->extent_blocks == storage->blocks;
}

static bool permitted(ipm_storage_t *storage, ipm_storage_boundary_t boundary,
		      const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	return ipm_storage_open(storage) && !storage->sealed && ipm_storage_same_limit(storage) &&
	       storage->authorize(storage->context, boundary, submit, ticket) &&
	       ipm_storage_open(storage) && !storage->sealed &&
	       same_ref(submit->principal, storage->scope->config.owner) &&
	       ipm_storage_current(storage, ticket) && ipm_storage_same_limit(storage) &&
	       ipm_time_permits(storage->limit);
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
	const ipm_storage_ticket_t target = binding(storage);
	if (!permitted(storage, IpmStorageSeal, submit, &target) || storage->phase != IpmStorageReady ||
	    (storage->registry->volume && !ipm_data_extent_synced(storage)) ||
	    !ipm_storage_begin_handoff(storage))
		return denied;

	return ipm_transition_commit(&resource, &change, 1, first_seal) ? success : denied;
}

static bool operation(ipm_cbor_span_t name, const char *expected, size_t size) {
	return name.data && name.len == size && !memcmp(name.data, expected, name.len);
}

static ipm_ea01_result_t handoff(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				 const ipm_storage_ticket_t *ticket, size_t size) {
	if (!ipm_storage_begin_handoff(storage)) return denied;
	if (storage->registry->volume && !ipm_data_begin_write(storage, ticket)) return denied;

	storage->request = *submit;
	storage->ticket = *ticket;
	storage->phase = IpmStorageWriting;
	if (!storage->handoff(storage->context, &storage->ticket, storage->snapshot, size) ||
	    !bound(storage) || !ipm_storage_registered(storage))
		return unknown_write;
	return (ipm_ea01_result_t){IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone};
}

/* 未公開の領域を先頭から連続して初期化する。要求元のバッファは参照しない。 */
static ipm_ea01_result_t initialize(ipm_storage_t *storage, const ipm_ea01_submit_t *submit) {
	const uint64_t limit = IpmStorageLimit / IpmStorageBlock;
	const uint64_t done = storage->initialized_blocks;
	if (done >= storage->blocks || storage->version || !storage->directory) return denied;

	ipm_storage_ticket_t ticket = binding(storage);
	ticket.serial = submit->serial;
	ticket.first_block = ticket.extent_start + done;
	ticket.blocks = storage->blocks - done;
	if (ticket.blocks > limit) ticket.blocks = limit;
	const ipm_storage_phase_t phase = storage->phase;
	if (!permitted(storage, IpmStorageBind, submit, &ticket) || storage->phase != phase ||
	    done != storage->initialized_blocks) return denied;

	const size_t bytes = (size_t)ticket.blocks * IpmStorageBlock;
	memset(storage->snapshot, 0, bytes);
	return handoff(storage, submit, &ticket, bytes);
}

static ipm_ea01_result_t bind_extent(ipm_storage_t *storage, const ipm_ea01_submit_t *submit,
				     ipm_cbor_reader_t *reader) {
	ipm_ea01_ref_t resource;
	uint64_t start, length;
	if (!read_ref(reader, &resource) || resource.id != storage->backing.resource.id ||
	    resource.generation != storage->backing.resource.generation ||
	    ipm_cbor_read_uint(reader, &start) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &length) != IpmCborOk || ipm_cbor_finish(reader) != IpmCborOk ||
	    start != storage->first_block || length != storage->blocks || storage->initialized_blocks)
		return denied;
	return initialize(storage, submit);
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

	ipm_storage_ticket_t ticket = binding(storage);
	ticket.buffer = buffer;
	ticket.serial = submit->serial;
	ticket.input_version = storage->input_version;
	ticket.first_block = ticket.extent_start + offset / IpmStorageBlock;
	ticket.blocks = size / IpmStorageBlock;
	memcpy(storage->snapshot, storage->input.data, (size_t)size);

	/* 認可が終わるまで、写しの元の世代と内容版を固定する。発行後は ticket で照合する。 */
	ipm_ea01_result_t result = denied;
	if (permitted(storage, IpmStorageWrite, submit, &ticket) && storage->phase == IpmStorageReady &&
	    same_ref(storage->buffer, ticket.buffer) && storage->input_version == ticket.input_version)
		result = handoff(storage, submit, &ticket, (size_t)size);

	/* 発行済みの写しは同期と読み戻しが終わるまで保持する。 */
	if (result.phase == IpmEa01NotIssued) ipm_storage_clear_snapshot(storage, (size_t)size);
	return result;
}

ipm_ea01_result_t ipm_storage_issue(void *context, const ipm_ea01_submit_t *submit) {
	ipm_storage_t *storage = context;
	if (!ipm_storage_open(storage) || !submit || !submit->serial || submit->version != 1 ||
	    !submit->arguments.data ||
	    storage->phase != IpmStorageReady || !same_ref(submit->principal, storage->scope->config.owner) ||
	    !ipm_ea01_pending(storage->scope, submit))
		return denied;

	/* 専用領域では作成時に返した起動世代を照合する。媒体の世代と内容版は変えない。 */
	const ipm_directory_slot_t *parent = storage->directory ? storage->directory->slot : NULL;
	ipm_ea01_ref_t expected = storage->file;
	if (parent && parent->policy.rule && parent->policy.rule->bind.id)
		expected = wire_ref(expected, parent->reference_epoch);

	ipm_cbor_reader_t reader = {submit->arguments.data, submit->arguments.len, 0};
	ipm_ea01_ref_t file;
	uint64_t count;
	if (ipm_cbor_read_array(&reader, &count) != IpmCborOk ||
	    !read_ref(&reader, &file) || !same_ref(file, expected))
		return denied;
	storage->request_limit = storage->limit;
	storage->request_deadline = storage->limit ? storage->limit->deadline : (ipm_eap1_deadline_t){0};

	static const char read_name[] = "::ea::core::file_read";
	if (count == 4 && operation(submit->operation, read_name, sizeof(read_name) - 1))
		return ipm_storage_read(storage, submit, &reader, binding(storage));
	if (storage->sealed || storage->unverified_blocks) return denied;

	static const char bind_name[] = "::ea::core::file_bind_extent";
	if (!storage->version) {
		if (count != 4 || !operation(submit->operation, bind_name, sizeof(bind_name) - 1)) return denied;
		return bind_extent(storage, submit, &reader);
	}

	static const char seal_name[] = "::ea::core::file_seal";
	static const char write_name[] = "::ea::core::file_write";
	if (count == 1 && operation(submit->operation, seal_name, sizeof(seal_name) - 1) &&
	    ipm_cbor_finish(&reader) == IpmCborOk)
		return seal(storage, submit);
	if (count == 4 && operation(submit->operation, write_name, sizeof(write_name) - 1))
		return write_extent(storage, submit, &reader);
	return denied;
}

static bool same_ticket(const ipm_storage_ticket_t *a, const ipm_storage_ticket_t *b) {
	return same_backing(&a->backing, &b->backing) &&
	       same_ref(a->scope, b->scope) && same_ref(a->file, b->file) &&
	       same_ref(a->recipient, b->recipient) && a->offset == b->offset && a->length == b->length &&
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

static bool confirm_read(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			      const ipm_storage_ticket_t *ticket, ipm_storage_delivery_t result) {
	if (!bound(storage) || storage->phase != IpmStorageUnconfirmed || !ticket ||
	    !same_ref(sender, storage->ticket.recipient) || !same_ticket(ticket, &storage->ticket) ||
	    (result != IpmStorageDelivered && result != IpmStorageNotDelivered))
		return false;

	ipm_ea01_record_t *record = issued(storage);
	if (!record || record->result.phase != IpmEa01IssuedUnknown) return false;
	record->result = result == IpmStorageDelivered ? success : failure;
	storage->phase = ipm_storage_registered(storage) ? IpmStorageReady : IpmStorageQuarantined;
	return true;
}

static bool quarantine(ipm_storage_t *storage, ipm_ea01_record_t *record) {
	if (storage->phase == IpmStorageRecorded && storage->ticket.version)
		ipm_storage_clear_snapshot(storage, IpmStorageLimit);
	storage->phase = IpmStorageQuarantined;
	storage->closed = true;
	if (record) record->result = failure;
	return false;
}

/* すでに渡した書き込みは停止済みとみなさず、発行時の記録と写しを残す。 */
static void invalidate_extent(ipm_storage_t *storage) {
	storage->closed = true;
	/* 送出済みの事実は対応変更で消さない。確認が届くまで再送も回収もしない。 */
	if (storage->phase == IpmStorageUnconfirmed || storage->phase == IpmStorageDelivering) return;
	if (storage->phase != IpmStorageWriting) {
		quarantine(storage, storage->phase == IpmStorageRecorded ? issued(storage) : NULL);
		return;
	}

	ipm_ea01_record_t *record = issued(storage);
	if (record) record->result = unknown_write;
}

static ipm_storage_mapping_t registered_mapping(const ipm_storage_extent_t *entry) {
	return (ipm_storage_mapping_t){
		.backing = entry->backing, .file = entry->file, .medium = entry->medium,
		.first_block = entry->first_block, .blocks = entry->blocks,
	};
}

static bool same_mapping(const ipm_storage_mapping_t *a, const ipm_storage_mapping_t *b) {
	return same_backing(&a->backing, &b->backing) && same_ref(a->file, b->file) &&
	       same_ref(a->medium, b->medium) && a->first_block == b->first_block && a->blocks == b->blocks;
}

/* 同じセクターにある別名を元のファイルとして認めない。削除後も行は再利用されない。 */
static bool same_entry(const ipm_storage_extent_t *extent, const ipm_storage_binding_t *observed) {
	if (observed->links != 1 || !observed->name.data || !observed->name.len ||
	    observed->name.len > IpmEntryNameMax || !same_ref(extent->owner, observed->owner))
		return false;

	const ipm_directory_t *parent = extent->directory;
	const ipm_directory_entry_t *entry = ipm_directory_file(parent, extent->file, extent->owner);
	return entry && entry->reservation == extent->storage &&
	       same_ref(parent->slot->policy.directory, observed->parent) &&
	       entry->length == observed->name.len && !memcmp(entry->name, observed->name.data, entry->length);
}

bool ipm_storage_observe_file(ipm_storage_registry_t *registry, size_t slot,
			      const ipm_storage_binding_t *observed) {
	if (!registry || !registry->entries || !registry->count) return false;
	if (!observed || slot >= registry->count || !same_entry(&registry->entries[slot], observed))
		return ipm_storage_observe_mapping(registry, slot, NULL);
	return ipm_storage_observe_mapping(registry, slot, &observed->mapping);
}

/* 区画だけの通知では、既に観測したファイルの移動を取り消せない。 */
bool ipm_storage_observe_backing(ipm_storage_registry_t *registry, size_t slot,
				 const ipm_storage_backing_t *observed) {
	if (!registry || !registry->entries || !registry->count) return false;
	if (!observed || slot >= registry->count)
		return ipm_storage_observe_mapping(registry, slot, NULL);

	ipm_storage_mapping_t map = registered_mapping(&registry->entries[slot]);
	map.backing = *observed;
	return ipm_storage_observe_mapping(registry, slot, &map);
}

bool ipm_storage_observe_mapping(ipm_storage_registry_t *registry, size_t slot,
				 const ipm_storage_mapping_t *observed) {
	if (!registry || !registry->entries || !registry->count) return false;
	const ipm_storage_extent_t *entry = slot < registry->count ? &registry->entries[slot] : NULL;
	if (entry && observed) {
		const ipm_storage_mapping_t expected = registered_mapping(entry);
		if (same_mapping(&expected, observed))
			return !__atomic_load_n(&registry->changed, __ATOMIC_ACQUIRE);
	}

	/* 最初の観測だけが記録する。記録中に別の通知が来ても待たずに範囲不明とする。 */
	if (__atomic_exchange_n(&registry->changed, true, __ATOMIC_ACQ_REL)) {
		if (!__atomic_load_n(&registry->conflict_ready, __ATOMIC_ACQUIRE) ||
		    !observed || slot != registry->conflict_slot || !same_mapping(&registry->conflict, observed))
			__atomic_store_n(&registry->unknown, true, __ATOMIC_RELEASE);
		return false;
	}

	registry->conflict_slot = slot;
	if (observed) registry->conflict = *observed;
	if (!entry || !observed || !valid_ref(observed->file) || !valid_ref(observed->medium) ||
	    !observed->blocks || !covers(&observed->backing, observed->first_block, observed->blocks) ||
	    !same_resource(entry->backing.space, observed->backing.space))
		__atomic_store_n(&registry->unknown, true, __ATOMIC_RELEASE);
	__atomic_store_n(&registry->conflict_ready, true, __ATOMIC_RELEASE);

	/* 使用中の記録は受付担当が隔離する。空いている場合だけこの場で引き取る。 */
	for (size_t i = 0; i < registry->count; ++i) {
		ipm_ea01_scope_t *scope = registry->entries[i].receiver;
		const uint8_t flags = IpmReceiveActive | IpmReceiveInvalidated;
		if (!__atomic_fetch_or(&scope->receiving, flags, __ATOMIC_ACQ_REL))
			ipm_ea01_finish_receive(scope);
	}
	return false;
}

/* 公開を止めている間だけ表を更新する。失敗した領域は再公開せず隔離する。 */
static bool record_contents(const ipm_storage_t *storage, const ipm_storage_ticket_t *ticket) {
	const ipm_storage_reader_t *reader = &storage->reader;
	if (!reader->deliver) return true;

	const uint64_t start = ticket->first_block - ticket->extent_start;
	if (start >= reader->count || ticket->blocks > reader->count - start ||
	    !ticket->blocks || ticket->blocks > IpmStorageLimit / IpmStorageBlock) return false;

	for (size_t i = 0; i < ticket->blocks; ++i) {
		const uint8_t *block = storage->snapshot + i * IpmStorageBlock;
		if (!reader->measure(block, IpmStorageBlock, reader->digests[start + i].bytes)) return false;
	}
	return true;
}

static bool observe_write(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			 const ipm_storage_ticket_t *ticket, uint64_t written, bool durable) {
	if (!bound(storage) || storage->phase != IpmStorageWriting || !ticket ||
	    !same_ref(sender, storage->ticket.adapter) || !same_ticket(ticket, &storage->ticket))
		return false;

	/* 媒体側の同期が届くまでは、先着した成功通知を完了の証拠にしない。 */
	const bool attached = storage->registry && storage->registry->volume;
	if (attached && durable && written == ticket->blocks * IpmStorageBlock &&
	    __atomic_load_n(&storage->synced_serial, __ATOMIC_ACQUIRE) != storage->data_serial &&
	    ipm_storage_registered(storage))
		return false;

	ipm_ea01_record_t *record = issued(storage);
	if (!record || attached != (storage->data_serial != 0) ||
	    !ipm_storage_registered(storage) || !ipm_storage_current(storage, ticket) ||
	    !durable || written != ticket->blocks * IpmStorageBlock || !record_contents(storage, ticket))
		return quarantine(storage, record);

	if (!ticket->version) {
		const uint64_t done = storage->initialized_blocks;
		if (done >= ticket->extent_blocks || ticket->first_block != ticket->extent_start + done ||
		    !ticket->blocks || ticket->blocks > ticket->extent_blocks - done)
			return quarantine(storage, record);
		storage->initialized_blocks += ticket->blocks;
		if (!ipm_storage_open(storage)) return quarantine(storage, record);
	}
	storage->phase = IpmStorageRecorded;
	return true;
}

/* 中間状態の進捗は、直前に永続化を確認した範囲の終端と一致する必要がある。 */
static bool initialized_through_ticket(const ipm_storage_t *storage) {
	const ipm_storage_ticket_t *ticket = &storage->ticket;
	const uint64_t done = storage->initialized_blocks;
	return done <= ticket->extent_blocks && ticket->blocks && ticket->blocks <= done &&
	       ticket->first_block == ticket->extent_start + (done - ticket->blocks);
}

static bool initialize_next(ipm_storage_t *storage) {
	if (!bound(storage) || storage->phase != IpmStorageRecorded || storage->ticket.version ||
	    storage->initialized_blocks >= storage->ticket.extent_blocks) return false;

	ipm_ea01_record_t *record = issued(storage);
	if (!record || !ipm_storage_current(storage, &storage->ticket) || !initialized_through_ticket(storage))
		return quarantine(storage, record);

	const ipm_ea01_result_t result = initialize(storage, &storage->request);
	if (result.phase == IpmEa01NotIssued) return quarantine(storage, record);
	record->result = result;
	return true;
}

static bool publish(ipm_storage_t *storage) {
	if (!bound(storage) || storage->phase != IpmStorageRecorded) return false;
	ipm_ea01_record_t *record = issued(storage);
	const ipm_storage_ticket_t *ticket = &storage->ticket;
	if (!record || !ipm_storage_current(storage, ticket) ||
	    !ticket->blocks || ticket->blocks > IpmStorageLimit / IpmStorageBlock)
		return quarantine(storage, record);
	const size_t size = (size_t)ticket->blocks * IpmStorageBlock;
	if (!ticket->version && !initialized_through_ticket(storage)) return quarantine(storage, record);
	if (!ticket->version && storage->initialized_blocks != ticket->extent_blocks) return false;

	/* 読み戻しから公開まで受付を保持し、途中で届いた停止を公開前に反映する。 */
	if (storage->registry->volume && !ipm_data_confirm_publication(storage))
		return quarantine(storage, record);

	const ipm_storage_boundary_t action = ticket->version ? IpmStoragePublish : IpmStorageBindPublish;
	if (!permitted(storage, action, &storage->request, ticket) || storage->phase != IpmStorageRecorded ||
	    !ipm_storage_begin_handoff(storage))
		return quarantine(storage, record);

	if (!ticket->version) directory_entry(storage)->bound = true;
	else ipm_storage_clear_snapshot(storage, size);
	storage->version++;
	storage->phase = IpmStorageReady;
	record->result = success;
	return true;
}

/* 遅延通知と初期化の続きも通常要求と同じ受付枠で順序付ける。 */
static ipm_ea01_scope_t *begin_update(ipm_storage_t *storage) {
	if (!storage || !storage->scope || !ipm_ea01_begin_observation(storage->scope)) return NULL;
	return storage->scope;
}

bool ipm_storage_confirm_read(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			      const ipm_storage_ticket_t *ticket, ipm_storage_delivery_t result) {
	ipm_ea01_scope_t *scope = begin_update(storage);
	if (!scope) return false;

	const bool confirmed = confirm_read(storage, sender, ticket, result);
	ipm_ea01_finish_receive(scope);
	return confirmed;
}

bool ipm_storage_observe(ipm_storage_t *storage, ipm_ea01_ref_t sender,
			 const ipm_storage_ticket_t *ticket, uint64_t written, bool durable) {
	ipm_ea01_scope_t *scope = begin_update(storage);
	if (!scope) return false;

	const bool recorded = observe_write(storage, sender, ticket, written, durable);
	ipm_ea01_finish_receive(scope);
	return recorded;
}

bool ipm_storage_initialize_next(ipm_storage_t *storage) {
	ipm_ea01_scope_t *scope = begin_update(storage);
	if (!scope) return false;

	const bool issued_next = initialize_next(storage);
	ipm_ea01_finish_receive(scope);
	return issued_next;
}

bool ipm_storage_publish(ipm_storage_t *storage) {
	ipm_ea01_scope_t *scope = begin_update(storage);
	if (!scope) return false;

	const bool published = publish(storage);
	ipm_ea01_finish_receive(scope);
	return published;
}

bool ipm_storage_close(void *context, ipm_ea01_ref_t file) {
	ipm_storage_t *storage = context;
	if (!storage || !same_ref(file, storage->file)) return false;
	if (storage->registry && __atomic_load_n(&storage->registry->changed, __ATOMIC_ACQUIRE)) {
		invalidate_extent(storage);
		return true;
	}

	storage->closed = true;
	/* 初期化の区切りでは処理中の転送がない。次の発行を待たずに隔離できる。 */
	if (storage->phase == IpmStorageRecorded && !storage->ticket.version)
		quarantine(storage, issued(storage));
	return true;
}

ipm_ea01_control_phase_t ipm_storage_stop_status(void *context, ipm_ea01_ref_t file) {
	const ipm_storage_t *storage = context;
	if (!storage || !storage->closed || !same_ref(file, storage->file)) return IpmEa01ControlBlocked;
	if (storage->phase == IpmStorageQuarantined) return IpmEa01ControlQuarantined;
	return storage->phase == IpmStorageReady ? IpmEa01ControlStopped : IpmEa01ControlDraining;
}
