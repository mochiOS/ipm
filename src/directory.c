/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory_internal.h"
#include "storage_internal.h"
#include "clock_page.h"
#include "ea01_pending.h"
#include "ea01_gate.h"
#include "ea01_ref.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
static const ipm_ea01_result_t success = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};

/* 起動時と作成時で名前の比較規則をそろえる。 */
static bool valid_name(const ipm_cbor_span_t *name) {
	if (!name->len || name->len > IpmEntryNameMax) return false;
	if ((name->len == 1 && name->data[0] == '.') || (name->len == 2 && !memcmp(name->data, "..", 2)))
		return false;
	for (size_t i = 0; i < name->len; ++i) {
		if (!name->data[i] || name->data[i] == '/') return false;
	}
	return true;
}

static bool read_name(ipm_cbor_reader_t *reader, ipm_cbor_span_t *name) {
	return ipm_cbor_read_text(reader, name) == IpmCborOk && valid_name(name);
}

/* 起動時の行は IPM 所有の未公開領域にある。重複判定に未検査の長さを使わない。 */
bool ipm_directory_initial(const ipm_directory_t *directory, size_t index) {
	if (!directory || !directory->slot || index >= directory->slot->capacity) return false;
	const ipm_directory_entry_t *entries = directory->slot->entries;
	const ipm_directory_entry_t *entry = &entries[index];
	const ipm_cbor_span_t name = {entry->name, entry->length};
	if (entry->linked || entry->bound || entry->reservation ||
	    entry->file.id != directory->slot->policy.first_file + index ||
	    (index && entry->file.generation <= entries[index - 1].file.generation) ||
	    !valid_name(&name) || !ipm_valid_utf8(name.data, name.len)) return false;

	for (size_t i = 0; i < index; ++i) {
		if (entries[i].length == name.len && !memcmp(entries[i].name, name.data, name.len)) return false;
	}
	return true;
}

static ipm_directory_entry_t *lookup(ipm_directory_t *directory, ipm_cbor_span_t name) {
	for (size_t i = 0; i < directory->count; ++i) {
		ipm_directory_entry_t *entry = &directory->slot->entries[i];
		if (entry->linked && entry->length == name.len && !memcmp(entry->name, name.data, name.len))
			return entry;
	}
	return NULL;
}

static bool current(const ipm_directory_t *directory, ipm_ea01_ref_t parent, uint64_t version) {
	const ipm_ea01_control_record_t *control = directory->scope.config.controls.records;
	return ipm_directory_registered(directory) && !directory->closed && !control->closed &&
	       same_ref(control->target, parent) && version == directory->version && version != UINT64_MAX;
}

/* 番号から予約済みの行を引き、現在の名前と所有者に対応する世代だけを返す。 */
ipm_directory_entry_t *ipm_directory_file(const ipm_directory_t *directory, ipm_ea01_ref_t file,
					 ipm_ea01_ref_t owner) {
	if (!directory || !ipm_directory_registered(directory) ||
	    __atomic_load_n(&directory->closed, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&directory->slot->stop->closed, __ATOMIC_ACQUIRE) ||
	    file.id < directory->slot->policy.first_file)
		return NULL;

	const uint64_t index = file.id - directory->slot->policy.first_file;
	if (index >= __atomic_load_n(&directory->count, __ATOMIC_ACQUIRE)) return NULL;
	ipm_directory_entry_t *entry = &directory->slot->entries[index];
	return __atomic_load_n(&entry->linked, __ATOMIC_ACQUIRE) &&
	       same_ref(entry->file, file) && same_ref(entry->owner, owner) ? entry : NULL;
}

static bool allowed(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
		    ipm_directory_action_t action, const ipm_directory_entry_t *entry) {
	const ipm_directory_policy_t *policy = &directory->slot->policy;
	const uint64_t version = directory->version;
	if (!current(directory, policy->directory, version) ||
	    !policy->authorize(policy->context, submit, action, policy->directory, entry))
		return false;
	if (action == IpmFileUnlink && !policy->can_unlink(policy->context, entry->file)) return false;

	return current(directory, policy->directory, version) && ipm_time_permits(policy->limit);
}

static ipm_ea01_result_t create(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
				ipm_cbor_span_t name, ipm_ea01_ref_t owner) {
	if (directory->count >= directory->slot->capacity)
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonResourceLimit};

	if (lookup(directory, name)) return denied;

	/* ファイル番号と世代は要求側に選ばせない。承認までは候補を表に載せない。 */
	const size_t slot = directory->count;
	ipm_directory_entry_t entry = {
		.file = {directory->slot->policy.first_file + slot, directory->version + 1},
		.owner = owner, .length = name.len, .linked = true};
	if (name.len > sizeof(entry.name)) return denied;
	for (size_t i = 0; i < name.len; ++i) entry.name[i] = name.data[i];
	if (!allowed(directory, submit, IpmFileCreate, &entry) || directory->count != slot ||
	    !ipm_ea01_begin_handoff(&directory->scope))
		return denied;

	directory->slot->entries[slot] = entry;
	__atomic_store_n(&directory->count, slot + 1, __ATOMIC_RELEASE);
	directory->version++;
	return success;
}

static bool idle(const ipm_directory_t *directory, const ipm_directory_entry_t *entry) {
	const ipm_storage_t *file = entry->reservation;
	if (!file) return true;

	return file->directory == directory && ipm_storage_registered(file) &&
	       same_ref(file->file, entry->file) && same_ref(file->scope->config.owner, entry->owner) &&
	       file->phase == IpmStorageReady;
}

static ipm_ea01_result_t commit_unlink(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
				       ipm_directory_entry_t *entry) {
	if (!idle(directory, entry)) return denied;

	/* 認可した世代と依存確認後の対象が同じ場合だけ、名前を外す。 */
	const ipm_directory_entry_t target = *entry;
	if (!allowed(directory, submit, IpmFileUnlink, &target) || !entry->linked ||
	    entry->reservation != target.reservation || !idle(directory, entry) ||
	    !same_ref(entry->file, target.file) || !same_ref(entry->owner, target.owner) ||
	    entry->length != target.length || memcmp(entry->name, target.name, target.length) ||
	    !ipm_ea01_begin_handoff(&directory->scope) || !idle(directory, entry))
		return denied;

	__atomic_store_n(&entry->linked, false, __ATOMIC_RELEASE);
	directory->version++;
	return success;
}

/* 親の受付中に対象ファイルだけを確保する。書き込みや公開が進行中なら待たない。 */
static ipm_ea01_result_t unlink_entry(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
				      ipm_cbor_span_t name) {
	ipm_directory_entry_t *entry = lookup(directory, name);
	if (!entry) return denied;
	if (!entry->reservation) return commit_unlink(directory, submit, entry);

	ipm_ea01_scope_t *scope = entry->reservation->scope;
	if (!scope || !ipm_ea01_begin_observation(scope)) return denied;

	const ipm_ea01_result_t result = commit_unlink(directory, submit, entry);
	ipm_ea01_finish_receive(scope);
	return result;
}

ipm_ea01_result_t ipm_directory_issue(void *context, const ipm_ea01_submit_t *submit) {
	ipm_directory_t *directory = context;
	const ipm_ea01_scope_t *scope = &directory->scope;
	if (submit->version != 1 || !same_ref(submit->principal, scope->config.owner) ||
	    !same_ref(submit->scope, scope->config.scope) || !ipm_ea01_pending(scope, submit))
		return denied;

	ipm_cbor_reader_t reader = {submit->arguments.data, submit->arguments.len, 0};
	ipm_ea01_ref_t parent, owner;
	ipm_cbor_span_t name;
	uint64_t count;
	if (ipm_cbor_read_array(&reader, &count) != IpmCborOk || !read_ref(&reader, &parent) ||
	    !read_name(&reader, &name)) return denied;

	/* 親は起動世代付きの資源参照。所有者は送信主体と同じ主体番号で照合する。 */
	parent = local_ref(parent, scope->config.reference_epoch);
	if (!current(directory, parent, directory->version)) return denied;

	static const char add[] = "::ea::core::file_create", remove[] = "::ea::core::file_unlink";
	const ipm_cbor_span_t op = submit->operation;
	if (count == 3 && op.len == sizeof(add) - 1 && !memcmp(op.data, add, op.len) &&
	    read_ref(&reader, &owner) && ipm_cbor_finish(&reader) == IpmCborOk)
		return create(directory, submit, name, owner);
	if (count == 2 && op.len == sizeof(remove) - 1 && !memcmp(op.data, remove, op.len) &&
	    ipm_cbor_finish(&reader) == IpmCborOk)
		return unlink_entry(directory, submit, name);
	return denied;
}
