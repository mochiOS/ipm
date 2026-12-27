/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory.h"
#include "clock_page.h"
#include "ea01_pending.h"
#include "ea01_ref.h"

#include <string.h>

static const ipm_ea01_result_t denied = {IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonDenied};
static const ipm_ea01_result_t success = {IpmEa01Completed, IpmEa01OutcomeSuccess, IpmEa01ReasonNone};

static bool close_directory(void *context, ipm_ea01_ref_t target) {
	ipm_directory_t *directory = context;
	if (!same_ref(directory->policy.directory, target)) return false;
	directory->closed = true;
	return true;
}

static ipm_ea01_control_phase_t stop_status(void *context, ipm_ea01_ref_t target) {
	const ipm_directory_t *directory = context;
	if (!directory->closed || !same_ref(directory->policy.directory, target)) return IpmEa01ControlBlocked;
	return IpmEa01ControlStopped;
}

/* UTF-8 の妥当性は CBOR の文字列読取時に検査する。名前の変換は行わない。 */
static bool read_name(ipm_cbor_reader_t *reader, ipm_cbor_span_t *name) {
	if (ipm_cbor_read_text(reader, name) != IpmCborOk || !name->len || name->len > IpmEntryNameMax)
		return false;
	if ((name->len == 1 && name->data[0] == '.') || (name->len == 2 && !memcmp(name->data, "..", 2)))
		return false;
	return !memchr(name->data, 0, name->len) && !memchr(name->data, '/', name->len);
}

static ipm_directory_entry_t *lookup(ipm_directory_t *directory, ipm_cbor_span_t name) {
	for (size_t i = 0; i < directory->count; ++i) {
		ipm_directory_entry_t *entry = &directory->entries[i];
		if (entry->linked && entry->length == name.len && !memcmp(entry->name, name.data, name.len))
			return entry;
	}
	return NULL;
}

static bool current(const ipm_directory_t *directory, ipm_ea01_ref_t parent, uint64_t version) {
	const ipm_ea01_control_record_t *control = directory->scope.config.controls.records;
	return !directory->closed && !control->closed && same_ref(control->target, parent) &&
	       same_ref(directory->policy.directory, parent) && version == directory->version && version != UINT64_MAX;
}

static bool allowed(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
		    ipm_directory_action_t action, const ipm_directory_entry_t *entry) {
	const ipm_directory_policy_t policy = directory->policy;
	const uint64_t version = directory->version;
	if (!current(directory, policy.directory, version) ||
	    !policy.authorize(policy.context, submit, action, policy.directory, entry))
		return false;
	if (action == IpmFileUnlink && !policy.can_unlink(policy.context, entry->file)) return false;

	return current(directory, policy.directory, version) && ipm_time_permits(policy.limit);
}

static ipm_ea01_result_t create(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
				ipm_cbor_span_t name, ipm_ea01_ref_t owner) {
	if (directory->count >= directory->capacity)
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure, IpmEa01ReasonResourceLimit};

	if (lookup(directory, name)) return denied;

	/* ファイル番号と世代は要求側に選ばせない。承認までは候補を表に載せない。 */
	const size_t slot = directory->count;
	ipm_directory_entry_t entry = {
		.file = {directory->policy.first_file + slot, directory->version + 1},
		.owner = owner, .length = name.len, .linked = true};
	memcpy(entry.name, name.data, name.len);
	if (!allowed(directory, submit, IpmFileCreate, &entry) || directory->count != slot)
		return denied;

	directory->entries[slot] = entry;
	directory->count++;
	directory->version++;
	return success;
}

static ipm_ea01_result_t unlink_entry(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
				      ipm_cbor_span_t name) {
	ipm_directory_entry_t *entry = lookup(directory, name);
	if (!entry) return denied;

	/* 認可した世代と依存確認後の対象が同じ場合だけ、名前を外す。 */
	const ipm_directory_entry_t target = *entry;
	if (!allowed(directory, submit, IpmFileUnlink, &target) || !entry->linked ||
	    !same_ref(entry->file, target.file) || !same_ref(entry->owner, target.owner) ||
	    entry->length != target.length || memcmp(entry->name, target.name, target.length))
		return denied;

	entry->linked = false;
	directory->version++;
	return success;
}

static ipm_ea01_result_t issue(void *context, const ipm_ea01_submit_t *submit) {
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
	    !current(directory, parent, directory->version) || !read_name(&reader, &name))
		return denied;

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

bool ipm_directory_bind(ipm_directory_t *directory, const ipm_directory_policy_t *policy,
			ipm_directory_entry_t *entries, size_t capacity, const ipm_ea01_scope_config_t *receiver) {
	if (!directory || directory->entries || directory->count || directory->version || directory->closed ||
	    !policy || !valid_ref(policy->directory) ||
	    !policy->authorize || !policy->can_unlink || !entries || !capacity || !policy->first_file ||
	    capacity - 1 > UINT64_MAX - policy->first_file || !receiver || receiver->query ||
	    receiver->controls.count != 1 || !receiver->controls.records || receiver->controls.records->closed ||
	    capacity > SIZE_MAX / sizeof(*entries) || !same_ref(receiver->controls.records->target, policy->directory))
		return false;

	ipm_ea01_scope_config_t config = *receiver;
	config.issue = issue;
	config.context = directory;
	config.controls.close = close_directory;
	config.controls.observe = stop_status;
	config.controls.context = directory;
	if (!ipm_ea01_bind(&directory->scope, &config)) return false;

	directory->policy = *policy;
	directory->entries = entries;
	directory->capacity = capacity;
	return true;
}
