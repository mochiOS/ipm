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
#include "ipm_endian.h"

#include <string.h>

static const char create_operation[] = "::ea::core::file_create";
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

/* 名前と本体は別の受付。各受付の中で操作と権限を一対一に固定する。 */
static const ipm_ea01_ref_t create_right = {8, 1}, unlink_right = {9, 1};
static const ipm_ea01_ref_t bind_right = {10, 1}, write_right = {8, 1}, read_right = {7, 1};

static bool absent(ipm_ea01_ref_t right) {
	return !right.id && !right.generation;
}

bool ipm_directory_valid_rights(const ipm_directory_rule_t *rule) {
	if (!rule) return false;
	const bool create = same_ref(rule->create, create_right);
	const bool unlink = same_ref(rule->unlink, unlink_right);
	if ((!create && !absent(rule->create)) || (!unlink && !absent(rule->unlink))) return false;

	const bool no_content = absent(rule->write) && absent(rule->read);
	if (absent(rule->bind)) return (create || unlink) && no_content;
	if (!rule->reserved_tail || !create || unlink || !same_ref(rule->bind, bind_right)) return false;
	return no_content || (same_ref(rule->write, write_right) && same_ref(rule->read, read_right));
}

/* 署名済みの媒体設定に続く一件。権限番号はこの受付の内側だけで解決する。 */
bool ipm_directory_decode_rule(ipm_directory_rule_t *out, const uint8_t *bytes, size_t size) {
	if (!out || !bytes || size <= 13 || size - 13 > IpmEntryNameMax) return false;

	const uint32_t system = ipm_read_le32(bytes), parent = ipm_read_le32(bytes + 4);
	const uint32_t file = ipm_read_le32(bytes + 8);
	const uint8_t rights = bytes[12] & 0x0f;
	const bool bind = (bytes[12] & 0x40) != 0;
	const bool content = bytes[12] == 0xf1;
	if (!content && (bind || (bytes[12] & 0x30)) && bytes[12] != 0xc1) return false;
	const ipm_cbor_span_t name = {bytes + 13, size - 13};
	if (system != 1 || !parent || !file || parent == file || !rights || (rights & ~3u) ||
	    !valid_name(&name) || !ipm_valid_utf8(name.data, name.len))
		return false;

	ipm_directory_rule_t rule = {
		.system = {system, 1}, .parent = {parent, 1}, .file = {file, 1}, .length = name.len};
	rule.reserved_tail = (bytes[12] & 0x80) != 0;
	if (content) {
		rule.write = write_right;
		rule.read = read_right;
	}
	if (bind) rule.bind = bind_right;
	if (rights & 1) rule.create = create_right;
	if (rights & 2) rule.unlink = unlink_right;
	memcpy(rule.name, name.data, name.len);
	*out = rule;
	return true;
}

/* 起動時の媒体予約は、同じ受付世代に登録済みの規則とのみ結び付ける。 */
bool ipm_directory_matches_rule(const ipm_directory_t *directory, const ipm_directory_rule_t *rule,
				uint64_t epoch) {
	if (!directory || !rule || !epoch || !ipm_directory_registered(directory) ||
	    directory->closed || directory->slot->stop->closed || directory->slot->reference_epoch != epoch)
		return false;

	const ipm_directory_rule_t *bound = directory->slot->policy.rule;
	return bound && bound->reserved_tail == rule->reserved_tail &&
	       same_ref(bound->system, rule->system) && same_ref(bound->parent, rule->parent) &&
	       same_ref(bound->file, rule->file) && same_ref(bound->create, rule->create) &&
	       same_ref(bound->write, rule->write) && same_ref(bound->read, rule->read) &&
	       same_ref(bound->bind, rule->bind) && same_ref(bound->unlink, rule->unlink) &&
	       bound->length == rule->length &&
	       rule->length <= IpmEntryNameMax && !memcmp(bound->name, rule->name, rule->length);
}

/* 同じ親にある別の予約では、署名されたファイルの存在を確認できない。 */
bool ipm_directory_reserved(const ipm_storage_registry_t *files, const ipm_directory_rule_t *rule,
			    uint64_t epoch) {
	if (!files || !files->entries || !rule || !epoch) return false;

	const ipm_directory_t *parent = NULL;
	const ipm_storage_t *target = NULL;
	for (size_t i = 0; i < files->count; ++i) {
		const ipm_storage_extent_t *extent = &files->entries[i];
		if (!ipm_directory_matches_rule(extent->directory, rule, epoch)) continue;
		if (parent && parent != extent->directory) return false;
		parent = extent->directory;

		if (!same_ref(extent->file, rule->file)) continue;
		if (target || !extent->storage || extent->storage->registry != files ||
		    extent->storage->slot != i || !same_ref(extent->owner, rule->system))
			return false;
		target = extent->storage;
	}
	if (!target || !ipm_storage_boot_scope(target, epoch) || !ipm_storage_open(target)) return false;

	const ipm_directory_entry_t *entry = ipm_directory_file(parent, rule->file, rule->system);
	return entry && entry->reservation == target && entry->length == rule->length &&
	       !memcmp(entry->name, rule->name, rule->length);
}

/* 申請元は受付が確認した VM。サービス名や要求内のパスを本人確認に使わない。 */
bool ipm_directory_permits(const ipm_directory_rule_t *rule, const ipm_ea01_submit_t *submit,
			   ipm_directory_action_t action, ipm_ea01_ref_t parent,
			   const ipm_directory_entry_t *entry) {
	if (!rule || !submit || !entry || !valid_ref(rule->system) || !valid_ref(rule->parent) ||
	    !valid_ref(rule->file) || !same_ref(rule->system, submit->principal) ||
	    !same_ref(rule->system, entry->owner) || !same_ref(rule->parent, parent) ||
	    !same_ref(rule->file, entry->file) || rule->length != entry->length)
		return false;

	const ipm_cbor_span_t name = {rule->name, rule->length};
	if (!valid_name(&name) || memcmp(rule->name, entry->name, rule->length) ||
	    !valid_ref(submit->authority) || same_ref(rule->create, rule->unlink))
		return false;

	if (action == IpmFileCreate) return same_ref(rule->create, submit->authority);
	if (action == IpmFileUnlink) return same_ref(rule->unlink, submit->authority);
	return false;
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
	if (policy->rule && !ipm_directory_permits(policy->rule, submit, action, policy->directory, entry))
		return false;
	if (!policy->handoff || !current(directory, policy->directory, version) ||
	    !policy->authorize(policy->context, submit, action, policy->directory, entry))
		return false;
	if (action == IpmFileUnlink && !policy->can_unlink(policy->context, entry->file)) return false;

	return current(directory, policy->directory, version) &&
	       ipm_time_matches(&directory->request_time, policy->limit) && ipm_time_permits(policy->limit);
}

/* 親の受付と対象の予約を保持したまま、確定した変更だけを名前表へ反映する。 */
static ipm_ea01_result_t persist(ipm_directory_t *directory, const ipm_ea01_submit_t *submit,
				ipm_directory_action_t action, const ipm_directory_entry_t *entry) {
	const ipm_directory_policy_t *policy = &directory->slot->policy;
	if (!policy->handoff || entry->length > IpmEntryNameMax) return denied;

	ipm_directory_change_t change = {
		.scope = submit->scope, .parent = policy->directory, .file = entry->file, .owner = entry->owner,
		.serial = submit->serial, .version = directory->version, .action = action, .length = entry->length};
	memcpy(change.name, entry->name, entry->length);

	const ipm_directory_status_t status = policy->handoff(policy->context, &change);
	if (status == IpmDirectoryCommitted) return success;
	if (status == IpmDirectoryUnchanged)
		return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeFailure, IpmEa01ReasonDeviceFailure};

	/* 結果が確定しない親は旧状態で再利用できない。 */
	__atomic_store_n(&directory->closed, true, __ATOMIC_RELEASE);
	return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone, IpmEa01ReasonResultUnavailable};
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

	const ipm_ea01_result_t result = persist(directory, submit, IpmFileCreate, &entry);
	if (result.outcome != IpmEa01OutcomeSuccess) return result;

	directory->slot->entries[slot] = entry;
	__atomic_store_n(&directory->count, slot + 1, __ATOMIC_RELEASE);
	directory->version++;
	return success;
}

/* 作成と参照の開示は別の発行。停止が間に入っても確定した名前は戻さない。 */
ipm_ea01_ref_t ipm_directory_created(void *context, const ipm_ea01_submit_t *submit,
				    ipm_ea01_source_t source) {
	ipm_directory_t *directory = context;
	const ipm_directory_policy_t *policy = &directory->slot->policy;
	const ipm_ea01_ref_t hidden = {0};
	const uint64_t version = directory->version;
	if (!policy->disclose || submit->operation.len != sizeof(create_operation) - 1 ||
	    memcmp(submit->operation.data, create_operation, submit->operation.len) ||
	    !directory->count || !current(directory, policy->directory, version))
		return hidden;

	/* 受付を解放するまでは、今回作成した行が末尾にある。 */
	const ipm_directory_entry_t *entry = &directory->slot->entries[directory->count - 1];
	const ipm_ea01_ref_t file = entry->file;
	ipm_ea01_end_handoff(&directory->scope);
	if (file.generation != version || !same_ref(entry->owner, source.principal) ||
	    !ipm_time_matches(&directory->request_time, policy->limit) ||
	    !policy->disclose(policy->context, submit, source, file) ||
	    !current(directory, policy->directory, version) ||
	    ipm_directory_file(directory, file, source.principal) != entry ||
	    !ipm_time_matches(&directory->request_time, policy->limit) || !ipm_time_permits(policy->limit) ||
	    !ipm_ea01_begin_handoff(&directory->scope))
		return hidden;
	return file;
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

	const ipm_ea01_result_t result = persist(directory, submit, IpmFileUnlink, &target);
	if (result.outcome != IpmEa01OutcomeSuccess) return result;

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

	directory->request_time = ipm_time_capture(directory->slot->policy.limit);
	static const char remove[] = "::ea::core::file_unlink";
	const ipm_cbor_span_t op = submit->operation;
	if (count == 3 && op.len == sizeof(create_operation) - 1 && !memcmp(op.data, create_operation, op.len) &&
	    read_ref(&reader, &owner) && ipm_cbor_finish(&reader) == IpmCborOk)
		return create(directory, submit, name, owner);
	if (count == 2 && op.len == sizeof(remove) - 1 && !memcmp(op.data, remove, op.len) &&
	    ipm_cbor_finish(&reader) == IpmCborOk)
		return unlink_entry(directory, submit, name);
	return denied;
}
