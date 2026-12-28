/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory_media.h"
#include "ea01_ref.h"
#include "wire_write.h"

#include <string.h>

_Static_assert(IpmDirectorySectors * IpmStorageBlock == IpmStorageLimit, "directory page size");

/* 未使用は全ゼロ。作成と削除は同じ識別子を持ち、削除後も使用済みの世代を残す。 */
static void encode(uint8_t *page, const ipm_directory_rule_t *rule, uint8_t version) {
	memset(page, 0, IpmStorageLimit);
	if (!version) return;

	/* 形式、内容版、親、ファイル、所有者、名前を固定順序で記録する。 */
	page[0] = 0x86;
	page[1] = 1;
	page[2] = version;
	size_t at = 3;
	const ipm_ea01_ref_t refs[] = {rule->parent, rule->file, rule->system};
	for (size_t i = 0; i < 3; ++i) {
		page[at++] = 0x82;
		at += ipm_write_cbor_uint(page + at, refs[i].id);
		at += ipm_write_cbor_uint(page + at, refs[i].generation);
	}
	const size_t width = ipm_write_cbor_uint(page + at, rule->length);
	page[at] |= 0x60;
	memcpy(page + at + width, rule->name, rule->length);
}

static bool authorize(void *context, const ipm_ea01_submit_t *submit, ipm_directory_action_t action,
		      ipm_ea01_ref_t parent, const ipm_directory_entry_t *entry) {
	const ipm_directory_media_t *media = context;
	const ipm_directory_t *directory = &media->directory;
	const ipm_data_volume_t *volume = media->volume;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	return ipm_directory_matches_rule(directory, rule, volume->policy.boot_epoch) &&
	       !volume->metadata_pending &&
	       !__atomic_load_n(&volume->stopped, __ATOMIC_ACQUIRE) &&
	       ipm_directory_permits(rule, submit, action, parent, entry);
}

/* この受付から参照を外部に公開しない。別途予約・結合した行は削除対象にしない。 */
static bool can_unlink(void *context, ipm_ea01_ref_t file) {
	const ipm_directory_media_t *media = context;
	return media->entry.linked && !media->entry.bound && !media->entry.reservation &&
	       same_ref(media->entry.file, file);
}

static ipm_directory_status_t handoff(void *context, const ipm_directory_change_t *change) {
	ipm_directory_media_t *media = context;
	const ipm_directory_rule_t *rule = media->directory.slot->policy.rule;
	if (change->action != IpmFileCreate && change->action != IpmFileUnlink) return IpmDirectoryUnknown;
	const uint8_t version = change->action == IpmFileCreate ? 0 : 1;
	if (change->version != version || change->version != media->directory.version ||
	    !same_ref(change->file, rule->file) || !same_ref(change->owner, rule->system) ||
	    !same_ref(change->parent, rule->parent) || change->length != rule->length ||
	    change->length > IpmEntryNameMax || memcmp(change->name, rule->name, change->length))
		return IpmDirectoryUnknown;

	encode(media->before, rule, version);
	encode(media->after, rule, version + 1);
	if (!ipm_data_replace_directory(media->volume, media->before, media->after))
		return IpmDirectoryUnknown;
	return IpmDirectoryCommitted;
}

bool ipm_directory_bind_media(ipm_directory_catalog_t *catalog, ipm_directory_media_t *media,
			      ipm_data_volume_t *volume,
			      const ipm_ea01_scope_config_t *receiver) {
	if (!media || media->volume || !volume || !volume->lease) return false;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	if (!rule || !rule->reserved_tail || !receiver || receiver->reference_epoch != volume->policy.boot_epoch ||
	    rule->system.id != volume->policy.client.id || rule->system.generation != volume->policy.client.generation)
		return false;

	const ipm_directory_policy_t policy = {
		.directory = rule->parent, .first_file = rule->file.id, .rule = rule,
		.authorize = authorize, .can_unlink = can_unlink, .handoff = handoff, .context = media,
	};
	if (!ipm_directory_bind(catalog, &media->directory, &policy, &media->entry, 1, receiver)) return false;
	media->volume = volume;
	return true;
}
