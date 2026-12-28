/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory_media.h"
#include "ea01_ref.h"
#include "ipm_endian.h"
#include "ea01.h"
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

/* 作成した名前への割り当てを許された System にだけ、確定後の参照を返す。 */
static bool disclose(void *context, const ipm_ea01_submit_t *submit, ipm_ea01_source_t source,
		     ipm_ea01_ref_t file) {
	const ipm_directory_media_t *media = context;
	const ipm_data_volume_t *volume = media->volume;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	return ipm_directory_valid_rights(rule) && rule->bind.id && !volume->pending.serial &&
	       same_ref(source.principal, rule->system) && same_ref(source.reply_endpoint, (ipm_ea01_ref_t){17, 1}) &&
	       same_ref(file, rule->file) && authorize(context, submit, IpmFileCreate, rule->parent, &media->entry);
}

/* 別途予約・結合した行は削除対象にしない。 */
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
	if (!ipm_directory_valid_rights(rule) || !rule->reserved_tail ||
	    !receiver || receiver->reference_epoch != volume->policy.boot_epoch ||
	    rule->system.id != volume->policy.client.id || rule->system.generation != volume->policy.client.generation)
		return false;

	const ipm_directory_policy_t policy = {
		.directory = rule->parent, .first_file = rule->file.id, .rule = rule,
		.authorize = authorize, .disclose = rule->bind.id ? disclose : NULL,
		.can_unlink = can_unlink, .handoff = handoff, .context = media,
	};
	if (!ipm_directory_bind(catalog, &media->directory, &policy, &media->entry, 1, receiver)) return false;
	media->volume = volume;
	return true;
}

bool ipm_directory_open(ipm_directory_port_t *port, ipm_data_volume_t *volume) {
	if (!port || port->catalog.count || !volume || !volume->policy.directory_rule) return false;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	port->catalog = (ipm_directory_catalog_t){.slots = &port->slot, .capacity = 1};
	port->control = (ipm_ea01_control_record_t){
		.target = rule->parent, .id = {12, 1}, .stopper = rule->system, .observer = rule->system};
	const ipm_ea01_scope_config_t receiver = {
		.scope = {11, 1}, .owner = rule->system, .recipient = {17, 1},
		.reference_epoch = volume->policy.boot_epoch,
		.records = port->records, .count = IpmDirectoryReceipts,
		.envelopes = port->envelopes, .envelope_capacity = sizeof(port->envelopes),
		.controls = {.records = &port->control, .count = 1},
	};
	return ipm_directory_bind_media(&port->catalog, &port->media, volume, &receiver);
}

/* EA01 の台帳が保持するのはバッファ参照まで。再送時は参照先の内容も照合する。 */
static bool same_write(ipm_directory_extent_t *body, const uint8_t *message, size_t payload, bool write) {
	if (!body->write_serial) return true;
	ipm_cbor_reader_t reader = {message + IpmFrameHeaderSize, payload, 0};
	ipm_ea01_ref_t scope;
	uint64_t fields, serial;
	if (ipm_cbor_read_array(&reader, &fields) != IpmCborOk || !read_ref(&reader, &scope) ||
	    ipm_cbor_read_uint(&reader, &serial) != IpmCborOk) return false;
	if (serial != body->write_serial) return true;
	ipm_storage_digest_t digest;
	return write && body->measure && body->measure(body->input, sizeof(body->input), digest.bytes) &&
	       !memcmp(digest.bytes, body->digests[0].bytes, sizeof(digest.bytes));
}

/* 呼び出し元は mBoot が System に限定する。停止・委任や任意の返信先を受け付けない。 */
size_t ipm_directory_submit(ipm_directory_port_t *port, uint8_t *frame, size_t size) {
	if (!port || !port->media.volume || !frame || size < IpmEa01ReplyCapacity || size > IpmDirectoryFrame)
		return 0;
	const ipm_data_volume_t *volume = port->media.volume;
	if (volume->metadata_pending || volume->pending.serial || volume->stopped) return 0;
	uint8_t request[IpmDirectoryFrame];
	memcpy(request, frame, size);
	const uint8_t *message = request;
	const bool content = size == IpmDirectoryFrame && !memcmp(request, "FIO", 3);
	if (content) {
		if (!volume->policy.directory_rule->write.id || (request[3] != 1 && request[3] != 2)) return 0;
		size = ipm_read_le32(request + 4);
		if (size < IpmEa01ReplyCapacity || size > IpmDirectoryContent - 8) return 0;
		message += 8;
		for (size_t i = size + 8; i < (request[3] == 1 ? IpmDirectoryContent : IpmDirectoryFrame); ++i)
			if (request[i]) return 0;
	}

	ipm_frame_header_t header;
	ipm_ea01_ref_t scope;
	if (!request_reference(message, size, &header, &scope) || header.kind != IpmEa01Submit) return 0;
	const ipm_ea01_source_t source = {port->slot.owner, port->slot.recipient};
	if (scope.id != 13 || scope.generation != volume->policy.boot_epoch) {
		if (content) return 0;

		/* 媒体の往復で通信ページが上書きされる。要求の長さを超えて返信しない。 */
		uint8_t reply[IpmEa01ReferenceReplyCapacity];
		const size_t length = ipm_directory_receive(&port->catalog, source, message, size, reply, sizeof(reply));
		if (length > size) return 0;
		memcpy(frame, reply, length);
		return length;
	}

	ipm_directory_extent_t *body = &port->body;
	if (content) {
		body->writing = request[3] == 1;
		body->reading = request[3] == 2;
		if (body->writing) memcpy(body->input, request + IpmDirectoryContent, IpmDirectoryContent);
	}
	const size_t length = same_write(body, message, header.payload_len, body->writing) ?
		ipm_directory_bind_extent(port, source, message, size, frame) : 0;
	const bool disclosed = body->delivered && body->reading && length && !volume->stopped;
	if (disclosed) memcpy(frame + length, body->output, sizeof(body->output));
	memset(body->input, 0, sizeof(body->input));
	memset(body->output, 0, sizeof(body->output));
	body->delivered = body->writing = body->reading = false;
	return disclosed ? length + IpmDirectoryContent : length;
}
