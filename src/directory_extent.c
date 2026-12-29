/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory_media.h"
#include "ea01_ref.h"
#include "ea01.h"
#include "storage_internal.h"
#include "clock_page.h"
#include "ipm_endian.h"
#include "wire_write.h"

#include <string.h>

/* ここでは IPM 内に退避するだけで、返信先への引き渡しはまだ確定しない。 */
static ipm_storage_delivery_t stage_read(void *context, const ipm_storage_ticket_t *ticket, ipm_cbor_span_t bytes) {
	ipm_directory_port_t *port = context;
	ipm_directory_extent_t *body = &port->body;
	if (!body->reading || body->consumed || ticket->serial != body->file.ticket.serial ||
	    !same_ref(ticket->recipient, port->slot.recipient) || !same_ref(ticket->file, body->file.file) ||
	    ticket->version != 2 || ticket->offset || bytes.data != body->file.snapshot ||
	    bytes.len != sizeof(body->output)) return IpmStorageNotDelivered;
	memcpy(body->output, bytes.data, bytes.len);
	body->staged = true;
	body->consumed = true;
	return IpmStorageUncertain;
}

static bool authorize(void *context, ipm_storage_boundary_t action,
		      const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	ipm_directory_port_t *port = context;
	const ipm_data_volume_t *volume = port->media.volume;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	if (!ticket || !rule || !rule->bind.id || volume->stopped ||
	    !same_ref(ticket->file, rule->file) || ticket->first_block != volume->policy.sectors ||
	    !ipm_directory_matches_rule(&port->media.directory, rule, volume->policy.boot_epoch)) return false;

	const ipm_directory_extent_t *body = &port->body;
	if (action == IpmStorageBind || action == IpmStorageBindPublish)
		return !body->reading && !body->writing && same_ref(submit->authority, rule->bind) &&
		       ticket->blocks == IpmDirectorySectors && !ticket->version;
	if (ticket->blocks != 1) return false;
	if (action == IpmStorageWrite || action == IpmStoragePublish)
		return body->writing && ticket->version == 1 && rule->write.id && same_ref(submit->authority, rule->write);
	return (action == IpmStorageRead || action == IpmStorageDisclose) && body->reading &&
	       (!body->consumed || (action == IpmStorageDisclose && body->staged)) &&
	       ticket->version == 2 && !ticket->offset && ticket->length == IpmDirectoryContent &&
	       rule->read.id && same_ref(submit->authority, rule->read);
}

static bool transfer(void *context, const ipm_storage_ticket_t *ticket,
		     const uint8_t *bytes, size_t size) {
	ipm_directory_port_t *port = context;
	ipm_storage_t *file = &port->body.file;
	return ticket == &file->ticket && bytes == file->snapshot && size == (ticket->version ? IpmStorageBlock : IpmStorageLimit) &&
	       ipm_data_transfer_file(file);
}

/* 名前の受付とは別の台帳で、起動世代ごとに一つの固定領域を扱う。 */
static bool prepare(ipm_directory_port_t *port) {
	ipm_directory_extent_t *body = &port->body;
	ipm_data_volume_t *volume = port->media.volume;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	body->control = (ipm_ea01_control_record_t){
		.target = rule->file, .id = {14, 1}, .stopper = rule->system, .observer = rule->system};
	ipm_storage_t *file = &body->file;
	file->backing = (ipm_storage_backing_t){
		.space = {1, 1}, .resource = {10, 2}, .base = volume->policy.sectors, .blocks = IpmDirectorySectors};
	file->directory = &port->media.directory;
	file->scope = &body->scope;
	file->file = rule->file;
	file->medium = (ipm_ea01_ref_t){6, 2};
	file->adapter = (ipm_ea01_ref_t){volume->policy.adapter.id, volume->policy.adapter.generation};
	file->blocks = IpmDirectorySectors;
	file->authorize = authorize;
	file->handoff = transfer;
	file->context = port;
	if (rule->write.id && rule->read.id) {
		file->buffer = (ipm_ea01_ref_t){4, 1};
		file->input = (ipm_cbor_span_t){body->input, sizeof(body->input)};
		file->input_version = 1;
		file->reader = (ipm_storage_reader_t){
			.deliver = stage_read, .measure = body->measure,
			.digests = body->digests, .count = IpmDirectorySectors};
	}
	const ipm_ea01_scope_config_t config = {
		.scope = {13, volume->policy.boot_epoch}, .owner = rule->system, .recipient = port->slot.recipient,
		.records = body->records, .count = 8, .envelopes = body->envelopes,
		.envelope_capacity = sizeof(body->envelopes), .issue = ipm_storage_issue, .context = file,
		.controls = {&body->control, 1, ipm_storage_close, ipm_storage_stop_status, file},
	};
	body->extent.storage = file;
	return ipm_ea01_bind(&body->scope, &config) &&
	       ipm_storage_register(&body->registry, &body->extent, 1) &&
	       ipm_data_attach_extent(volume, &body->registry);
}

/* 読み取りの受付を解放した後に確定した停止や版の変更も、返信前に反映する。 */
static bool copy_read(ipm_directory_port_t *port, uint8_t *destination) {
	ipm_directory_extent_t *body = &port->body;
	ipm_storage_t *file = &body->file;
	const ipm_storage_ticket_t *ticket = &file->ticket;
	if (!ipm_ea01_begin_observation(&body->scope)) return false;

	const bool allowed = body->consumed && file->scope == &body->scope &&
		file->registry == &body->registry && body->registry.volume == port->media.volume &&
		file->phase == IpmStorageUnconfirmed && same_ref(ticket->recipient, body->scope.config.recipient) &&
		file->request.serial == ticket->serial && same_ref(ticket->recipient, port->slot.recipient) &&
		same_ref(file->request.principal, port->slot.owner) &&
		ipm_storage_open(file) && ipm_storage_current(file, ticket) &&
		authorize(port, IpmStorageDisclose, &file->request, ticket) &&
		ipm_storage_same_limit(file) && ipm_time_permits(file->limit) && ipm_storage_begin_handoff(file);
	if (allowed) memcpy(destination, body->output, sizeof(body->output));
	ipm_ea01_finish_receive(&body->scope);
	return allowed;
}

#ifdef IPM_TEST_DIRECTORY_STOP
/* 退避後に別の期限を指定しても、その時計を読む前に開示を拒否する。 */
static bool rejects_replacement_limit(ipm_directory_port_t *port) {
	ipm_storage_t *file = &port->body.file;
	ipm_time_limit_t *original = file->limit;
	ipm_time_limit_t replacement = {0};
	uint8_t output[IpmDirectoryContent] = {0};

	file->limit = &replacement;
	const bool copied = copy_read(port, output);
	file->limit = original;
	return !copied && !replacement.closed && !memcmp(output, (uint8_t[IpmDirectoryContent]){0}, sizeof(output));
}
#endif

/* 成功結果の末尾の null を CBOR のバイト列に置き換える。本文は既にその直後にある。 */
enum { ContentHeader = 3, ContentExtra = ContentHeader - 1 };
_Static_assert(IpmDirectoryContent == 256, "directory content uses a two-byte length");

static size_t content_reply(uint8_t *reply, size_t length) {
	const size_t end = length + ContentExtra + IpmDirectoryContent;
	uint8_t *value = reply + length - 1;
	ipm_write_cbor_uint(value, IpmDirectoryContent);
	value[0] |= 0x40;
	ipm_write_frame_header(reply, '0', IpmEa01Reply, (uint32_t)(end - IpmFrameHeaderSize),
			       ipm_read_le64(reply + 16));
	return end;
}

size_t ipm_directory_bind_extent(ipm_directory_port_t *port, ipm_ea01_source_t source,
				 const uint8_t *request, size_t size, uint8_t *reply) {
	ipm_data_volume_t *volume = port->media.volume;
	const ipm_directory_rule_t *rule = volume->policy.directory_rule;
	if (!rule || !rule->bind.id || !port->media.entry.linked ||
	    !same_ref(port->media.entry.file, rule->file)) return 0;
	if (!volume->policy.files && !prepare(port)) {
		ipm_data_stop(volume);
		return 0;
	}

	/* 操作の種類と固定した入力の測定値を、拒否された要求も含めて台帳に結び付ける。 */
	ipm_directory_extent_t *body = &port->body;
	uint8_t identity[1 + sizeof(ipm_storage_digest_t)];
	ipm_cbor_span_t input = {0};
	if (body->writing || body->reading) {
		identity[0] = body->writing ? 1 : 2;
		if (body->writing && (!body->measure ||
		    !body->measure(body->input, sizeof(body->input), identity + 1))) return 0;
		input = (ipm_cbor_span_t){identity, body->writing ? sizeof(identity) : 1};
	}

	ipm_storage_t *file = &body->file;
	const size_t length = ipm_ea01_receive_bound(file->scope, source, request, size, reply,
						     IpmEa01ReplyCapacity, input);
	if (port->body.staged) {
#ifdef IPM_TEST_DIRECTORY_STOP
		/* 退避後に通常の停止処理を通す。引き渡し結果の確定までは停止完了にしない。 */
		if (!rejects_replacement_limit(port)) return 0;
		if (ipm_ea01_disconnect(file->scope) || !file->closed ||
		    port->body.control.phase != IpmEa01ControlDraining) return 0;
#endif
		const bool fits = length > IpmFrameHeaderSize && length + ContentExtra <= IpmEa01ReplyCapacity;
		const bool copied = fits && copy_read(port, reply + length + ContentExtra);
		port->body.staged = false;
		const ipm_storage_delivery_t result = copied ? IpmStorageDelivered : IpmStorageNotDelivered;
		const bool confirmed = ipm_storage_confirm_read(file, source.reply_endpoint, &file->ticket, result);

#ifdef IPM_TEST_DIRECTORY_STOP
		if (copied || !ipm_ea01_disconnect(file->scope)) return 0;
#endif
		/* 同じ通番の確定結果だけを取得する。返信の境界が変われば内容を破棄する。 */
		const size_t final = confirmed ?
			ipm_ea01_receive_bound(file->scope, source, request, size, reply, IpmEa01ReplyCapacity, input) : 0;
		if (final && final == length && !copied) return final;
		if (!copied) return 0;
		if (final == length && reply[final - 1] == 0xf6 && result == IpmStorageDelivered &&
		    reply[final - 4] == IpmEa01Completed && reply[final - 3] == IpmEa01OutcomeSuccess &&
		    reply[final - 2] == IpmEa01ReasonNone) return content_reply(reply, final);
		memset(reply + length + ContentExtra, 0, IpmDirectoryContent);
		return 0;
	}
	if (file->phase != IpmStorageWriting) return length;
	const uint64_t bytes = file->ticket.blocks * IpmStorageBlock;
	if (!ipm_storage_observe(file, file->adapter, &file->ticket, bytes, true) ||
	    !ipm_storage_publish(file)) {
		ipm_data_stop(volume);
		return 0;
	}
	/* 完了した同一要求の結果だけを台帳から返す。 */
	return ipm_ea01_receive_bound(file->scope, source, request, size, reply, IpmEa01ReplyCapacity, input);
}
