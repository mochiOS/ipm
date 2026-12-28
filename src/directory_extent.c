/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "directory_media.h"
#include "ea01_ref.h"
#include "ea01.h"

#include <string.h>

static ipm_storage_delivery_t deliver(void *context, const ipm_storage_ticket_t *ticket, ipm_cbor_span_t bytes) {
	ipm_directory_port_t *port = context;
	ipm_directory_extent_t *body = &port->body;
	if (!body->reading || body->consumed || ticket->serial != body->file.ticket.serial ||
	    !same_ref(ticket->recipient, port->slot.recipient) || !same_ref(ticket->file, body->file.file) ||
	    ticket->version != 2 || ticket->offset || bytes.data != body->file.snapshot ||
	    bytes.len != sizeof(body->output)) return IpmStorageNotDelivered;
	memcpy(body->output, bytes.data, bytes.len);
	body->delivered = true;
	body->consumed = true;
	return IpmStorageDelivered;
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
	return (action == IpmStorageRead || action == IpmStorageDisclose) && body->reading && !body->consumed &&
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
			.deliver = deliver, .measure = body->measure,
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

	ipm_storage_t *file = &port->body.file;
	const size_t length = ipm_ea01_receive(file->scope, source, request, size, reply, IpmEa01ReplyCapacity);
	if (file->phase != IpmStorageWriting) return length;
	const uint64_t bytes = file->ticket.blocks * IpmStorageBlock;
	if (!ipm_storage_observe(file, file->adapter, &file->ticket, bytes, true) ||
	    !ipm_data_confirm_extent(file) || !ipm_storage_publish(file)) {
		ipm_data_stop(volume);
		return 0;
	}
	if (file->version == 2) port->body.write_serial = file->ticket.serial;
	/* 完了した同一要求の結果だけを台帳から返す。 */
	return ipm_ea01_receive(file->scope, source, request, size, reply, IpmEa01ReplyCapacity);
}
