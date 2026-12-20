/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ea01_dispatch.h"
#include "ea01.h"
#include "wire_write.h"

#include <string.h>

static bool valid_ref(const ipm_ea01_ref_t ref) {
	return ref.id != 0 && ref.generation != 0;
}

static bool same_ref(const ipm_ea01_ref_t a, const ipm_ea01_ref_t b) {
	return a.id == b.id && a.generation == b.generation;
}

static bool read_ref(ipm_cbor_reader_t *reader, ipm_ea01_ref_t *out) {
	uint64_t count;
	return ipm_cbor_read_array(reader, &count) == IpmCborOk && count == 2 &&
	       ipm_cbor_read_uint(reader, &out->id) == IpmCborOk &&
	       ipm_cbor_read_uint(reader, &out->generation) == IpmCborOk &&
	       valid_ref(*out);
}

static size_t write_ref(uint8_t *reply, const ipm_ea01_ref_t ref) {
	reply[0] = 0x82;
	const size_t length = 1 + ipm_write_cbor_uint(reply + 1, ref.id);
	return length + ipm_write_cbor_uint(reply + length, ref.generation);
}

static size_t
reply_header(uint8_t *reply, const uint64_t sequence, const size_t end) {
	ipm_write_frame_header(reply, '0', IpmEa01Reply,
			       (uint32_t)(end - IpmFrameHeaderSize), sequence);
	return end;
}

static size_t no_result(uint8_t *reply, uint64_t sequence) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 1;
	reply[end++] = 0;
	reply[end++] = 0xf6;
	return reply_header(reply, sequence, end);
}

static size_t operation_reply(uint8_t *reply,
			      const uint64_t sequence,
			      const ipm_ea01_ref_t scope,
			      const ipm_ea01_record_t *record) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 0;
	reply[end++] = 1;
	reply[end++] = 0x86;
	end += write_ref(reply + end, scope);
	end += ipm_write_cbor_uint(reply + end, record->serial);
	reply[end++] = (uint8_t)record->result.phase;
	reply[end++] = (uint8_t)record->result.outcome;
	reply[end++] = (uint8_t)record->result.reason;
	reply[end++] = 0xf6;
	return reply_header(reply, sequence, end);
}

static size_t
ack_reply(uint8_t *reply, const uint64_t sequence, const bool accepted) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 0;
	reply[end++] = 3;
	reply[end++] = accepted ? 0 : 1;
	return reply_header(reply, sequence, end);
}

static bool valid_controls(const ipm_ea01_controls_t *controls) {
	if (controls->count == 0) return true;
	if (controls->records == NULL || controls->close == NULL ||
	    controls->observe == NULL)
		return false;
	for (size_t i = 0; i < controls->count; i++) {
		const ipm_ea01_control_record_t *record = &controls->records[i];
		if (!valid_ref(record->target) || !valid_ref(record->id) ||
		    !valid_ref(record->stopper) || !valid_ref(record->observer) ||
		    (unsigned)record->phase > IpmEa01ControlQuarantined ||
		    (!record->closed && record->phase != IpmEa01ControlBlocked))
			return false;
		for (size_t j = 0; j < i; j++) {
			if (same_ref(record->target, controls->records[j].target) ||
			    same_ref(record->id, controls->records[j].id))
				return false;
		}
	}
	return true;
}

bool ipm_ea01_bind(ipm_ea01_scope_t *scope, const ipm_ea01_scope_config_t *config) {
	if (scope == NULL || config == NULL || !valid_ref(config->scope) ||
	    !valid_ref(config->owner) || !valid_ref(config->recipient) ||
	    config->records == NULL || config->count == 0 ||
	    config->envelopes == NULL || config->envelope_capacity < config->count ||
	    config->issue == NULL || !valid_controls(&config->controls))
		return false;

	*scope = (ipm_ea01_scope_t){
		.config = *config,
		.envelope_stride = config->envelope_capacity / config->count};
	for (size_t i = 0; i < config->count; i++) config->records[i].serial = 0;
	return true;
}

static size_t control_reply(uint8_t *reply,
			    const uint64_t sequence,
			    const ipm_ea01_control_record_t *record) {
	size_t end = IpmFrameHeaderSize;
	reply[end++] = 0x83;
	reply[end++] = 0;
	reply[end++] = 2;
	reply[end++] = 0x82;
	end += write_ref(reply + end, record->id);
	reply[end++] = (uint8_t)record->phase;
	return reply_header(reply, sequence, end);
}

static size_t receive_control(const ipm_ea01_controls_t *controls,
			      const ipm_ea01_ref_t sender,
			      const ipm_frame_header_t *header,
			      ipm_cbor_reader_t *reader, uint8_t *reply) {
	uint64_t fields;
	ipm_ea01_ref_t requested;
	if (ipm_cbor_read_array(reader, &fields) != IpmCborOk ||
	    !read_ref(reader, &requested))
		return no_result(reply, header->sequence);

	const bool stop = header->kind == IpmEa01ControlStop;
	for (size_t i = 0; i < controls->count; i++) {
		ipm_ea01_control_record_t *record = &controls->records[i];
		if (!same_ref(requested, stop ? record->target : record->id) ||
		    !same_ref(sender, stop ? record->stopper : record->observer))
			continue;
		if (!record->closed && stop) {
			record->closed = controls->close(controls->context, record->target);
		}
		if (!record->closed) break;
		if (record->phase != IpmEa01ControlStopped) {
			const ipm_ea01_control_phase_t observed =
				controls->observe(controls->context, record->target);
			if ((unsigned)observed <= IpmEa01ControlQuarantined &&
			    (observed > record->phase || observed == IpmEa01ControlStopped))
				record->phase = observed;
		}
		return control_reply(reply, header->sequence, record);
	}
	return no_result(reply, header->sequence);
}

static bool terminal(ipm_ea01_phase_t phase) {
	return phase == IpmEa01NotIssued || phase == IpmEa01Completed;
}

static bool acknowledge(ipm_ea01_scope_t *scope, const uint64_t through) {
	if (through <= scope->retired_through) return true;
	for (size_t i = 0; i < scope->config.count; i++) {
		const ipm_ea01_record_t *record = &scope->config.records[i];
		if (record->serial != 0 && record->serial <= through &&
		    !terminal(record->result.phase))
			return false;
	}
	scope->retired_through = through;
	for (size_t i = 0; i < scope->config.count; i++) {
		ipm_ea01_record_t *record = &scope->config.records[i];
		if (record->serial <= through) record->serial = 0;
	}
	return true;
}

static bool read_submit(ipm_cbor_reader_t *reader, ipm_ea01_submit_t *submit,
			const ipm_ea01_source_t source) {
	uint64_t mode;
	uint64_t version;
	ipm_ea01_ref_t recipient;
	if (ipm_cbor_read_uint(reader, &mode) != IpmCborOk || mode != 0 ||
	    ipm_cbor_read_text(reader, &submit->operation) != IpmCborOk ||
	    ipm_cbor_read_uint(reader, &version) != IpmCborOk || version > UINT32_MAX ||
	    !read_ref(reader, &submit->principal) || !same_ref(submit->principal, source.principal) ||
	    !read_ref(reader, &submit->authority) ||
	    ipm_cbor_read_null(reader) != IpmCborOk ||
	    !read_ref(reader, &recipient) || !same_ref(recipient, source.reply_endpoint))
		return false;

	const size_t start = reader->offset;
	if (ipm_cbor_skip_value(reader) != IpmCborOk ||
	    ipm_cbor_finish(reader) != IpmCborOk)
		return false;
	submit->version = (uint32_t)version;
	submit->arguments = (ipm_cbor_span_t){reader->buf + start, reader->offset - start};
	return true;
}

static ipm_ea01_result_t normalize(const ipm_ea01_result_t result) {
	if ((unsigned)result.reason <= IpmEa01ReasonUnsupported) {
		switch (result.phase) {
		case IpmEa01NotIssued:
			if (result.outcome == IpmEa01OutcomeFailure) return result;
			break;
		case IpmEa01Completed:
			if (result.outcome == IpmEa01OutcomeSuccess ||
			    result.outcome == IpmEa01OutcomeFailure) return result;
			break;
		case IpmEa01InProgress:
		case IpmEa01IssuedUnknown:
			if (result.outcome == IpmEa01OutcomeNone) return result;
			break;
		default: break;
		}
	}
	return (ipm_ea01_result_t){IpmEa01IssuedUnknown, IpmEa01OutcomeNone,
				  IpmEa01ReasonResultUnavailable};
}

static const ipm_ea01_record_t *submit_once(const ipm_ea01_scope_t *scope,
					    ipm_cbor_reader_t *reader,
					    const ipm_ea01_source_t source,
					    const uint64_t serial) {
	ipm_ea01_submit_t submit = {.serial = serial};
	if (!read_submit(reader, &submit, source))
		return NULL;

	size_t free_slot = scope->config.count;
	for (size_t i = 0; i < scope->config.count; i++) {
		const ipm_ea01_record_t *record = &scope->config.records[i];
		if (record->serial == serial) {
			const uint8_t *stored = scope->config.envelopes + i * scope->envelope_stride;
			if (reader->len == record->size && memcmp(stored, reader->buf, reader->len) == 0)
				return record;
			return NULL;
		}
		if (record->serial == 0 && free_slot == scope->config.count) free_slot = i;
	}
	if (free_slot == scope->config.count || reader->len > scope->envelope_stride)
		return NULL;

	uint8_t *const stored = scope->config.envelopes + free_slot * scope->envelope_stride;
	memcpy(stored, reader->buf, reader->len);
	submit.operation.data = stored + (submit.operation.data - reader->buf);
	submit.arguments.data = stored + (submit.arguments.data - reader->buf);

	ipm_ea01_record_t *record = &scope->config.records[free_slot];
	*record = (ipm_ea01_record_t){
		.serial = serial, .size = reader->len,
		.result = {IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone}};
	record->result = normalize(scope->config.issue(scope->config.context, &submit));
	return record;
}

size_t ipm_ea01_receive(ipm_ea01_scope_t *scope,
		       ipm_ea01_source_t source,
		       const uint8_t *frame,
		       size_t size,
		       uint8_t *reply,
		       size_t capacity) {
	if (scope == NULL || reply == NULL || capacity < IpmEa01ReplyCapacity)
		return 0;
	ipm_frame_header_t header;
	if (ipm_decode_frame(IpmFrameEa01Request, frame, size, &header) != IpmFrameOk)
		return 0;
	if (!valid_ref(source.reply_endpoint)) return no_result(reply, header.sequence);
	ipm_cbor_reader_t reader = {
		.buf = frame + IpmFrameHeaderSize, .len = header.payload_len};
	if (header.kind == IpmEa01ControlStop || header.kind == IpmEa01ControlStatus)
		return receive_control(&scope->config.controls, source.principal, &header, &reader, reply);
	if (!same_ref(source.principal, scope->config.owner) ||
	    !same_ref(source.reply_endpoint, scope->config.recipient))
		return no_result(reply, header.sequence);
	if (header.kind != IpmEa01Submit && header.kind != IpmEa01Status &&
	    header.kind != IpmEa01Ack)
		return no_result(reply, header.sequence);

	uint64_t field;
	ipm_ea01_ref_t requested_scope;
	uint64_t serial;
	if (ipm_cbor_read_array(&reader, &field) != IpmCborOk ||
	    !read_ref(&reader, &requested_scope) ||
	    !same_ref(requested_scope, scope->config.scope) ||
	    ipm_cbor_read_uint(&reader, &serial) != IpmCborOk)
		return no_result(reply, header.sequence);
	if (header.kind == IpmEa01Ack)
		return ack_reply(reply, header.sequence, acknowledge(scope, serial));
	if (serial <= scope->retired_through) return no_result(reply, header.sequence);

	const ipm_ea01_record_t *record = NULL;
	if (header.kind == IpmEa01Submit) {
		record = submit_once(scope, &reader, source, serial);
	} else {
		for (size_t i = 0; i < scope->config.count; i++) {
			if (scope->config.records[i].serial == serial) {
				record = &scope->config.records[i];
				break;
			}
		}
	}
	return record == NULL ? no_result(reply, header.sequence)
			      : operation_reply(reply, header.sequence, requested_scope, record);
}
