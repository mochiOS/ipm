/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_TEST_STORAGE_FIXTURE_H
#define IPM_TEST_STORAGE_FIXTURE_H

#include "../src/storage.h"
#include "../src/wire_write.h"
#include "ea01.h"
#include "framework/test.h"

#include <string.h>

#ifdef IPM_TEST_OPENSSL
#include <openssl/sha.h>

/* ホストのソケット機能に依存せず、ブロック全体の SHA-256 を照合する。 */
static inline bool measure_block(const uint8_t *bytes, size_t size, uint8_t *digest) {
	return SHA256(bytes, size, digest) != NULL;
}
#elif defined(IPM_TEST_POSIX)
#include <linux/if_alg.h>
#include <sys/socket.h>
#include <unistd.h>

/* Linux ではカーネルの SHA-256 で実際の照合値を作る。 */
static inline bool measure_block(const uint8_t *bytes, size_t size, uint8_t *digest) {
	const struct sockaddr_alg address = {.salg_family = AF_ALG, .salg_type = "hash", .salg_name = "sha256"};
	const int listener = socket(AF_ALG, SOCK_SEQPACKET, 0);
	if (listener < 0) return false;
	const int fd = bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0
		? accept(listener, NULL, NULL) : -1;
	close(listener);
	if (fd < 0) return false;

	const bool ok = send(fd, bytes, size, 0) == (ssize_t)size && read(fd, digest, 32) == 32;
	close(fd);
	return ok;
}
#else
/* 他のホストは試験に登場するブロックだけを完全一致で識別する。 */
static inline bool measure_block(const uint8_t *bytes, size_t size, uint8_t *digest) {
	if (size != IpmStorageBlock) return false;
	uint8_t expected[IpmStorageBlock] = {0};
	memset(digest, 0, 32);
	if (!memcmp(expected, bytes, size)) return true;
	expected[0] = 7;
	digest[0] = 1;
	if (!memcmp(expected, bytes, size)) return true;
	for (size_t i = 0; i < 10; ++i) {
		for (size_t j = 0; j < size; ++j) expected[j] = (uint8_t)((i * size + j) % 251 + 1);
		digest[0]++;
		if (!memcmp(expected, bytes, size)) return true;
	}
	return false;
}
#endif

struct fixture {
	ipm_ea01_scope_t scope;
	ipm_ea01_record_t records[8];
	ipm_ea01_control_record_t control;
	uint8_t envelopes[8 * 96];
	uint8_t input[1024];
	ipm_storage_t storage;
	ipm_storage_extent_t extent;
	ipm_storage_registry_t registry;
	ipm_storage_ticket_t ticket;
	uint64_t sequence;
	unsigned calls;
	bool lost, revoked, move_on_seal, disconnect;
};

static bool authorize(void *context, ipm_storage_boundary_t boundary,
		      const ipm_ea01_submit_t *submit, const ipm_storage_ticket_t *ticket) {
	struct fixture *test = context;
	if (test->revoked || submit->authority.generation != 1) return false;
	if (boundary == IpmStorageSeal) {
		const ipm_storage_t *file = &test->storage;
		if (!ticket || ticket->version != file->version || ticket->file.id != file->file.id ||
		    ticket->file.generation != file->file.generation || ticket->extent_blocks != file->blocks ||
		    ticket->extent_start != file->backing.base + file->first_block) return false;
		if (test->move_on_seal) test->storage.first_block++;
		return submit->authority.id == 9;
	}
	return ticket && submit->authority.id == 8 && ticket->buffer.id == 4;
}

static bool handoff(void *context, const ipm_storage_ticket_t *ticket, const uint8_t *bytes, size_t size) {
	struct fixture *test = context;
	Assert(test->storage.phase == IpmStorageWriting);
	Assert(ticket->first_block == test->storage.backing.base + 21);
	Assert(ticket->blocks == 1 && ticket->input_version == 2);
	Assert(size == 512 && bytes != test->input && !memcmp(bytes, test->input, size));
	test->ticket = *ticket;
	test->calls++;
	if (test->disconnect) Assert(!ipm_storage_observe_backing(&test->registry, 0, NULL));
	return !test->lost;
}

enum { StorageBootEpoch = 1 };

static void prepare_epoch(struct fixture *test, uint8_t scope, uint8_t file, uint64_t epoch) {
	*test = (struct fixture){
		.control = {.target = {file, 1}, .id = {12, 1}, .stopper = {1, 1}, .observer = {1, 1}},
		.input = {7},
		.storage = {
			.backing = {.space = {1, 1}, .resource = {10, 2}, .blocks = 128},
			.scope = &test->scope, .file = {file, 1}, .medium = {6, 2}, .adapter = {2, 1},
			.buffer = {4, 1}, .first_block = 20, .blocks = 2, .version = 1, .input_version = 2,
			.input = {test->input, sizeof(test->input)}, .authorize = authorize,
			.handoff = handoff, .context = test}};
	const ipm_ea01_scope_config_t config = {
		.scope = {scope, epoch}, .owner = {1, 1}, .recipient = {17, 1},
		.records = test->records, .count = 8, .envelopes = test->envelopes,
		.envelope_capacity = sizeof(test->envelopes), .issue = ipm_storage_issue,
		.context = &test->storage,
		.controls = {&test->control, 1, ipm_storage_close, ipm_storage_stop_status, &test->storage}};
	Assert(ipm_ea01_bind(&test->scope, &config));
}

static void prepare(struct fixture *test, uint8_t scope, uint8_t file) {
	prepare_epoch(test, scope, file, StorageBootEpoch);
}

static void register_file(struct fixture *test) {
	test->extent.storage = &test->storage;
	Assert(ipm_storage_register(&test->registry, &test->extent, 1));
}

static size_t exchange(struct fixture *test, uint16_t kind, const uint8_t *payload, size_t size,
		   uint8_t *reply) {
	uint8_t frame[IpmFrameHeaderSize + 96];
	const ipm_ea01_source_t source = {{1, 1}, {17, 1}};
	ipm_write_frame_header(frame, '0', kind, (uint32_t)size, ++test->sequence);
	memcpy(frame + IpmFrameHeaderSize, payload, size);
	return ipm_ea01_receive(&test->scope, source, frame, IpmFrameHeaderSize + size, reply,
				IpmEa01ReplyCapacity);
}

static bool try_submit_request(struct fixture *test, uint64_t serial, uint8_t authority, bool seal,
			   uint64_t offset, uint64_t size, ipm_ea01_result_t *result) {
	const char *name = seal ? "::ea::core::file_seal" : "::ea::core::file_write";
	uint8_t payload[96] = {0x8a, 0x82, (uint8_t)test->scope.config.scope.id,
			       (uint8_t)test->scope.config.scope.generation};
	const size_t width = ipm_write_cbor_uint(payload + 4, serial);
	size_t at = 4 + width;
	payload[at++] = 0;
	payload[at++] = (uint8_t)(0x60 + strlen(name));
	memcpy(payload + at, name, strlen(name));
	at += strlen(name);

	const uint8_t tail[] = {
		1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 17, 1, seal ? 0x81 : 0x84,
		0x82, (uint8_t)test->storage.file.id, 1};
	memcpy(payload + at, tail, sizeof(tail));
	at += sizeof(tail);
	if (!seal) {
		at += ipm_write_cbor_uint(payload + at, offset);
		at += ipm_write_cbor_uint(payload + at, size);
		memcpy(payload + at, (uint8_t[]){0x82, 4, 1}, 3);
		at += 3;
	}

	uint8_t reply[IpmEa01ReplyCapacity] = {0};
	const size_t length = exchange(test, IpmEa01Submit, payload, at, reply);
	const uint8_t *body = reply + IpmFrameHeaderSize;
	if (length == IpmFrameHeaderSize + 4) {
		const uint8_t none[] = {0x83, 1, 0, 0xf6};
		Assert(!memcmp(body, none, sizeof(none)));
		return false;
	}

	Assert(result && length == IpmFrameHeaderSize + 11 + width);
	Assert(!memcmp(body, (uint8_t[]){0x83, 0, 1, 0x86, 0x82, payload[2], payload[3]}, 7));
	Assert(!memcmp(body + 7, payload + 4, width));
	const uint8_t *fields = body + 7 + width;
	*result = (ipm_ea01_result_t){fields[0], fields[1], fields[2]};
	return true;
}

static void submit_request(struct fixture *test, uint64_t serial, uint8_t authority, bool seal,
			   uint64_t offset, uint64_t size, ipm_ea01_result_t *result) {
	Assert(try_submit_request(test, serial, authority, seal, offset, size, result) == (result != NULL));
}

static ipm_ea01_result_t submit(struct fixture *test, uint64_t serial, uint8_t authority,
				bool seal, uint64_t offset, uint64_t size) {
	ipm_ea01_result_t result = {0};
	submit_request(test, serial, authority, seal, offset, size, &result);
	return result;
}

static void acknowledge(struct fixture *test, uint64_t through, bool accepted) {
	uint8_t ack[13] = {0x82, 0x82, 11, 1};
	const size_t length = 4 + ipm_write_cbor_uint(ack + 4, through);
	uint8_t reply[IpmEa01ReplyCapacity];
	const uint8_t expected[] = {0x83, 0, 3, accepted ? 0 : 1};
	Assert(exchange(test, IpmEa01Ack, ack, length, reply) == IpmFrameHeaderSize + sizeof(expected));
	Assert(!memcmp(reply + IpmFrameHeaderSize, expected, sizeof(expected)));
}

static bool complete(struct fixture *test, uint64_t written, bool durable) {
	return ipm_storage_observe(&test->storage, test->storage.adapter, &test->ticket, written, durable);
}

static void partition(struct fixture *test, uint64_t base, uint64_t blocks) {
	test->storage.medium.id++;
	test->storage.backing.resource.id++;
	test->storage.backing.base = base;
	test->storage.backing.blocks = blocks;
}

static inline ipm_ea01_result_t read_request(struct fixture *test, uint8_t serial, uint8_t authority,
				 uint64_t offset, uint64_t length, uint8_t generation) {
	static const char name[] = "::ea::core::file_read";
	uint8_t payload[96] = {0x8a, 0x82, 11, 1, serial, 0, 0x60 + sizeof(name) - 1};
	const uint8_t args[] = {1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 17, 1, 0x84, 0x82, 3, 1};
	memcpy(payload + 7, name, sizeof(name) - 1);
	size_t at = 7 + sizeof(name) - 1;
	memcpy(payload + at, args, sizeof(args));
	at += sizeof(args);
	at += ipm_write_cbor_uint(payload + at, offset);
	at += ipm_write_cbor_uint(payload + at, length);
	memcpy(payload + at, (uint8_t[]){0x82, 17, generation}, 3);
	uint8_t reply[IpmEa01ReplyCapacity] = {0};
	const size_t size = exchange(test, IpmEa01Submit, payload, at + 3, reply);
	Assert(size == IpmFrameHeaderSize + 12 && reply[IpmFrameHeaderSize + 7] == serial);
	const uint8_t *result = reply + IpmFrameHeaderSize + 8;
	return (ipm_ea01_result_t){result[0], result[1], result[2]};
}

/* 受付中は停止要求だけを保持する。完了の確認では再度停止を要求しない。 */
static inline void request_pending_stop(struct fixture *test) {
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(exchange(test, IpmEa01ControlStop, stop, sizeof(stop), reply) == 28);
	Assert(reply[25] == 1 && !test->control.closed);
}

static inline void check_stopped_scope(struct fixture *test, ipm_ea01_control_phase_t phase) {
	const uint8_t status[] = {0x81, 0x82, 12, 1};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(test->control.closed && test->storage.closed);
	Assert(exchange(test, IpmEa01ControlStatus, status, sizeof(status), reply) > 28);
	Assert(test->control.phase == phase);
}

static inline void expect_stop(struct fixture *test, ipm_ea01_control_phase_t phase) {
	const uint8_t stop[] = {0x81, 0x82, 3, 1};
	uint8_t reply[IpmEa01ReplyCapacity];
	Assert(exchange(test, IpmEa01ControlStop, stop, sizeof(stop), reply));
	Assert(test->control.closed && test->control.phase == phase);
}

#endif
