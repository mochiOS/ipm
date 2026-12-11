/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "eap1_status.h"
#include "ipm_endian.h"
#ifdef IPM_MBOOT_SUBMIT
#include "ea01.h"
#include "ea01_dispatch.h"
#include "../src/wire_write.h"
#endif

enum {
	Console = 0,
	Shutdown = 2,
	StatusExchange = 0x45410105,
	StatusPrefix = 16,
	StatusFrameLimit = 128,
};

#define InvalidArgument (UINT64_MAX - 1)

struct boot_prefix {
	uint64_t magic;
	uint32_t version, size, domain, vcpu, backend;
};

static uint32_t backend;
static uint8_t page[4096] __attribute__((section(".ea_control"), used));

void *memcpy(void *dest, const void *src, size_t len) {
	uint8_t *out = dest;
	const uint8_t *in = src;
	for (size_t i = 0; i < len; i++) out[i] = in[i];
	return dest;
}

void *memset(void *dest, int value, size_t len) {
	uint8_t *out = dest;
	for (size_t i = 0; i < len; i++) out[i] = (uint8_t)value;
	return dest;
}

int memcmp(const void *left, const void *right, size_t len) {
	const uint8_t *a = left;
	const uint8_t *b = right;
	for (size_t i = 0; i < len; i++) {
		if (a[i] != b[i]) return (int)a[i] - (int)b[i];
	}
	return 0;
}

static uint64_t call(uint64_t number, uint64_t arg0, uint64_t arg1) {
	if (backend == 1)
		__asm__ volatile("vmcall" : "+a"(number), "+D"(arg0), "+S"(arg1)
				 : "d"(UINT64_C(0)) : "memory");
	else
		__asm__ volatile("vmmcall" : "+a"(number), "+D"(arg0), "+S"(arg1)
				 : "d"(UINT64_C(0)) : "memory");
	return number;
}

static void finish(uint64_t code) __attribute__((noreturn));

static void finish(uint64_t code) {
	call(Shutdown, code, 0);
	for (;;) __asm__ volatile("hlt");
}

static void report(const char *message) {
	size_t len = 0;
	while (message[len] != '\0') len++;
	call(Console, (uintptr_t)message, len);
}

#ifdef IPM_MBOOT_SUBMIT
#include "mboot_submit_fixture.h"
#elif IPM_MBOOT_DOMAIN == 4
static ipm_eap1_peer_t reply_peer(void) {
	return (ipm_eap1_peer_t){ipm_read_le64(page), ipm_read_le64(page + 8)};
}

static bool initial_descriptor(const ipm_eap1_status_reply_t *reply) {
	if (reply->status != IpmEap1Ok) return false;
	ipm_cbor_reader_t reader = {.buf = reply->value.data, .len = reply->value.len};
	uint64_t count;
	uint64_t generation;
	return ipm_cbor_read_array(&reader, &count) == IpmCborOk && count == 2 &&
	       ipm_cbor_read_uint(&reader, &generation) == IpmCborOk &&
	       generation == 1 && ipm_cbor_read_null(&reader) == IpmCborOk &&
	       ipm_cbor_finish(&reader) == IpmCborOk;
}

static void test_status_exchange(void) {
	if (call(StatusExchange, 0, 0) != StatusPrefix) finish(2);
	const ipm_eap1_peer_t peer = reply_peer();
	ipm_eap1_status_session_t session;
	if (peer.endpoint != StatusExchange ||
	    ipm_eap1_status_bind(&session, peer) != IpmEap1StatusOk)
		finish(2);

	const ipm_eap1_status_query_t query = {.id = 1, .generation = 1};
	uint8_t request[IpmEap1StatusFrameCapacity];
	size_t size;
	if (ipm_eap1_status_begin(&session, &query, request, sizeof(request),
				  &size) != IpmEap1StatusOk)
		finish(3);
	memcpy(page, request, size);
	if (call(StatusExchange, size, peer.generation + 1) != InvalidArgument)
		finish(4);

	const uint64_t received = call(StatusExchange, size, peer.generation);
	if (received <= StatusPrefix || received > StatusPrefix + StatusFrameLimit)
		finish(5);
	uint8_t *const frame = page + StatusPrefix;
	const size_t len = (size_t)received - StatusPrefix;
	const ipm_eap1_peer_t source = reply_peer();
	ipm_eap1_status_reply_t reply;
	if (ipm_eap1_status_accept(&session,
				    (ipm_eap1_peer_t){source.endpoint + 1, source.generation},
				    frame, len, &reply) != IpmEap1StatusWrongEndpoint ||
	    ipm_eap1_status_accept(&session,
				    (ipm_eap1_peer_t){source.endpoint, source.generation + 1},
				    frame, len, &reply) != IpmEap1StatusWrongGeneration)
		finish(6);

	frame[16]++;
	if (ipm_eap1_status_accept(&session, source, frame, len, &reply) !=
	    IpmEap1StatusWrongSequence)
		finish(7);
	frame[16]--;
	if (ipm_eap1_status_accept(&session, source, frame, len, &reply) !=
		    IpmEap1StatusOk || !initial_descriptor(&reply))
		finish(8);

	memcpy(page, request, size);
	if (call(StatusExchange, size, peer.generation) != InvalidArgument)
		finish(9);
	report("EAP1 STATUS: matched MBOOT reply; stale generation and replay rejected\n");
}
#endif

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->magic != UINT64_C(0x00004d4f44554e4d) || info->domain != IPM_MBOOT_DOMAIN ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);
#ifdef IPM_MBOOT_SUBMIT
	test_submit();
#elif IPM_MBOOT_DOMAIN == 4
	test_status_exchange();
#else
	if (call(StatusExchange, 0, 0) != InvalidArgument) finish(2);
	report("EAP1 STATUS: foreign domain denied\n");
#endif
	finish(0);
}
