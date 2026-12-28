/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "eap1_status.h"
#include "ipm_endian.h"
#ifdef IPM_MBOOT_SUBMIT
#include "ea01.h"
#include "ea01_dispatch.h"
#include "memory.h"
#include "../src/wire_write.h"
#endif

#include "../src/platform.h"

static void report(const char *message) {
	size_t len = 0;
	while (message[len] != '\0') len++;
	call(Console, (uintptr_t)message, len);
}

#ifdef IPM_MBOOT_SUBMIT
#include "mboot_submit_fixture.h"
#ifdef IPM_TEST_NETWORK
#include "mboot_network_fixture.h"
#elif defined(IPM_TEST_NETWORK_PEER)
#include "mboot_network_peer.h"
#endif
#ifdef IPM_TEST_IPC
#include "mboot_ipc_fixture.h"
#endif
#elif IPM_MBOOT_DOMAIN == 4
static ipm_eap1_peer_t reply_peer(void) {
	return (ipm_eap1_peer_t){ipm_read_le64(page), ipm_read_le64(page + 8)};
}

static void test_status_exchange(void) {
	if (call(StatusExchange, 0, 0) != StatusPrefix) finish(2);
	const ipm_eap1_peer_t peer = reply_peer();
	ipm_eap1_status_session_t session;
	if (peer.endpoint != StatusExchange ||
	    ipm_eap1_status_bind(&session, peer) != IpmEap1StatusOk)
		finish(2);

	uint8_t request[IpmEap1StatusFrameCapacity];
	size_t size;
	if (ipm_eap1_state_begin(&session, request, sizeof(request), &size) != IpmEap1StatusOk)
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
		    IpmEap1StatusOk ||
	    reply.status != IpmEap1Ok || reply.state.published ||
	    reply.state.generation != 1 || !reply.state.gate_closed ||
	    reply.state.permanent_closed)
		finish(8);

	memcpy(page, request, size);
	if (call(StatusExchange, size, peer.generation) != InvalidArgument)
		finish(9);
	report("EAP1 STATUS: matched MBOOT reply; stale generation and replay rejected\n");
}
#endif

void domain_entry(const struct boot_prefix *info) {
	backend = info->backend;
	if (info->version != 14 || info->size < sizeof(*info) || info->role != IPM_MBOOT_DOMAIN ||
	    info->magic != UINT64_C(0x00004d4f44554e4d) || info->domain != IPM_MBOOT_DOMAIN ||
	    info->vcpu != 0 || (backend != 1 && backend != 2))
		finish(1);
#ifdef IPM_MEASURE_STATUS
	grant_start = info->grant_start;
#endif
#ifdef IPM_MBOOT_SUBMIT
#if IPM_MBOOT_DOMAIN != 4
	save_client_session();
#ifdef IPM_TEST_NETWORK
	test_network();
	test_network_receive();
#elif defined(IPM_TEST_NETWORK_PEER)
	test_network_peer();
#endif
#ifdef IPM_TEST_IPC
	test_ipc();
#endif
#endif
	test_submit();
#ifdef IPM_TEST_IPC_RETIRE
	leave_unread_reply();
#endif
#elif IPM_MBOOT_DOMAIN == 4
#ifdef IPM_MBOOT_FAIL_BOOT
	if (call(Ready, 0, 0) != InvalidArgument) finish(44);
	finish(41);
#endif
	test_status_exchange();
	if (call(Ready, 0, 0) != 0) finish(42);
	while (call(0x45410101, 11, 0) != InvalidArgument ||
	       call(0x45410101, 12, 0) != InvalidArgument)
		call(1, 0, 0);
#else
	if (call(7, 0, 0) != UINT64_MAX) finish(43);
	if (call(StatusExchange, 0, 0) != InvalidArgument) finish(2);
	report("EAP1 STATUS: foreign domain denied\n");
#endif
	finish(0);
}
