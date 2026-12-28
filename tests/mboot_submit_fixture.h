/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#define MappingWitness UINT64_C(0x45415f5348415245)
#define PrivateWitness UINT64_C(0x45415f5052495641)

enum {
	WordsPerPage = 4096 / sizeof(uint64_t),
#ifdef IPM_MBOOT_RANGE
	FirstPage = 1,
	PageCount = 2,
#else
	FirstPage = 0,
	PageCount = 1,
#endif
};

static volatile uint64_t window[3][WordsPerPage]
	__attribute__((section(".ea_mapping"), used));

#if IPM_MBOOT_DOMAIN != 3
static void mark_window(uint64_t witness) {
	for (size_t i = 0; i < 3; i++) {
		window[i][0] = witness + i;
		window[i][WordsPerPage - 1] = witness - i;
	}
}

static bool matches_window(uint64_t selected, uint64_t outside) {
	for (size_t i = 0; i < 3; i++) {
		const uint64_t witness = i - FirstPage < PageCount ? selected : outside;
		if (window[i][0] != witness + i || window[i][WordsPerPage - 1] != witness - i)
			return false;
	}
	return true;
}
#endif

#if IPM_MBOOT_DOMAIN == 4
struct fixture {
	unsigned attempts;
	unsigned closes;
	ipm_eap1_status_session_t session;
};

#include "../src/receiver.h"

/* Independent expected measurements for this boot profile. */
static const ipm_eap1_descriptor_t mapping = {
	.candidate = {1, 1},
	.candidate_digest = {
#ifdef IPM_MBOOT_RANGE
		0x52, 0x0a, 0x4d, 0x36, 0xe5, 0xbb, 0x93, 0x88,
		0x62, 0x40, 0x22, 0x51, 0x4d, 0x25, 0xee, 0x20,
		0xa5, 0x25, 0xb7, 0x23, 0xa0, 0x88, 0x69, 0xb9,
		0xe2, 0x45, 0x4e, 0x85, 0x85, 0x51, 0x9f, 0x9e,
#else
		0x53, 0x7f, 0x4b, 0x14, 0x25, 0xf6, 0x72, 0x90,
		0x4c, 0xdb, 0xd1, 0x4e, 0x5f, 0x3c, 0x4d, 0x1d,
		0xeb, 0x51, 0x63, 0x3c, 0xad, 0x61, 0xd6, 0xe3,
		0x04, 0x8a, 0x8b, 0x54, 0x9b, 0xad, 0x3a, 0xc8,
#endif
	},
	.projection = {2, 1},
	.projection_digest = {
#ifdef IPM_MBOOT_RANGE
		0xf2, 0xb5, 0x7f, 0xbe, 0x7a, 0x5b, 0xdd, 0x35,
		0xc5, 0x57, 0xc2, 0xf4, 0xf9, 0x19, 0x29, 0xd9,
		0xa2, 0x30, 0x21, 0xbd, 0xca, 0x5f, 0xe8, 0x2e,
		0xf4, 0x28, 0x48, 0x3b, 0xa8, 0xb7, 0x4a, 0x32,
#else
		0xb0, 0xfe, 0xcd, 0x63, 0x9b, 0xcf, 0xa4, 0x62,
		0x44, 0x02, 0x6b, 0xca, 0x5e, 0x33, 0x44, 0xca,
		0xee, 0xc1, 0xcd, 0x53, 0xb5, 0xea, 0x7b, 0x3b,
		0xb0, 0x54, 0x06, 0x0c, 0x3c, 0x39, 0xa8, 0x12,
#endif
	},
};

static ipm_eap1_ref_t publish_mapping(ipm_eap1_status_session_t *session,
				       ipm_cbor_span_t candidate,
				       const ipm_memory_mapping_t *authorized) {
	size_t size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(18);
	const ipm_eap1_state_t initial = receive_control(session, size).state;
	if (initial.published || initial.gate_closed || initial.generation != 1) finish(19);

	if (candidate.len >= StatusFrameLimit) finish(11);
	memcpy(page, candidate.data, candidate.len);
	uint8_t *const projection = page + candidate.len;
	const size_t capacity = StatusFrameLimit - candidate.len;

	/* A stale ancestor must be rejected before the seal slot is consumed. */
	ipm_memory_mapping_t stale = *authorized;
	if (stale.count != 2 || stale.lineage[1].ref.id != 10) finish(31);
	stale.lineage[1].version--;
	size = ipm_memory_projection(&stale, &permit, mapping.candidate_digest,
				     projection, capacity);
	if (size == 0 || call(Seal, candidate.len + size, 0) != InvalidArgument) finish(32);

	size = ipm_memory_projection(authorized, &permit, mapping.candidate_digest,
				     projection, capacity);
	if (size == 0 || call(Seal, candidate.len + size, 0) != 1) finish(11);
	if (ipm_eap1_publish_begin(session, initial.generation, &mapping, NULL,
				   page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(12);

	/* Lose the reply after commit. Recover by observation only. */
	if (call(Control, size, 0) == InvalidArgument) finish(20);
	ipm_eap1_status_cancel(session);
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(21);
	const ipm_eap1_status_reply_t reply = receive_control(session, size);
	if (!reply.publication_confirmed || reply.state.gate_closed) finish(22);

	if (ipm_eap1_view_acquire(session, reply.state.generation, page,
				  sizeof(page), &size) != IpmEap1StatusOk)
		finish(23);
	return receive_control(session, size).view;
}

/* The pinned view predates registration, even after the mapping has been issued. */
static void check_view(ipm_eap1_status_session_t *session, ipm_eap1_ref_t view) {
	if (view.id != session->boot_epoch ||
	    call(ReadView, view.id ^ 1, view.generation) != InvalidArgument ||
	    call(ReadView, view.id, view.generation + 1) != InvalidArgument ||
	    call3(ReadView, view.id, view.generation, 1) != InvalidArgument ||
	    call3(ReadViewPlan, view.id, view.generation, 1) != InvalidArgument ||
	    call3(ReadViewPlan, view.id, view.generation, UINT64_MAX) != InvalidArgument ||
	    call(ReadViewPlan, view.id, view.generation + 1) != InvalidArgument)
		finish(28);
	if (call(ReadView, view.id, view.generation) != 131 ||
	    ipm_read_le64(page) != session->boot_epoch || ipm_read_le64(page + 8) != 2 ||
	    ipm_read_le64(page + 56) != 0 ||
	    memcmp(page + 64, mapping.candidate_digest, 32) != 0 ||
	    memcmp(page + 96, mapping.projection_digest, 32) != 0 ||
	    page[128] != 0 || page[129] != 0xff || page[130] != 0xff)
		finish(29);

	/* 登録前に固定した版は、番号を指定しても後から追加した計画を見せない。 */
	uint8_t original[131];
	memcpy(original, page, sizeof(original));
	if (call(ReadViewPlan, view.id, view.generation) != sizeof(original) ||
	    memcmp(original, page, sizeof(original))) finish(29);

	size_t size;
	if (ipm_eap1_view_release(session, view, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(24);
	receive_control(session, size);
	if (call(ReadView, view.id, view.generation) != InvalidArgument ||
	    call(ReadViewPlan, view.id, view.generation) != InvalidArgument) finish(30);
}

#ifndef IPM_MBOOT_REVOKE
static void check_live_mapping(ipm_eap1_status_session_t *session, bool stopped) {
	size_t size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(36);
	const ipm_eap1_state_t state = receive_control(session, size).state;
	if (state.gate_closed != stopped ||
	    ipm_eap1_view_acquire(session, state.generation, page, sizeof(page), &size) !=
		    IpmEap1StatusOk)
		finish(37);

	const ipm_eap1_ref_t view = receive_control(session, size).view;
	const uint64_t length = call(ReadView, view.id, view.generation);
	if (length <= 131 + 24 || length > StatusFrameLimit) finish(38);
	const uint8_t *const trailer = page + length - 24;
	const uint64_t issued = ipm_read_le64(page + 56);
	if (issued == 0 || ipm_read_le64(trailer) != (stopped ? issued : 0) ||
	    ipm_read_le64(trailer + 8) != (stopped ? 0 : 0x32000 + FirstPage * 4096) ||
	    ipm_read_le64(trailer + 16) != (stopped ? 0 : PageCount * 4096))
		finish(39);

	if (ipm_eap1_view_release(session, view, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(40);
	receive_control(session, size);
}
#endif

static bool protected_exchange(ipm_eap1_status_session_t *session, ipm_eap1_kind_t kind,
			       const uint8_t *payload, size_t size,
			       const uint8_t *expected, size_t expected_size) {
	size_t length;
	if (ipm_eap1_command_begin(session, kind, (ipm_cbor_span_t){payload, size},
				   page, sizeof(page), &length) != IpmEap1StatusOk)
		return false;

	const uint64_t received = call(Control, length, 0);
	ipm_eap1_status_reply_t reply;
	return received == IpmFrameHeaderSize + expected_size &&
	       ipm_eap1_status_accept(session, session->peer, page, (size_t)received,
				      &reply) == IpmEap1StatusOk &&
	       memcmp(page + IpmFrameHeaderSize, expected, expected_size) == 0;
}

static const uint8_t execute[] = {0x86, 0x82, 7, 1, 1, 1, 0xf6, 0xf6, 0xf6};

static ipm_ea01_result_t issue_mapping(void *context, const ipm_ea01_submit_t *submit,
				       const ipm_memory_mapping_t *authorized, ipm_cbor_span_t plan) {
	struct fixture *fixture = context;

	static const uint8_t reserved[] = {0x82, 0, 0};
	ipm_eap1_status_session_t *session = &fixture->session;
	if (++fixture->attempts != 1) finish(10);
	const ipm_eap1_ref_t view = publish_mapping(session, submit->arguments, authorized);
	if (!protected_exchange(session, IpmEap1PlanRegister, plan.data,
				plan.len, reserved, sizeof(reserved)))
		finish(13);

	mark_window(MappingWitness);
#ifdef IPM_MBOOT_REVOKE
	check_view(session, view);
	return (ipm_ea01_result_t){IpmEa01InProgress, IpmEa01OutcomeNone, IpmEa01ReasonNone};
#else
	static const uint8_t issued[] = {0x82, 0, 2};
	static const uint8_t duplicate[] = {0x82, 3, 0xf6};
	static const uint8_t status[] = {0x86, 0x82, 7, 1, 1, 1, 2, 0xf5, 0xf6};

	if (!protected_exchange(session, IpmEap1Execute, execute,
				sizeof(execute), issued, sizeof(issued)))
		finish(14);

	const ipm_eap1_status_query_t query = {7, 1, true, 1};
	size_t size;
	if (ipm_eap1_status_begin(session, &query, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(25);
	const ipm_cbor_span_t value = receive_control(session, size).value;
	if (value.len != sizeof(status) || memcmp(value.data, status, value.len) != 0)
		finish(26);
	if (!protected_exchange(session, IpmEap1Execute, execute,
				sizeof(execute), duplicate, sizeof(duplicate)))
		finish(27);
	check_view(session, view);
	check_live_mapping(session, false);
	report("EA PUBLISH: lost reply recovered; permit spent once\n");
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess,
				  IpmEa01ReasonNone};
#endif
}

static bool close_mapping(void *context, ipm_ea01_ref_t target) {
	struct fixture *fixture = context;
	static const uint8_t close[] = {0x84, 0x82, 9, 1, 0x82, 2, 1, 1, 0};
	static const uint8_t closed[] = {0x82, 0, 0xf6};
	if (++fixture->closes != 1 || target.id != 10 || target.generation != 1)
		finish(15);
	return protected_exchange(&fixture->session, IpmEap1CloseGate,
				  close, sizeof(close), closed, sizeof(closed));
}

static ipm_ea01_control_phase_t observe_mapping(void *context, ipm_ea01_ref_t target) {
	ipm_memory_policy_t *policy = context;
	struct fixture *fixture = policy->context;
	const ipm_eap1_status_query_t query = {.id = 9, .generation = 1};
	const uint8_t stopped[] = {0x84, 0x82, 9, 1, 0x82, 2, 1, 1, 2};
	size_t size;
	if (target.id != 10 || target.generation != 1 ||
	    ipm_eap1_status_begin(&fixture->session, &query, page, sizeof(page), &size) !=
		    IpmEap1StatusOk)
		return IpmEa01ControlQuarantined;

	const ipm_cbor_span_t value = receive_control(&fixture->session, size).value;
	if (value.len != sizeof(stopped) || memcmp(value.data, stopped, value.len) != 0)
		return IpmEa01ControlQuarantined;
#ifdef IPM_MBOOT_REVOKE
	const uint8_t denied[] = {0x82, 1, 0xf6};
	const uint8_t cancelled[] = {0x86, 0x82, 7, 1, 1, 1, 5, 0xf4, 2};
	const ipm_eap1_status_query_t operation = {7, 1, true, 1};
	if (!protected_exchange(&fixture->session, IpmEap1Execute, execute, sizeof(execute),
				denied, sizeof(denied)) ||
	    ipm_eap1_status_begin(&fixture->session, &operation, page, sizeof(page), &size) !=
		    IpmEap1StatusOk)
		finish(34);
	const ipm_cbor_span_t status = receive_control(&fixture->session, size).value;
	if (status.len != sizeof(cancelled) || memcmp(status.data, cancelled, status.len) != 0)
		finish(35);
#else
	check_live_mapping(&fixture->session, true);
#endif
	if (!matches_window(MappingWitness, MappingWitness)) finish(16);
	return IpmEa01ControlStopped;
}

#ifdef IPM_MBOOT_RANGE
/* 同じ世代の別名が移動しても、停止対象は元のページのままにする。 */
static void reject_moved_alias(void) {
	const uintptr_t last = (uintptr_t)window + sizeof(window) - 1;
	ipm_memory_backing_t entries[] = {
		{{1, 1}, (uintptr_t)window, sizeof(window)}, {{2, 1}, last, 1}};
	ipm_memory_registration_t record = {.initial = {entries[0], entries[1]}, .initial_count = 2};
	ipm_memory_policy_t policy = {.backings = entries, .backing_count = 2, .registration = &record};
	const ipm_frame_plan_t writer = {{5, 1}, 1, IpmMediatedWrite, {{2, 1}, 0, 1}};
	ipm_frame_table_t frames = {0};
	ipm_frame_ticket_t ticket, next = {0};
	if (!ipm_frame_reserve(&frames, &policy, &writer, 1, &ticket)) finish(56);

	entries[1].base = (uintptr_t)window;
	if (ipm_frame_reserve(&frames, &policy, &writer, 1, &next) ||
	    ipm_memory_observe_backings(&policy, entries, 2) || !policy.quarantined ||
	    !record.changed || !ipm_frame_close(&frames, ticket)) finish(57);

	const ipm_frame_stop_t stop = {ticket, IpmMediatedWrite, last >> 12, last >> 12, true, true, true};
	entries[1].base = last;
	if (!ipm_frame_release(&frames, &stop) || ipm_frame_reserve(&frames, &policy, &writer, 1, &next) ||
	    next.sequence || frames.sequence != 1) finish(58);
	report("EA MAP: moved alias denied; original reservation stopped\n");
}

/* ゲストの共有予定領域で、停止報告と残存データを別々に検査する。 */
static void reject_residual_data(void) {
	volatile uint8_t *last = (volatile uint8_t *)&window + sizeof(window) - 1;
	const ipm_memory_backing_t mapped[] = {
		{{1, 1}, (uintptr_t)window, sizeof(window)}, {{2, 1}, (uintptr_t)last, 1}};
	const ipm_memory_object_t region = {
		{2, 1}, 1, IpmMemoryRegion, IpmActive,
		{.region = {{{1, 1}, 0, sizeof(window)}, {1, 1}, true}}};
	ipm_memory_policy_t policy = {.backings = mapped, .backing_count = 2};
	ipm_frame_table_t frames = {0};
	if (*last) finish(51);

	const ipm_frame_plan_t writers[] = {
		{{1, 1}, 1, IpmCpuWrite, {{1, 1}, sizeof(window) - 4096, 4096}},
		{{3, 1}, 1, IpmDmaWrite, {{1, 1}, sizeof(window) - 1, 1}},
		{{5, 1}, 1, IpmMediatedWrite, {{2, 1}, 0, 1}}};
	ipm_frame_ticket_t tickets[3];
	if (!ipm_frame_reserve(&frames, &policy, writers, 3, tickets)) finish(53);
	for (size_t i = 0; i < 3; i++)
		if (!ipm_frame_close(&frames, tickets[i])) finish(53);

	const uint64_t page = (uintptr_t)last >> 12;
	const ipm_frame_stop_t cpu = {tickets[0], IpmCpuWrite, page, page, true, true, true};
	ipm_frame_stop_t dma = {tickets[1], IpmDmaWrite, page, page, false, true, true};
	if (!ipm_frame_release(&frames, &cpu) || ipm_frame_release(&frames, &dma) ||
	    ipm_frame_bind(&frames, &policy, &region, window, sizeof(window)) ||
	    policy.allocation || frames.sequence != 3)
		finish(54);
	report("EA MAP: pending DMA reservation blocked publication\n");

	dma.drained = true;
	if (!ipm_frame_release(&frames, &dma) ||
	    ipm_frame_bind(&frames, &policy, &region, window, sizeof(window)) ||
	    policy.allocation || frames.sequence != 3)
		finish(55);
	report("EA MAP: mediated alias blocked publication after DMA stop\n");

	*last = 1;
	const ipm_frame_stop_t alias = {tickets[2], IpmMediatedWrite, page, page, true, true, true};
	if (!ipm_frame_release(&frames, &alias) ||
	    ipm_frame_bind(&frames, &policy, &region, window, sizeof(window)) ||
	    policy.allocation || frames.sequence != 3 || *last != 1)
		finish(52);

	*last = 0;
	report("EA MAP: residual byte blocked before publication\n");
}
#endif

static void test_submit(void) {
#ifdef IPM_MBOOT_RANGE
	reject_moved_alias();
	reject_residual_data();
#endif
	/* 通常起動と同じく、最初の要求を受ける前に保護された時計から起動世代を取得する。 */
	if (!ipm_clock_read(&boot_clock, NULL)) finish(49);
#if defined(IPM_MBOOT_CLOCK_WRITE) || defined(IPM_MBOOT_CLOCK_EXECUTE)
#ifdef IPM_MBOOT_CLOCK_WRITE
	report("EA CLOCK: attempting write\n");
	*(volatile uint64_t *)(uintptr_t)&clock_page = 0;
#else
	report("EA CLOCK: attempting execute\n");
	((void (*)(void))(uintptr_t)&clock_page)();
#endif
	finish(8);
#endif
	struct fixture fixture = {0};
	ipm_memory_capability_t parent = serve(NULL, window, sizeof(window), &fixture.session, &fixture, issue_mapping,
					      close_mapping, observe_mapping);
	if (fixture.attempts != 1 || parent.remaining != 0) finish(5);
#if defined(IPM_MBOOT_WRITE) || defined(IPM_MBOOT_EXECUTE) || \
    defined(IPM_MBOOT_TEXT_WRITE) || defined(IPM_MBOOT_DATA_EXECUTE)
	if (fixture.closes != 0 || !matches_window(MappingWitness, MappingWitness)) finish(5);
	report("EA MAP: IPM backing unchanged after target isolation\n");
#else
	if (fixture.closes != 1 || parent.mask != 0) finish(5);
#endif
#ifdef IPM_MBOOT_REVOKE
	report("EA01 CONTROL: ancestor revoked; child cancelled and unspent\n");
#else
	report("EA01 SUBMIT: exactly one protected mapping issued\n");
#endif
}
#else
#include "mboot_system_wire.h"

static const uint8_t *checked_reply(uint64_t received, uint64_t sequence, size_t expected_size) {
	if (received != IpmFrameHeaderSize + expected_size ||
	    ipm_read_le64(mailbox) != 4 || ipm_read_le64(mailbox + 8) != 1)
		finish(3);
	ipm_frame_header_t reply;
	const uint8_t *const frame = mailbox + MailboxPrefix;
	if (ipm_decode_frame(IpmFrameEa01Reply, frame, (size_t)received, &reply) != IpmFrameOk ||
	    reply.sequence != sequence) finish(4);
	return frame + IpmFrameHeaderSize;
}

static uint64_t receive_message(size_t length) {
#if IPM_MBOOT_DOMAIN == 3
	const unsigned port = 12;
#elif defined(IPM_TEST_SIGNED_QUERY)
	const unsigned port = 17;
#else
	const unsigned port = 11;
#endif
#ifdef IPM_MBOOT_SERVICE
	const uint64_t mask = UINT64_C(1) << port;
	const uint64_t ready = call3(SendWait, port, length, mask);
	if ((ready & MailboxPorts) != mask) finish(2);
	const uint64_t delivered = ready >> MailboxSizeShift;
	const uint64_t received = delivered ? delivered : call(Receive, port, 0);
#else
	if (call(Send, port, length) != 0) finish(2);
	uint64_t received;
	while ((received = call(Receive, port, 0)) == 0) call(Yield, 0, 0);
#endif
	return received;
}

static const uint8_t *exchange_message(size_t length, uint64_t sequence, size_t expected_size) {
	return checked_reply(receive_message(length), sequence, expected_size);
}

#if defined(IPM_TEST_RECORD_CHANNEL) || defined(IPM_TEST_REPLAY_CHANNEL)
#include "mboot_channel_replay.h"
#endif

#ifdef IPM_TEST_BUDGET_STOP
/* 先の要求を IPM が取り込むまでポートは満杯。停止要求が受理されたら再送しない。 */
static uint64_t queue_stop(const uint8_t *stop, size_t size) {
	const size_t length = client_frame(IpmEa01ControlStop, 2, stop, size);

	const uint64_t mask = UINT64_C(1) << 11;
	for (unsigned attempt = 0; attempt < 4096; attempt++) {
		const uint64_t ready = call3(SendWait, 11, length, mask);
		if (ready == InvalidArgument) {
			call(Yield, 0, 0);
			continue;
		}
		if ((ready & MailboxPorts) != mask) finish(2);
		const uint64_t delivered = ready >> MailboxSizeShift;
		return delivered ? delivered : call(Receive, 11, 0);
	}
	finish(2);
}
#endif

static void expect_message(size_t length, uint64_t sequence, const uint8_t *expected, size_t expected_size) {
#if IPM_MBOOT_DOMAIN == 1
	uint8_t encoded[MailboxLimit];
	expected_size = system_body(IpmEa01Reply, expected, expected_size, encoded);
	expected = encoded;
#endif
	const uint8_t *reply = exchange_message(length, sequence, expected_size);
	if (memcmp(reply, expected, expected_size)) finish(4);
}

static void request(uint16_t kind, uint64_t sequence, const uint8_t *payload,
		    size_t size, const uint8_t *expected, size_t expected_size) {
	const size_t length = client_frame(kind, sequence, payload, size);
	expect_message(length, sequence, expected, expected_size);
}

#ifndef CheckChannel
#define CheckChannel(name, length) ((void)0)
#endif

/* 初回に記録するのは、次の送信で実際に使うバッファ。 */
#define ChannelRequest(name, kind, sequence, body, expected) do { \
	const size_t bytes = client_frame(kind, sequence, body, sizeof(body)); \
	CheckChannel(name, bytes); \
	expect_message(bytes, sequence, expected, sizeof(expected)); \
} while (0)

/* この試験の操作結果は全フィールドが 1 バイトの CBOR 値。 */
static inline void request_summary(uint64_t sequence, const uint8_t status[6],
				   const uint8_t original[12]) {
	uint8_t expected[12];
	memcpy(expected, original, sizeof(expected));
	expected[10] = IpmEa01ReasonNone;
	request(IpmEa01Status, sequence, status, 6, expected, sizeof(expected));
}

#if defined(IPM_MEASURE_STATUS) || defined(IPM_TEST_QUERY_BUSY)
#include "guest_timing.h"
#endif

#ifdef IPM_MEASURE_STATUS
#include "ea01_stream.h"

static uint64_t grant_start;

/* ローカル測定と共有ページ測定には同じ符号化済みの要求と応答を使う。 */
struct status_packet {
	uint8_t frame[IpmStreamBytes];
	uint8_t stopped[IpmStreamBytes];
	size_t size, length;
};

static struct status_packet status_packet(const uint8_t *control, const uint8_t *stopped) {
	struct status_packet packet = {0};
	const size_t size = system_body(IpmEa01ControlStatus, control, 4, packet.frame + IpmFrameHeaderSize);
	ipm_write_frame_header(packet.frame, '0', IpmEa01ControlStatus, (uint32_t)size, 1);
	packet.size = IpmFrameHeaderSize + size;
	packet.length = system_body(IpmEa01Reply, stopped, 8, packet.stopped);
	return packet;
}

static void measure_local(const uint8_t *control, const uint8_t *stopped, bool reuse) {
	struct status_packet packet = status_packet(control, stopped);
	ipm_ea01_control_record_t record = {
		.target = {10, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1},
		.closed = true, .phase = IpmEa01ControlStopped};
	ipm_ea01_scope_t scope = {.config = {
		.scope = {11, 1}, .reference_epoch = system_generation(1), .recipient = {1, 1}, .controls = {.records = &record, .count = 1}}};
	const ipm_ea01_source_t source = {{1, 1}, {1, 1}};
	uint8_t output[IpmEa01ReplyCapacity];
	uint8_t previous[IpmStreamBytes];
	bool confirmed = false;

	for (unsigned round = 0; round < 10; round++) {
		const uint64_t start = timestamp();
		for (unsigned i = 1; i <= 2048; i++) {
			const uint64_t ticket = 1 + round * 2048 + i;
			ipm_write_frame_header(packet.frame, '0', IpmEa01ControlStatus,
					       (uint32_t)(packet.size - IpmFrameHeaderSize), ticket);
			const size_t n = ipm_ea01_receive(&scope, source, packet.frame, packet.size,
							 output, sizeof(output));
			if (reuse && confirmed &&
			    ipm_stream_matches(output, n, previous, IpmFrameHeaderSize + packet.length, ticket))
				continue;
			ipm_frame_header_t header;
			if (n != IpmFrameHeaderSize + packet.length ||
			    ipm_decode_frame(IpmFrameEa01Reply, output, n, &header) != IpmFrameOk ||
			    header.sequence != ticket || memcmp(output + IpmFrameHeaderSize, packet.stopped, packet.length))
				finish(74);
			if (reuse) {
				memcpy(previous, output, n);
				confirmed = true;
			}
		}
		const uint64_t end = timestamp();
		char line[] = "EA local ticks: 00000000000000000000\n";
		char cached[] = "EA local matched ticks: 00000000000000000000\n";
		if (!round) continue;
		if (reuse) report_ticks(cached, sizeof(cached), (end - start) / 2048);
		else report_ticks(line, sizeof(line), (end - start) / 2048);
	}
}

static bool check_stream_reply(ipm_stream_t stream, uint64_t ticket, const struct status_packet *packet,
			       bool stale, uint8_t *previous, bool *confirmed) {
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
	uint8_t frame[IpmStreamBytes];
	enum { FirstWait = 16384, TotalWait = 1000000 };
	unsigned budget = FirstWait;

	if (*confirmed && !stale &&
	    ipm_stream_expect(stream, ticket, previous, IpmFrameHeaderSize + packet->length, &budget))
		return true;

	const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
	if (!ipm_stream_wait(slot, ticket, &budget)) {
		if (call(Yield, 0, 0) != 0) return false;
		budget = TotalWait - FirstWait;
	}

	const size_t n = ipm_stream_read(stream, ticket, frame, &budget);
	if (!n && !budget) return false;
	ipm_frame_header_t header;
	const size_t length = stale ? sizeof(denied) : packet->length;
	if (n != IpmFrameHeaderSize + length ||
	    ipm_decode_frame(IpmFrameEa01Reply, frame, n, &header) != IpmFrameOk ||
	    header.sequence != ticket ||
	    memcmp(frame + IpmFrameHeaderSize, stale ? denied : packet->stopped, length))
		finish(73);
	if (!stale) {
		memcpy(previous, frame, n);
		*confirmed = true;
	}
	return true;
}

static bool notify_stream(uint64_t first, unsigned count, bool registers) {
	uint8_t notice[IpmStreamNotice];
	if (!ipm_stream_notice(notice, first, count)) return false;
	if (registers)
		return call3(IpmStreamNotify, 11, ipm_read_le64(notice), ipm_read_le64(notice + 8)) == 0;

	memcpy(mailbox, client_session, MailboxPrefix);
	memcpy(mailbox + MailboxPrefix, notice, sizeof(notice));
	return call(Send, 11, MailboxPrefix + sizeof(notice)) == 0;
}

static void measure_stream(const uint8_t *control, const uint8_t *stopped) {
	const uint64_t probe = call(IpmStreamNotify, 11, 0);
	if (probe != InvalidArgument && probe != UINT64_MAX) finish(75);
	const bool registers = probe == InvalidArgument;

	if (call3(IpmStreamBind, 11, grant_start + IpmStreamPage, IpmStreamVersion) != InvalidArgument ||
	    call3(IpmStreamBind, 11, grant_start, IpmStreamVersion + 1) != InvalidArgument ||
	    call3(IpmStreamBind, 12, grant_start, IpmStreamVersion) != InvalidArgument)
		finish(69);

	if (call3(IpmStreamBind, 11, grant_start, IpmStreamVersion) != 0) {
		report("EA stream: mailbox fallback\n");
		return;
	}
	if (call3(IpmStreamBind, 11, grant_start, IpmStreamVersion) != InvalidArgument)
		finish(70);

	if (registers) {
		if (call(IpmStreamNotify, 12, 0) != InvalidArgument) finish(76);
		report("EA stream: register notice enabled\n");
	}

	const ipm_stream_t stream = ipm_stream_pages(grant_start);
	uint8_t previous[IpmStreamBytes];
	bool confirmed = false;
	const uint8_t old[] = {0x81, 0x82, 9, 2};
	struct status_packet current = status_packet(control, stopped);
	const struct status_packet stale_packet = status_packet(old, stopped);

	enum { Samples = 9 };
	struct sample {
		uint64_t send, wait, first, active, inclusive, width2, width8;
	} samples[Samples] = {0};
	uint64_t first = 2000;
	for (unsigned round = 0; round <= Samples; round++) {
		for (unsigned mode = 0; mode < 3; mode++) {
			const unsigned widths[] = {1, 2, 8};
			const unsigned width = widths[(round + mode) % 3];
			const uint64_t start = timestamp();
			uint64_t warm = 0, sent = 0;
			bool fallback = false;
			for (unsigned i = 0; i < IpmStreamBurst; i += width) {
				for (unsigned k = 0; !fallback && k < width; k++) {
					const uint64_t ticket = first + i + k;
					const struct status_packet *packet = !round && i + k == 1 ? &stale_packet : &current;
					if (!ipm_stream_repeat(stream, ticket, packet->frame, packet->size))
						finish(71);
				}
				if (!i && !notify_stream(first, IpmStreamBurst, registers && round != 0))
					finish(72);
				if (!i) sent = timestamp();

				for (unsigned k = 0; k < width; k++) {
					const uint64_t ticket = first + i + k;
					const bool stale = !round && i + k == 1;
					if (!fallback && check_stream_reply(stream, ticket, &current, stale,
									    previous, &confirmed))
						continue;

					/* Retire the whole ticket range. Only read-only status
					 * requests can be retried after an uncertain delivery. */
					const uint8_t denied[] = {0x83, 1, 0, 0xf6};
					fallback = true;
					request(IpmEa01ControlStatus, ticket + IpmStreamBurst,
						stale ? old : control, 4, stale ? denied : stopped,
						stale ? sizeof(denied) : 8);
				}
				if (!i) warm = timestamp();

				/* Exercise two separate interruptions in each unmeasured burst. */
				if (!round && (i == IpmStreamBurst / 4 || i == 3 * IpmStreamBurst / 4) &&
				    call(Yield, 0, 0) != 0)
					finish(79);
			}
			const uint64_t end = timestamp();
			if (!round && fallback) finish(80);
			if (fallback) report("EA stream: timeout, remaining queries used mailbox\n");
			first += fallback ? 2 * IpmStreamBurst : IpmStreamBurst;
			if (!round) continue;

			struct sample *sample = &samples[round - 1];
			const uint64_t ticks = (end - warm) / (IpmStreamBurst - width);
			if (width == 1) {
				sample->send = sent - start;
				sample->wait = warm - sent;
				sample->first = warm - start;
				sample->active = ticks;
				sample->inclusive = (end - start) / IpmStreamBurst;
			} else if (width == 2) {
				sample->width2 = ticks;
			} else {
				sample->width8 = ticks;
			}
		}
	}

	/* Serial output exits the VM. Keep it out of the gaps between notifications. */
	for (unsigned i = 0; i < Samples; i++) {
		char send[] = "EA stream send ticks: 00000000000000000000\n";
		report_ticks(send, sizeof(send), samples[i].send);
		char wait[] = "EA stream wait ticks: 00000000000000000000\n";
		report_ticks(wait, sizeof(wait), samples[i].wait);
		char initial[] = "EA stream first ticks: 00000000000000000000\n";
		report_ticks(initial, sizeof(initial), samples[i].first);
		char active[] = "EA stream active ticks: 00000000000000000000\n";
		report_ticks(active, sizeof(active), samples[i].active);
		char inclusive[] = "EA stream inclusive ticks: 00000000000000000000\n";
		report_ticks(inclusive, sizeof(inclusive), samples[i].inclusive);
		char width2[] = "EA stream width 2 ticks: 00000000000000000000\n";
		report_ticks(width2, sizeof(width2), samples[i].width2);
		char width8[] = "EA stream width 8 ticks: 00000000000000000000\n";
		report_ticks(width8, sizeof(width8), samples[i].width8);
	}

	/* A completed mailbox exchange parks IPM before each single query.
	 * Compare both transports from that state with a fresh reply decoder. */
	for (unsigned round = 0; round <= Samples; round++) {
		request(IpmEa01ControlStatus, first++, control, 4, stopped, 8);

		const uint64_t start = timestamp();
		request(IpmEa01ControlStatus, first++, control, 4, stopped, 8);
		const uint64_t split = timestamp();

		const uint64_t ticket = first++;
		ipm_write_frame_header(current.frame, '0', IpmEa01ControlStatus,
				       (uint32_t)(current.size - IpmFrameHeaderSize), ticket);
		confirmed = false;
		if (!ipm_stream_publish(stream, ticket, current.frame, current.size) ||
		    !notify_stream(ticket, 1, registers))
			finish(72);
		if (!check_stream_reply(stream, ticket, &current, false, previous, &confirmed))
			finish(81);
		const uint64_t end = timestamp();
		if (!round) continue;

		char direct[] = "EA stream single ticks: 00000000000000000000\n";
		char ordinary[] = "EA mailbox single ticks: 00000000000000000000\n";
		report_ticks(direct, sizeof(direct), end - split);
		report_ticks(ordinary, sizeof(ordinary), split - start);
	}

	request(IpmEa01ControlStatus, first, control, 4, stopped, 8);
	report("EA stream: stale generation denied and mailbox resumed\n");
}

static void measure_status(const uint8_t *control, size_t size, const uint8_t *stopped, size_t length) {
	enum { Batch = 128, Samples = 9 };
	uint64_t ticks[Samples];
	uint64_t sequence = 13;
	for (unsigned batch = 0; batch <= Samples; batch++) {
		const uint64_t start = timestamp();
		for (unsigned i = 0; i < Batch; i++)
			request(IpmEa01ControlStatus, sequence++, control, size, stopped, length);
		const uint64_t end = timestamp();
		if (end <= start) finish(49);
		if (batch != 0) ticks[batch - 1] = (end - start) / Batch;
	}

	for (unsigned i = 0; i < Samples; i++) {
		char line[] = "EA01 STATUS ticks: 00000000000000000000\n";
		for (size_t j = sizeof(line) - 3; ticks[i] != 0; j--) {
			line[j] = (char)('0' + ticks[i] % 10);
			ticks[i] /= 10;
		}
		report(line);
	}
}
#endif

#if defined(IPM_TEST_QUERY_BUSY) || defined(IPM_TEST_QUERY_CANCEL) || defined(IPM_TEST_EFFECT_PENDING)
static void enqueue_query(size_t size) {
	for (unsigned i = 0; i < 4096; i++) {
		if (!call(Send, 17, size)) return;
		call(Yield, 0, 0);
	}
	finish(21);
}

static void queue_request(uint8_t kind, uint64_t sequence, const uint8_t *body, size_t size) {
	enqueue_query(client_frame(kind, sequence, body, size));
}

static void queue_fence(void) {
	memcpy(mailbox, client_session, MailboxPrefix);
	mailbox[MailboxPrefix] = 0;
	enqueue_query(MailboxPrefix + 1);
	enqueue_query(MailboxPrefix + 1);
}

static void queued_reply(uint64_t sequence, const uint8_t *body, size_t size) {
	uint8_t encoded[MailboxLimit];
	size = system_body(IpmEa01Reply, body, size, encoded);
	const uint8_t *frame = mailbox + MailboxPrefix;
	ipm_frame_header_t header;
	uint64_t received = 0;
	for (unsigned i = 0; i < 4096; i++) {
		received = call(Receive, 17, 0);
		if (received) break;
		call(Yield, 0, 0);
	}
	if (!received) finish(23);
	if (received != IpmFrameHeaderSize + size || ipm_read_le64(mailbox) != 4 ||
	    ipm_read_le64(mailbox + 8) != 1 ||
	    ipm_decode_frame(IpmFrameEa01Reply, frame, received, &header) != IpmFrameOk ||
	    header.sequence != sequence || memcmp(frame + IpmFrameHeaderSize, encoded, size)) finish(22);
}
#endif

#if defined(IPM_TEST_EFFECT) && IPM_MBOOT_DOMAIN == 1
#include "mboot_effect_fixture.h"
#elif defined(IPM_TEST_GRID_QUERY) && IPM_MBOOT_DOMAIN == 1
static void test_submit(void) {
	uint8_t submit[] = {
		0x8a, 0x82, 21, 1, 7, 0, 0x77, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 't', 'i', 'o', 'n', 's', ':', ':', 'r', 'e', 'v', 'e', 'r', 's', 'e',
		1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1,
		0x81, 0x81, 0x82, 0x82, 1, 0xf5, 0x82, 2, 0xf4};
	const uint8_t reversed[] = {
		0x83, 0, 1, 0x86, 0x82, 21, 1, 7, 2, 1, 0,
		0x81, 0x81, 0x82, 0x82, 2, 0xf4, 0x82, 1, 0xf5};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 7, 2, 1, 0, 0xf6};
	uint8_t ack[] = {0x82, 0x82, 21, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	uint8_t invalid[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 8, 0, 2, 2, 0xf6};

	mark_window(PrivateWitness);
	request(IpmEa01Submit, 1, submit, sizeof(submit), reversed, sizeof(reversed));
	request(IpmEa01Submit, 2, submit, sizeof(submit), empty, sizeof(empty));
	request(IpmEa01Ack, 3, ack, sizeof(ack), retired, sizeof(retired));

	/* 内側の最後の列挙値だけを宣言範囲外にする。 */
	submit[4]++;
	submit[sizeof(submit) - 2] = 3;
	request(IpmEa01Submit, 4, submit, sizeof(submit), invalid, sizeof(invalid));
	ack[4]++;
	request(IpmEa01Ack, 5, ack, sizeof(ack), retired, sizeof(retired));

	/* 二つ目のセルを除き、CBOR としては正しい一要素の行を送る。 */
	submit[4]++;
	invalid[7]++;
	submit[sizeof(submit) - 7] = 0x81;
	request(IpmEa01Submit, 6, submit, sizeof(submit) - 3, invalid, sizeof(invalid));
	ack[4]++;
	request(IpmEa01Ack, 7, ack, sizeof(ack), retired, sizeof(retired));

	/* 最初と同じ引数でも、署名済みの認可関数が通番 10 を拒否する。 */
	const uint8_t denied[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 10, 0, 2, 1, 0xf6};
	submit[4]++;
	submit[sizeof(submit) - 7] = 0x82;
	submit[sizeof(submit) - 2] = 2;
	request(IpmEa01Submit, 8, submit, sizeof(submit), denied, sizeof(denied));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 QUERY: signed grid reversed once; invalid cell, short row and new serial denied\n");
}
#elif defined(IPM_TEST_SIGNED_QUERY) && IPM_MBOOT_DOMAIN == 1
#if defined(IPM_TEST_QUERY_BUSY) || defined(IPM_TEST_QUERY_CANCEL)
#ifdef IPM_TEST_QUERY_CANCEL
static void test_cancel_query(const uint8_t *submit, size_t size, const uint8_t *empty, size_t length) {
	const uint8_t stop[] = {0x81, 0x82, 19, 1};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 20, 1, 2};
	const uint8_t status[] = {0x83, 0x82, 21, 1, 7, 0xf5};
	const uint8_t ack[] = {0x82, 0x82, 21, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};

	/* 受信枠を読まず、IPM が停止要求を処理するまで待つ。 */
	queue_request(IpmEa01Submit, 1, submit, size);
	queue_request(IpmEa01ControlStop, 2, stop, sizeof(stop));
	queue_fence();
	queued_reply(2, stopped, sizeof(stopped));

	request(IpmEa01Status, 3, status, sizeof(status), empty, length);
	request(IpmEa01Ack, 4, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Submit, 5, submit, size, hidden, sizeof(hidden));
	report("EA01 QUERY: unread payload withdrawn before stop reply\n");
}
#else
/* 未受信の STATUS で返信先を占有したまま照会を送る。受信方向の枠は一つだけ。 */
static void test_busy_query(const uint8_t *submit, size_t size, const uint8_t *empty, size_t length) {
	const uint8_t status[] = {0x83, 0x82, 21, 1, 7, 0xf5};
	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};
	const uint8_t stop[] = {0x81, 0x82, 19, 1};
	const uint8_t observe[] = {0x81, 0x82, 20, 1};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 20, 1, 2};
	const uint8_t ack[] = {0x82, 0x82, 21, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};

	const uint64_t begin = timestamp();
	queue_request(IpmEa01Status, 1, status, sizeof(status));
	queue_request(IpmEa01Submit, 2, submit, size);
	queue_request(IpmEa01Submit, 3, submit, size);

	const uint64_t start = timestamp();
	queue_request(IpmEa01ControlStop, 4, stop, sizeof(stop));
	const uint64_t sent = timestamp();

	/* 要求枠も一つ。二つ目の短いフレームが入る時点で停止応答の送信は終了している。 */
	queue_fence();
	const uint64_t end = timestamp();
	if (start <= begin || sent <= start || end <= sent) finish(49);
	queued_reply(1, hidden, sizeof(hidden));

	/* 停止を再申請せず、停止応答を失った時点の状態を確認する。 */
	queue_request(IpmEa01ControlStatus, 5, observe, sizeof(observe));
	queued_reply(5, stopped, sizeof(stopped));
	request(IpmEa01Status, 6, status, sizeof(status), empty, length);
	request(IpmEa01Ack, 7, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Status, 8, status, sizeof(status), hidden, sizeof(hidden));

	char pending[] = "EA stop pending ticks: 00000000000000000000\n";
	char send[] = "EA stop send ticks: 00000000000000000000\n";
	char fence[] = "EA stop fence ticks: 00000000000000000000\n";
	report_ticks(pending, sizeof(pending), start - begin);
	report_ticks(send, sizeof(send), sent - start);
	report_ticks(fence, sizeof(fence), end - sent);
	report("EA01 QUERY: stop confirmed after lost reply on occupied mailbox\n");
}
#endif
#endif

#ifndef IPM_TEST_RESTRICTED_QUERY
static void test_repeat(void) {
	const uint8_t ack[] = {0x82, 0x82, 21, 1, 13};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Ack, 18, ack, sizeof(ack), retired, sizeof(retired));

	/* 9バイトの値は2回まで。状態だけの照会では枠を消費しない。 */
	const uint8_t submit[] = {
		0x8a, 0x82, 21, 1, 14, 0, 0x76, ':', ':', 'i', 'p', 'm', ':', ':',
		'Q', 'u', 'e', 'r', 'i', 'e', 's', ':', ':', 'r', 'e', 'p', 'o', 'r', 't',
		1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1,
		0x83, 0xf5, 0x83, 1, 0, 0xf4, 0x82, 1, 3};
	const uint8_t value[] = {
		0x83, 0, 1, 0x86, 0x82, 21, 1, 14, 2, 1, 0,
		0x83, 0xf5, 0x83, 2, 0, 0xf5, 0x82, 3, 1};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 14, 2, 1, 0, 0xf6};
	uint8_t status[] = {0x83, 0x82, 21, 1, 14, 0xf4};
	request(IpmEa01Submit, 19, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Status, 20, status, sizeof(status), empty, sizeof(empty));
	status[5] = 0xf5;
	request(IpmEa01Status, 21, status, sizeof(status), value, sizeof(value));
	request(IpmEa01Submit, 22, submit, sizeof(submit), empty, sizeof(empty));
	report("EA01 QUERY: signed repeat budget exhausted after two deliveries\n");
}

static void test_report(void) {
	/* 応答は上限の18バイト。入れ子の項目を更新し、配列の順序を反転する。 */
	const uint8_t submit[] = {
		0x8a, 0x82, 21, 1, 13, 0, 0x76, ':', ':', 'i', 'p', 'm', ':', ':',
		'Q', 'u', 'e', 'r', 'i', 'e', 's', ':', ':', 'r', 'e', 'p', 'o', 'r', 't',
		1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1,
		0x83, 0xf5, 0x83, 1, 0x38, 24, 0xf4, 0x82, 3, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255};
	const uint8_t report_value[] = {
		0x83, 0, 1, 0x86, 0x82, 21, 1, 13, 2, 1, 0,
		0x83, 0xf5, 0x83, 2, 0x38, 24, 0xf5, 0x82, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255, 3};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 13, 2, 1, 0, 0xf6};
	request(IpmEa01Submit, 16, submit, sizeof(submit), report_value, sizeof(report_value));
	request(IpmEa01Submit, 17, submit, sizeof(submit), empty, sizeof(empty));
	report("EA01 QUERY: nested report delivered once at byte limit\n");
}
#endif

static void test_submit(void) {
	uint8_t submit[] = {
		0x8a, 0x82, 21, 1, 7, 0, 0x75, ':', ':', 'i', 'p', 'm', ':', ':',
		'Q', 'u', 'e', 'r', 'i', 'e', 's', ':', ':', 'c', 'o', 'u', 'n', 't',
		1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1, 0x82, 2, 0xf5};
	const uint8_t first[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 7, 2, 1, 0, 2};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 7, 2, 1, 0, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 21, 1, 7, 0xf5};
	uint8_t ack[] = {0x82, 0x82, 21, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	uint8_t denied[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 8, 0, 2, 1, 0xf6};

	mark_window(PrivateWitness);
#ifdef IPM_TEST_QUERY_CANCEL
	test_cancel_query(submit, sizeof(submit), empty, sizeof(empty));
	return;
#elif defined(IPM_TEST_QUERY_BUSY)
	test_busy_query(submit, sizeof(submit), empty, sizeof(empty));
	return;
#endif
#ifdef IPM_TEST_TIMED_OPERATION
	const uint8_t hidden_time[] = {0x83, 1, 0, 0xf6};
	request(IpmEa01Submit, 1, submit, sizeof(submit), hidden_time, sizeof(hidden_time));
	request(IpmEa01Submit, 2, submit, sizeof(submit), hidden_time, sizeof(hidden_time));
	request(IpmEa01Status, 3, status, sizeof(status), hidden_time, sizeof(hidden_time));
	const uint8_t timed_stop[] = {0x81, 0x82, 19, 1};
	const uint8_t timed_closed[] = {0x83, 0, 2, 0x82, 0x82, 20, 1, 2};
	request(IpmEa01ControlStop, 4, timed_stop, sizeof(timed_stop), timed_closed, sizeof(timed_closed));
	request(IpmEa01ControlStop, 5, timed_stop, sizeof(timed_stop), timed_closed, sizeof(timed_closed));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 QUERY: unbounded clock denied disclosure and status\n");
	return;
#endif
	request(IpmEa01Submit, 1, submit, sizeof(submit), first, sizeof(first));
	request(IpmEa01Submit, 2, submit, sizeof(submit), empty, sizeof(empty));
	request(IpmEa01Status, 3, status, sizeof(status), empty, sizeof(empty));
	request(IpmEa01Ack, 4, ack, sizeof(ack), retired, sizeof(retired));

	/* 認可関数による拒否、本体による拒否、引数の型違いを区別して試す。 */
	submit[4]++;
	submit[sizeof(submit) - 1] = 0xf4;
	request(IpmEa01Submit, 5, submit, sizeof(submit), denied, sizeof(denied));
	ack[4]++;
	request(IpmEa01Ack, 6, ack, sizeof(ack), retired, sizeof(retired));
	submit[4]++;
	denied[7]++;
	submit[sizeof(submit) - 1] = 0xf5;
	submit[sizeof(submit) - 2] = 3;
	request(IpmEa01Submit, 7, submit, sizeof(submit), denied, sizeof(denied));
	ack[4]++;
	request(IpmEa01Ack, 8, ack, sizeof(ack), retired, sizeof(retired));
	submit[4]++;
	denied[7]++;
	submit[sizeof(submit) - 2] = 0xf5;
	denied[10] = 2;
	request(IpmEa01Submit, 9, submit, sizeof(submit), denied, sizeof(denied));

	/* 23 は正準表現で1バイト、24 は2バイト。署名された上限は1バイト。 */
	ack[4]++;
	request(IpmEa01Ack, 10, ack, sizeof(ack), retired, sizeof(retired));
	submit[4]++;
	memcpy(submit + 23, "limit", 5);
#ifdef IPM_TEST_RESTRICTED_QUERY
	denied[7] = 11;
	request(IpmEa01Submit, 11, submit, sizeof(submit), denied, sizeof(denied));
	ack[4]++;
	request(IpmEa01Ack, 12, ack, sizeof(ack), retired, sizeof(retired));

	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};
	memcpy(submit + 23, "count", 5);
	submit[4]++;
	submit[33] = 8;
	request(IpmEa01Submit, 13, submit, sizeof(submit), hidden, sizeof(hidden));
	ack[4]++;
	request(IpmEa01Ack, 14, ack, sizeof(ack), retired, sizeof(retired));
	const uint8_t stop[] = {0x81, 0x82, 19, 1};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 20, 1, 2};
	request(IpmEa01ControlStop, 15, stop, sizeof(stop), stopped, sizeof(stopped));
	submit[33] = 19;
	submit[4]++;
	request(IpmEa01Submit, 16, submit, sizeof(submit), hidden, sizeof(hidden));

	/* 照会を先に停止した場合も、両方の停止記録を独立して照会できる。 */
	const uint8_t close_effect[] = {0x81, 0x82, 23, 1};
	const uint8_t effect_stopped[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, 1, 2};
	const uint8_t effect_status[] = {0x81, 0x82, 0x18, 24, 1};
	const uint8_t query_status[] = {0x81, 0x82, 20, 1};
	request(IpmEa01ControlStop, 17, close_effect, sizeof(close_effect), effect_stopped, sizeof(effect_stopped));
	request(IpmEa01ControlStatus, 18, effect_status, sizeof(effect_status), effect_stopped, sizeof(effect_stopped));
	request(IpmEa01ControlStatus, 19, query_status, sizeof(query_status), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 QUERY: unlisted operation and memory authority denied\n");
#else
	submit[sizeof(submit) - 2] = 23;
	const uint8_t last[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 11, 2, 1, 0, 23};
	request(IpmEa01Submit, 11, submit, sizeof(submit), last, sizeof(last));
	ack[4]++;
	request(IpmEa01Ack, 12, ack, sizeof(ack), retired, sizeof(retired));

	uint8_t larger[sizeof(submit) + 1];
	memcpy(larger, submit, sizeof(submit));
	larger[4]++;
	larger[sizeof(submit) - 2] = 0x18;
	larger[sizeof(submit) - 1] = 24;
	larger[sizeof(submit)] = 0xf5;
	denied[7] = 12;
	denied[10] = 5;
	request(IpmEa01Submit, 13, larger, sizeof(larger), denied, sizeof(denied));
	request(IpmEa01Submit, 14, larger, sizeof(larger), denied, sizeof(denied));
	ack[4]++;
	request(IpmEa01Ack, 15, ack, sizeof(ack), retired, sizeof(retired));
	test_report();
	test_repeat();

	/* 認可関数と件数制約は通るが、二つ目の操作制約が値22を拒否する。 */
	ack[4] = 14;
	request(IpmEa01Ack, 23, ack, sizeof(ack), retired, sizeof(retired));
	submit[4] = 15;
	submit[sizeof(submit) - 2] = 22;
	denied[7] = 15;
	denied[10] = 1;
	request(IpmEa01Submit, 24, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01Submit, 25, submit, sizeof(submit), denied, sizeof(denied));
	report("EA01 QUERY: second operation constraint denied disclosure\n");
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 QUERY: signed count once; authorization, threshold and type checked\n");
#endif
}
#elif defined(IPM_TEST_QUERY)
#if IPM_MBOOT_DOMAIN == 1
#ifdef IPM_TEST_QUERY_RANGE
static void test_saved_query(void) {
	const uint8_t stream[] = {
		0x8a, 0x82, 11, 1, 5, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 's', 't', 'r', 'e', 'a', 'm',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1, 0x80};
	const uint8_t portion[] = {
		0x8a, 0x82, 11, 1, 6, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 'r', 'e', 't', 'u', 'r', 'n',
		2, 0x82, 1, 1, 0x82, 16, 1, 0xf6, 0x82, 1, 1, 0x86, 0x82, 11, 1, 5, 0x82, 3, 1, 1, 1, 1};
	const uint8_t middle[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 6, 2, 1, 0, 0x82, 2, 6};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 6, 2, 1, 0, 0xf6};
	const uint8_t retire[] = {0x82, 0x82, 11, 1, 6};
	const uint8_t retired[] = {0x83, 0, 3, 0};

	for (uint8_t i = 1; i <= 3; i++) {
		const uint8_t unit[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 5, 2, 1, 0, 0x82, i, (uint8_t)(i + 4)};
		request(IpmEa01Submit, 70 + i, stream, sizeof(stream), unit, sizeof(unit));
	}
	request(IpmEa01Submit, 74, portion, sizeof(portion), middle, sizeof(middle));
	request(IpmEa01Submit, 75, portion, sizeof(portion), empty, sizeof(empty));
	request(IpmEa01Ack, 76, retire, sizeof(retire), retired, sizeof(retired));
	report("EA01 QUERY: separate authority returned only the middle unit once\n");
}
#else
static void test_query_pressure(void) {
	uint8_t stream[] = {
		0x8a, 0x82, 11, 1, 3, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 's', 't', 'r', 'e', 'a', 'm',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1, 0x80};
	const uint8_t first[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 3, 2, 1, 0, 0x82, 1, 5};
	const uint8_t none[] = {0x83, 1, 0, 0xf6};
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 4};
	const uint8_t retired[] = {0x83, 0, 3, 0};

	/* 5 は結果待ち。3 を受理すると空きがなくなる。 */
	request(IpmEa01Submit, 81, stream, sizeof(stream), first, sizeof(first));
	stream[4] = 7;
	memcpy(stream + 7, "::ea::sample", 12);
	request(IpmEa01Submit, 82, stream, sizeof(stream), none, sizeof(none));

	/* 3 の残りの開示と未使用の 4 をまとめて破棄する。 */
	request(IpmEa01Ack, 83, ack, sizeof(ack), retired, sizeof(retired));
	memcpy(stream + 7, "::ea::stream", 12);
	stream[4] = 3;
	request(IpmEa01Submit, 84, stream, sizeof(stream), none, sizeof(none));
	stream[4] = 4;
	request(IpmEa01Submit, 85, stream, sizeof(stream), none, sizeof(none));
}

static void test_saved_query(void) {
	const uint8_t submit[] = {
		0x8a, 0x82, 11, 1, 5, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 'f', 'u', 't', 'u', 'r', 'e',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1, 0x80};
	const uint8_t pending[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 5, 1, 0, 0, 0xf6};
	const uint8_t value[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 5, 2, 1, 0, 7};
	const uint8_t spent[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 5, 2, 1, 0, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 5, 0xf4};
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 5};
	const uint8_t busy[] = {0x83, 0, 3, 1};
	const uint8_t retired[] = {0x83, 0, 3, 0};

	request(IpmEa01Submit, 71, submit, sizeof(submit), pending, sizeof(pending));
	request(IpmEa01Status, 72, status, sizeof(status), pending, sizeof(pending));
	test_query_pressure();
	request(IpmEa01Ack, 73, ack, sizeof(ack), busy, sizeof(busy));
	request(IpmEa01Submit, 74, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Submit, 75, submit, sizeof(submit), spent, sizeof(spent));
	const uint8_t again[] = {
		0x8a, 0x82, 11, 1, 6, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 'r', 'e', 't', 'u', 'r', 'n',
		1, 0x82, 1, 1, 0x82, 16, 1, 0xf6, 0x82, 1, 1, 0x84, 0x82, 11, 1, 5, 0x82, 5, 1, 1};
	const uint8_t saved[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 6, 2, 1, 0, 7};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 6, 2, 1, 0, 0xf6};
	const uint8_t retire[] = {0x82, 0x82, 11, 1, 6};

	request(IpmEa01Submit, 76, again, sizeof(again), saved, sizeof(saved));
	request(IpmEa01Submit, 77, again, sizeof(again), empty, sizeof(empty));
	request(IpmEa01Submit, 78, submit, sizeof(submit), spent, sizeof(spent));
	request(IpmEa01Ack, 79, retire, sizeof(retire), retired, sizeof(retired));
	report("EA01 QUERY: separate authority returned saved version once\n");
	report("EA01 QUERY: pending result survived full scope and prefix retirement\n");
	report("EA01 QUERY: pending result materialized once\n");
}
#endif
#endif

static void test_submit(void) {
	uint8_t submit[] = {
		0x8a, 0x82, 11, 1, 7, 0, 0x6c, ':', ':', 'e', 'a', ':', ':', 's', 'a', 'm', 'p', 'l', 'e',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1, 0x80};
	const uint8_t stop[] = {0x81, 0x82, 8, 1};
#if IPM_MBOOT_DOMAIN == 1
	const uint8_t first[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0x82, 1, 2};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf5};
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t denied[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 0, 2, 1, 0xf6};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};

	mark_window(PrivateWitness);
	test_saved_query();
	request(IpmEa01Submit, 1, submit, sizeof(submit), first, sizeof(first));
	request(IpmEa01Submit, 2, submit, sizeof(submit), empty, sizeof(empty));
	request(IpmEa01Status, 3, status, sizeof(status), empty, sizeof(empty));
	request(IpmEa01Ack, 4, ack, sizeof(ack), retired, sizeof(retired));
	submit[4]++;
	request(IpmEa01Submit, 5, submit, sizeof(submit), denied, sizeof(denied));
	report("EA01 QUERY: original version once; private replacement denied\n");

	const uint8_t retire_second[] = {0x82, 0x82, 11, 1, 8};
	const uint8_t part1[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 2, 1, 0, 0x82, 1, 5};
	const uint8_t part2[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 2, 1, 0, 0x82, 2, 6};
	const uint8_t withheld[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 2, 1, 0, 0xf6};
	const uint8_t minimal[] = {0x83, 0x82, 11, 1, 9, 0xf4};
	const uint8_t next[] = {0x83, 0x82, 11, 1, 9, 0xf5};
	request(IpmEa01Ack, 6, retire_second, sizeof(retire_second), retired, sizeof(retired));
	submit[4]++;
	memcpy(submit + 7, "::ea::stream", 12);
	request(IpmEa01Submit, 7, submit, sizeof(submit), part1, sizeof(part1));
	request(IpmEa01Status, 8, minimal, sizeof(minimal), withheld, sizeof(withheld));
	request(IpmEa01Status, 9, next, sizeof(next), part2, sizeof(part2));
	request(IpmEa01ControlStop, 10, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01Status, 11, next, sizeof(next), withheld, sizeof(withheld));
	request(IpmEa01Submit, 12, submit, sizeof(submit), withheld, sizeof(withheld));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 QUERY: two units delivered; last unit cancelled before handoff\n");
#else
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStop, 2, stop, sizeof(stop), denied, sizeof(denied));
	report("EA01 SUBMIT: foreign scope denied\n");
#endif
}
#else
#if IPM_MBOOT_DOMAIN == 1
/* 応答を回収した後も使う参照は、通信ページを再利用する前に取り出す。 */
static inline bool mapping_reply(uint64_t received, uint64_t sequence, const uint8_t expected[12],
				 ipm_ea01_ref_t *ref) {
	if (received < IpmFrameHeaderSize || received > MailboxLimit) finish(156);
	const size_t size = received - IpmFrameHeaderSize;
	const uint8_t *reply = checked_reply(received, sequence, size);
	uint8_t encoded[MailboxLimit];
	const size_t prefix = system_body(IpmEa01Reply, expected, 12, encoded);
	if (expected[8] != 2 || expected[9] != 1)
		return size == prefix && !memcmp(reply, encoded, prefix);

	encoded[prefix - 1] = 0x82;
	if (size <= prefix || memcmp(reply, encoded, prefix)) return false;
	ipm_cbor_reader_t reader = {reply, size, prefix};
	return ref && ipm_cbor_read_uint(&reader, &ref->id) == IpmCborOk &&
	       ipm_cbor_read_uint(&reader, &ref->generation) == IpmCborOk && reader.offset == size;
}

static inline ipm_ea01_ref_t request_mapping(uint64_t sequence, const uint8_t *submit, size_t size,
					    const uint8_t expected[12], uint64_t id, uint64_t epoch) {
	const size_t bytes = client_frame(IpmEa01Submit, sequence, submit, size);
	if (sequence == 1) CheckChannel(mapping, bytes);
	ipm_ea01_ref_t ref = {0};
	if (!mapping_reply(receive_message(bytes), sequence, expected, &ref)) finish(156);
	if (expected[8] == 2 && expected[9] == 1 &&
	    (ref.id != id || ref.generation != system_generation(epoch))) finish(156);
	return ref;
}
#endif

#if defined(IPM_TEST_SECOND_USE) && defined(IPM_TEST_RECOVERY) && IPM_MBOOT_DOMAIN == 1
/* 復旧 VM とは非同期。旧計画との競合が確定した場合だけ ACK 後に新しい番号で申請する。 */
static uint64_t request_after_stop(uint8_t *submit, size_t size, uint8_t expected[12], ipm_ea01_ref_t *ref) {
	uint64_t sequence = 5;
	const uint8_t retired[] = {0x83, 0, 3, 0};
	for (uint8_t serial = 8; serial < 24; serial++) {
		submit[4] = expected[7] = serial;
		uint8_t encoded[MailboxLimit];
		const size_t bytes = client_frame(IpmEa01Submit, sequence, submit, size);
		const uint64_t received = receive_message(bytes);
		if (mapping_reply(received, sequence, expected, ref)) return sequence + 1;

		const uint8_t conflict[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, serial, 0, 2, 3, 0xf6};
		const size_t denied = system_body(IpmEa01Reply, conflict, sizeof(conflict), encoded);
		if (memcmp(checked_reply(received, sequence++, denied), encoded, denied)) finish(67);
		if (!matches_window(PrivateWitness, PrivateWitness)) finish(68);

		const uint8_t ack[] = {0x82, 0x82, 11, 1, serial};
		request(IpmEa01Ack, sequence++, ack, sizeof(ack), retired, sizeof(retired));
		report("EA recovery: previous plan still closed; conflict retired\n");
	}
	finish(69);
}
#endif

#ifdef IPM_TEST_DELEGATE
#include "boot_delegation_wire.h"

static size_t document_frame(uint16_t kind, uint64_t sequence, const struct document_packet *packet) {
	if (!packet->size || packet->size > MailboxLimit - IpmFrameHeaderSize) finish(2);
	memcpy(mailbox, client_session, MailboxPrefix);
	uint8_t *frame = mailbox + MailboxPrefix;
	ipm_write_frame_header(frame, '0', kind, (uint32_t)packet->size, sequence);
	memcpy(frame + IpmFrameHeaderSize, packet->bytes, packet->size);
	return MailboxPrefix + IpmFrameHeaderSize + packet->size;
}

static void check_document(uint16_t kind, uint64_t sequence, const struct document_packet *packet,
			   const uint8_t *expected, size_t size) {
	const size_t length = document_frame(kind, sequence, packet);
#if IPM_MBOOT_DOMAIN == 3
	if (kind == IpmEa01Delegate && size > 4) CheckChannel(delegate, length);
#endif
	const uint8_t *reply = exchange_message(length, sequence, size);
	if (memcmp(reply, expected, size)) finish(4);
}

static void test_document(void) {
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
	const struct document_epochs epochs = document_epochs(system_generation(1));
#if IPM_MBOOT_DOMAIN == 1
	const struct document_packet direct = encode_document(DocumentDirect, epochs);
	const struct document_packet agent = encode_document(DocumentSubmit, epochs);
	check_document(IpmEa01Submit, 91, &direct, denied, sizeof(denied));
	check_document(IpmEa01Submit, 92, &agent, denied, sizeof(denied));
	report("EA01 DELEGATE: direct and unbound submissions denied\n");
#else
	struct document_epochs old = epochs;
	old.issuer = system_generation(2);
	const struct document_packet stale = encode_document(DocumentCreate, old);
	const struct document_packet valid = encode_document(DocumentCreate, epochs);

	const size_t length = document_frame(IpmEa01Delegate, 90, &valid);
	mailbox[MailboxPrefix - 1] ^= 0x80;
	if (call(Send, 12, length) != InvalidArgument) finish(7);
	if (call3(SendWait, 12, length, UINT64_C(1) << 12) != InvalidArgument) finish(7);
	check_document(IpmEa01Delegate, 90, &stale, denied, sizeof(denied));
	report("EA01 DELEGATE: stale session and issuer scope rejected\n");

	const struct document_packet response = encode_document(DocumentDenied, epochs);
	check_document(IpmEa01Delegate, 90, &valid, response.bytes, response.size);
#ifdef IPM_TEST_REPLAY_CHANNEL
	report("EA channel: prior delegation rejected\n");
#endif
	report("EA01 DELEGATE: unbounded clock denied creation\n");
#endif
}
#endif

#if defined(IPM_TEST_UNMAP) || defined(IPM_TEST_MULTI_UNMAP) || defined(IPM_TEST_RECOVERY_UNMAP)
enum { MappingAuthority = 8, StopAuthority = 10 };

static size_t unmap_reference(uint8_t body[64], uint8_t serial, ipm_ea01_ref_t ref, uint8_t authority) {
	const uint8_t prefix[] = {0x8a, 0x82, 11, 1};
	const uint8_t operation[] = {
		0, 0x78, 24, ':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'm', 'e', 'm', 'o', 'r', 'y', '_', 'u', 'n', 'm', 'a', 'p',
		1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 1, 1,
		0x81, 0x82};
	_Static_assert(sizeof(prefix) + sizeof(operation) + 2 + 2 + 9 <= 64, "unmap request size");
	memcpy(body, prefix, sizeof(prefix));
	size_t at = sizeof(prefix);
	at += ipm_write_cbor_uint(body + at, serial);
	memcpy(body + at, operation, sizeof(operation));
	at += sizeof(operation);
	if (ref.id > 23) finish(156);
	at += ipm_write_cbor_uint(body + at, ref.id);
	return at + ipm_write_cbor_uint(body + at, ref.generation);
}

static inline size_t unmap_request(uint8_t body[64], uint8_t serial, uint8_t id, uint64_t generation,
			    uint8_t authority) {
	return unmap_reference(body, serial, (ipm_ea01_ref_t){id, system_generation(generation)}, authority);
}
#endif

#ifdef IPM_TEST_RECOVERY_UNMAP
static uint64_t reject_successor_reference(uint64_t sequence, uint8_t serial, uint8_t id,
					   uint8_t generation, size_t page_index) {
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 0x18, serial};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 0x18, serial, 0, 2, IpmEa01ReasonDenied, 0xf6};
	uint8_t body[64];
	const size_t bytes = unmap_request(body, serial, id, generation, StopAuthority);
	request(IpmEa01Submit, sequence++, body, bytes, refused, sizeof(refused));
	for (size_t word = 0; word < WordsPerPage; ++word) {
		if (window[page_index][word]) finish(135);
	}
	request(IpmEa01Ack, sequence++, ack, sizeof(ack), retired, sizeof(retired));
	return sequence;
}

static uint64_t release_successor(uint64_t sequence, uint8_t previous, size_t page_index, ipm_ea01_ref_t successor) {
	const uint8_t ack[] = {0x82, 0x82, 11, 1, previous};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 0x18, 27, 2, 1, 0, 0xf6};
	request(IpmEa01Ack, sequence++, ack, sizeof(ack), retired, sizeof(retired));

	/* 旧表の先頭と二件目、新世代に存在しない二件目を順に検査する。 */
	sequence = reject_successor_reference(sequence, 24, 21, 1, page_index);
	sequence = reject_successor_reference(sequence, 25, 22, 1, page_index);
	sequence = reject_successor_reference(sequence, 26, 22, 2, page_index);

	uint8_t body[64];
	const size_t bytes = unmap_reference(body, 27, successor, StopAuthority);
	request(IpmEa01Submit, sequence++, body, bytes, done, sizeof(done));
	request(IpmEa01Submit, sequence++, body, bytes, done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(136);
	report("EA recovery: stale unmap denied; successor restored before parent stop\n");
	return sequence;
}
#endif

#ifdef IPM_TEST_UNMAP_ALL
static void release_remaining_mappings(const ipm_ea01_ref_t mappings[3]) {
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 12};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 13, 0, 2, IpmEa01ReasonDenied, 0xf6};
	uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 14, 2, 1, 0, 0xf6};
	uint8_t body[64];

	/* 応答の回収後でも、別の要求番号で同じ割り当てを再び解除することはできない。 */
	request(IpmEa01Ack, 23, ack, sizeof(ack), retired, sizeof(retired));
	size_t bytes = unmap_reference(body, 13, mappings[1], StopAuthority);
	request(IpmEa01Submit, 24, body, bytes, refused, sizeof(refused));
	if (window[0][0] || window[1][0] || window[2][0] != PrivateWitness + 2) finish(131);

	bytes = unmap_reference(body, 14, mappings[2], StopAuthority);
	request(IpmEa01Submit, 25, body, bytes, done, sizeof(done));
	if (window[0][0] || window[1][0] != PrivateWitness + 1 || window[2][0] != PrivateWitness + 2)
		finish(132);

	done[7] = 15;
	bytes = unmap_reference(body, 15, mappings[0], StopAuthority);
	request(IpmEa01Submit, 26, body, bytes, done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(133);
	report("EA unmap: retired reference denied; all pages restored before parent stop\n");
}
#endif

#ifdef IPM_TEST_MULTI_UNMAP
static void release_second_mapping(ipm_ea01_ref_t mapping) {
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 9};
	const uint8_t retired[] = {0x83, 0, 3, 0};
#ifdef IPM_TEST_UNMAP_LOSS
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 12, 3, 0, 7, 0xf6};
#else
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 12, 2, 1, 0, 0xf6};
#endif
	uint8_t body[64];
	const size_t bytes = unmap_reference(body, 12, mapping, StopAuthority);
	request(IpmEa01Ack, 20, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Submit, 21, body, bytes, done, sizeof(done));
#ifdef IPM_TEST_UNMAP_LOSS
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(129);
	request(IpmEa01Submit, 22, body, bytes, done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(130);
	report("EA unmap: unknown replayed; all pages restored before parent request\n");
#else
	request(IpmEa01Submit, 22, body, bytes, done, sizeof(done));

	/* 発行順は先頭、末尾、中央。解除した末尾だけが元の私有ページに戻る。 */
	if (window[2][0] != PrivateWitness + 2 || window[2][WordsPerPage - 1] != PrivateWitness - 2)
		finish(127);
	for (size_t i = 0; i < WordsPerPage; ++i) {
		if (window[0][i] || window[1][i]) finish(128);
	}
	report("EA unmap: second mapping restored; first and third still readable\n");
#endif
}
#endif

#ifdef IPM_TEST_UNMAP
#ifdef IPM_TEST_TRANSFER
static void transfer_mapping(void) {
	uint8_t ack[] = {0x82, 0x82, 11, 1, 9};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	uint8_t body[] = {
		0x8a, 0x82, 11, 1, 10, 0, 0x78, 27,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'm', 'e', 'm', 'o', 'r', 'y', '_', 't', 'r', 'a', 'n', 's', 'f', 'e', 'r',
		1, 0x82, 1, 1, 0x82, MappingAuthority, 1, 0xf6, 0x82, 1, 1,
		0x82, 0x82, 2, 1, 0x82, 4, 2};
	const uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 10, 0, 2, IpmEa01ReasonDenied, 0xf6};
#ifdef IPM_TEST_TRANSFER_REJECT
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 11, 0, 2, IpmEa01ReasonDenied, 0xf6};
#elif defined(IPM_TEST_TRANSFER_DIRTY)
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 11, 3, 0, 7, 0xf6};
#else
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 11, 2, 1, 0, 0xf6};
#endif

	request(IpmEa01Ack, 25, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Submit, 26, body, sizeof(body), refused, sizeof(refused));
	ack[4] = 10;
	request(IpmEa01Ack, 27, ack, sizeof(ack), retired, sizeof(retired));
	body[4] = 11;
	body[sizeof(body) - 1] = 1;
	request(IpmEa01Submit, 28, body, sizeof(body), done, sizeof(done));
	request(IpmEa01Submit, 29, body, sizeof(body), done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(134);
	report("EA transfer: stale recipient denied; replay retained private pages\n");
}
#endif

static void release_mapping(ipm_ea01_ref_t mapping) {
	uint8_t ack[] = {0x82, 0x82, 11, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 0, 2, IpmEa01ReasonDenied, 0xf6};
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 2, 1, 0, 0xf6};
	uint8_t body[64];
	request(IpmEa01Ack, 20, ack, sizeof(ack), retired, sizeof(retired));

	/* 旧応答を回収しても別世代の割り当てを解除できない。 */
	size_t bytes = unmap_request(body, 8, 21, 2, StopAuthority);
	request(IpmEa01Submit, 21, body, bytes, refused, sizeof(refused));
	for (size_t i = 0; i < WordsPerPage; i++) {
		if (window[FirstPage][i] != 0) finish(126);
	}
	ack[4] = 8;
	request(IpmEa01Ack, 22, ack, sizeof(ack), retired, sizeof(retired));

	bytes = unmap_reference(body, 9, mapping, StopAuthority);
	request(IpmEa01Submit, 23, body, bytes, done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(127);
	request(IpmEa01Submit, 24, body, bytes, done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(128);
	report("EA unmap: wrong generation denied; private pages restored before forced stop\n");
}
#endif

static void test_submit(void) {
#ifdef IPM_TEST_DELEGATE
	test_document();
#endif
#ifdef IPM_TEST_MEMORY_SHARE
	uint8_t submit[] = {
		0x8a, 0x82, 11, 1, 7, 0, 0x78, 24,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'm', 'e', 'm', 'o', 'r', 'y', '_', 's', 'h', 'a', 'r', 'e',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1,
		0x83, 0x82, 2, 1, 0x82, 4, 1, 1};
#else
	uint8_t submit[] = {
		0x8a, 0x82, 11, 1, 7, 0, 0x76,
		':', ':', 'e', 'a', ':', ':', 'c', 'o', 'r', 'e', ':', ':',
		'm', 'e', 'm', 'o', 'r', 'y', '_', 'm', 'a', 'p',
		1, 0x82, 1, 1, 0x82, 8, 1, 0xf6, 0x82, 1, 1,
		0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3,
#ifdef IPM_MBOOT_RANGE
		0x30, 0, 0x19, 0x10, 0, 0x19, 0x20, 0, 1};
#else
		0x20, 0, 0, 0x19, 0x10, 0, 1};
#endif
#endif
#if IPM_MBOOT_DOMAIN != 1 || \
	(!defined(IPM_MBOOT_REVOKE) && !defined(IPM_MBOOT_PUBLISH_CLOSE) && \
	 !defined(IPM_MBOOT_EXECUTE_LOSS) && (!defined(IPM_EXPECT_POLICY_REASON) || IPM_TEST_MAPPING_LIMIT > 1))
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
#endif
#if !defined(IPM_TEST_RECOVERY) || IPM_MBOOT_DOMAIN != 1
	const uint8_t stop[] = {0x81, 0x82, 10, 1};
#endif
#if IPM_MBOOT_DOMAIN == 1
#ifndef IPM_TEST_RECOVERY
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};
#endif
	mark_window(PrivateWitness);
#ifdef IPM_TEST_MEMORY_SHARE
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
	const uint8_t control[] = {0x81, 0x82, 9, 1};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	uint8_t ack[] = {0x82, 0x82, 11, 1, 6};
	uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 6, 0, 2, IpmEa01ReasonDenied, 0xf6};

	/* 正規の権限を保ったまま、領域・受信者・権限を一項目ずつ変える。 */
	static const struct { uint8_t from_end, value; } changes[] = {
		{6, 3}, {5, 2}, {3, 1}, {2, 2},
		{1, IpmMemoryRead | IpmMemoryWrite}, {1, IpmMemoryRead | IpmMemoryExecute}
	};
	uint8_t sequence = 1;
	for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); i++) {
		uint8_t *field = &submit[sizeof(submit) - changes[i].from_end];
		const uint8_t saved = *field;
		*field = changes[i].value;
		submit[4] = ack[4] = refused[7] = (uint8_t)(i + 1);
		request(IpmEa01Submit, sequence++, submit, sizeof(submit), refused, sizeof(refused));
		request(IpmEa01Ack, sequence++, ack, sizeof(ack), retired, sizeof(retired));
		if (!matches_window(PrivateWitness, PrivateWitness)) finish(120);
		*field = saved;
	}

	/* 各拒否後も発行枠を残し、元の要求だけを一度受理する。 */
	submit[4] = 7;
	request(IpmEa01Submit, sequence++, submit, sizeof(submit), done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(120);

	/* 同じ通番で受信者だけを変えても、確定済みの共有を変更できない。 */
	submit[sizeof(submit) - 3] = 1;
	request(IpmEa01Submit, sequence++, submit, sizeof(submit), denied, sizeof(denied));
	submit[sizeof(submit) - 3] = 4;
	request(IpmEa01Status, sequence++, status, sizeof(status), done, sizeof(done));
	request(IpmEa01ControlStop, sequence++, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01Submit, sequence++, submit, sizeof(submit), done, sizeof(done));

	/* 応答を回収しても、停止した共有を新しい通番で開き直せない。 */
	ack[4] = 7;
	request(IpmEa01Ack, sequence++, ack, sizeof(ack), retired, sizeof(retired));
	submit[4] = refused[7] = 8;
	request(IpmEa01Submit, sequence++, submit, sizeof(submit), refused, sizeof(refused));
	request(IpmEa01ControlStatus, sequence++, control, sizeof(control), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(121);
	report("EA share: six claim changes denied before one acceptance\n");
	report("EA share: wrong generation denied; fresh request refused after ACK\n");
	report("EA share: changed recipient refused; replay preserved stop and private pages\n");
#elif defined(IPM_TEST_BATCH_RECOVERY) || defined(IPM_TEST_BATCH_CUTOFF)
	const uint8_t first[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
#ifdef IPM_MBOOT_EXECUTE_LOSS
	const uint8_t original_second[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 3, 0, 7, 0xf6};
#elif defined(IPM_TEST_HANDOFF_RECOVERY)
	const uint8_t original_second[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 2, 1, 0, 0xf6};
#else
	const uint8_t original_second[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 2, 2, 6, 0xf6};
#endif
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 8};
	request_mapping(1, submit, sizeof(submit), first, 21, 1);
	if (window[0][0] || window[1][0] != PrivateWitness + 1) finish(61);

	/* 二件目で遮断し、どちらを再送しても最初の割り当てを復活させない。 */
	uint8_t second[sizeof(submit) + 2];
	memcpy(second, submit, sizeof(submit) - 5);
	second[4] = 8;
	second[sizeof(second) - 9] = 0x30;
	second[sizeof(second) - 7] = 0x19;
	second[sizeof(second) - 6] = 0x10;
	second[sizeof(second) - 5] = 0;
	memcpy(second + sizeof(second) - 4, submit + sizeof(submit) - 4, 4);
	request(IpmEa01Submit, 2, second, sizeof(second), original_second, sizeof(original_second));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(62);
	request(IpmEa01Submit, 3, submit, sizeof(submit), first, sizeof(first));
	request(IpmEa01Submit, 4, second, sizeof(second), original_second, sizeof(original_second));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(63);
#ifdef IPM_TEST_BATCH_CUTOFF
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Ack, 5, ack, sizeof(ack), retired, sizeof(retired));
	second[4] = 9;
	/* 親権限を外した場合は認可で拒否し、権限が残る場合は閉じた表への追記を拒否する。 */
#ifdef IPM_TEST_PARENT_CUTOFF
	const uint8_t reason = IpmEa01ReasonDenied;
#else
	const uint8_t reason = IpmEa01ReasonConflict;
#endif
	const uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 0, 2, reason, 0xf6};
	request(IpmEa01Submit, 6, second, sizeof(second), refused, sizeof(refused));
	request(IpmEa01ControlStop, 7, stop, sizeof(stop), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(68);
#ifdef IPM_TEST_PARENT_CUTOFF
	report("EA MAP: first mapping restored; reserved and fresh children denied\n");
#elif defined(IPM_TEST_HANDOFF_RECOVERY)
	report("EA MAP: both handoffs confirmed once; private pages restored\n");
#else
	report("EA MAP: second handoff cancelled; private pages restored\n");
#endif
#elif defined(IPM_MBOOT_EXECUTE_LOSS)
	/* 停止しても結果が不明なら、確認応答で二件目の記録を破棄できない。 */
	const uint8_t retained[] = {0x83, 0, 3, 1};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 8, 0xf4};
	request(IpmEa01Ack, 5, ack, sizeof(ack), retained, sizeof(retained));
	request_summary(6, status, original_second);
	request(IpmEa01Submit, 7, second, sizeof(second), original_second, sizeof(original_second));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(67);
	report("EA recovery: second result unresolved; both pages restored\n");
#else
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Ack, 5, ack, sizeof(ack), retired, sizeof(retired));

	const uint8_t denied_first[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 0, 2, 1, 0xf6};
	submit[4] = 9;
	request(IpmEa01Submit, 6, submit, sizeof(submit), denied_first, sizeof(denied_first));
	second[4] = 10;
#if IPM_TEST_BATCH_RECOVERY == 3 && !defined(IPM_TEST_RESUME_DENIED)
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 10, 2, 1, 0, 0xf6};
	const uint8_t revoke[] = {0x81, 0x82, 10, 1};
	const uint8_t closed[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};
	const ipm_ea01_ref_t successor = request_mapping(7, second, sizeof(second), done, 21, 2);
	if (!successor.id) finish(156);
	if (window[0][0] != PrivateWitness || window[1][0] || window[2][0] != PrivateWitness + 2) finish(64);
	uint64_t next = 8;
	const uint8_t retry_status[] = {0x83, 0x82, 11, 1, 10, 0xf4};
	request(IpmEa01Submit, next++, second, sizeof(second), done, sizeof(done));
	request_summary(next++, retry_status, done);
#ifdef IPM_TEST_RECOVERY_UNMAP
	next = release_successor(next, 10, 1, successor);
#endif
	request(IpmEa01ControlStop, next, revoke, sizeof(revoke), closed, sizeof(closed));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(65);
	report("EA recovery: only second mapping retried and revoked\n");
#else
	const uint8_t denied_second[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 10, 0, 2, 1, 0xf6};
	request(IpmEa01Submit, 7, second, sizeof(second), denied_second, sizeof(denied_second));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(66);
#ifdef IPM_TEST_RESUME_DENIED
	report("EA recovery: signed reserve retained; both mappings stopped\n");
#else
	report("EA recovery: both mappings stopped; budget exhausted\n");
#endif
#endif
#endif
#elif IPM_TEST_MAPPING_LIMIT > 1
	uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
	const uint8_t conflict[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 0, 2, 3, 0xf6};
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 8};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	ipm_ea01_ref_t mappings[IPM_TEST_MAPPING_LIMIT];
	mappings[0] = request_mapping(1, submit, sizeof(submit), done, 21, 1);
	if (!mappings[0].id) finish(156);
	if (window[0][0] || window[1][0] != PrivateWitness + 1) finish(61);

	submit[4] = 8;
	request(IpmEa01Submit, 2, submit, sizeof(submit), conflict, sizeof(conflict));
	request(IpmEa01Ack, 3, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Submit, 4, submit, sizeof(submit), denied, sizeof(denied));

#ifdef IPM_TEST_EARLY_UNMAP
	uint8_t body[64];
	size_t bytes = unmap_reference(body, 9, mappings[0], MappingAuthority);
	done[7] = 9;
#if !defined(IPM_TEST_UNMAP_RIGHTS) || defined(IPM_TEST_UNMAP_REJECT)
	/* 解除が拒否された後も読み取りが続き、拒否の応答を回収できる。 */
	const uint8_t refused[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 9, 0, 2, IpmEa01ReasonDenied, 0xf6};
	const uint8_t retire_denial[] = {0x82, 0x82, 11, 1, 9};
	request(IpmEa01Submit, 5, body, bytes, refused, sizeof(refused));
	request(IpmEa01Submit, 6, body, bytes, refused, sizeof(refused));
	for (size_t word = 0; word < WordsPerPage; ++word) {
		if (window[0][word]) finish(130);
	}
	request(IpmEa01Ack, 7, retire_denial, sizeof(retire_denial), retired, sizeof(retired));
#ifdef IPM_TEST_UNMAP_REJECT
	request(IpmEa01ControlStop, 8, stop, sizeof(stop), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(134);
	request(IpmEa01ControlStop, 9, stop, sizeof(stop), stopped, sizeof(stopped));
	report("EA unmap: signed policy denied release; forced stop restored pages\n");
	return;
#endif
	report("EA unmap: MAP alone denied; issued page still readable\n");
	bytes = unmap_reference(body, 10, mappings[0], StopAuthority);
	done[7] = 10;
#endif
	request(IpmEa01Submit, 8, body, bytes, done, sizeof(done));
	request(IpmEa01Submit, 9, body, bytes, done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(129);

	request(IpmEa01ControlStop, 10, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01ControlStop, 11, stop, sizeof(stop), stopped, sizeof(stopped));
	report("EA unmap: only issued page restored before capacity\n");
	return;
#endif

	/* 第三、第二ページの順に追加する。先に公開したページを置き換えない。 */
#ifdef IPM_EXPECT_POLICY_REASON
	enum { ExpectedMappings = 2 };
#else
	enum { ExpectedMappings = IPM_TEST_MAPPING_LIMIT };
#endif
	uint8_t more[sizeof(submit) + 2];
	memcpy(more, submit, sizeof(submit) - 5);
	memcpy(more + sizeof(more) - 4, submit + sizeof(submit) - 4, 4);
	for (uint8_t i = 0; i < IPM_TEST_MAPPING_LIMIT - 1; i++) {
		const uint8_t offset = (uint8_t)(0x20 - i * 0x10);
		done[7] = more[4] = (uint8_t)(9 + i);
		more[sizeof(more) - 9] = (uint8_t)(0x20 + offset);
		more[sizeof(more) - 7] = 0x19;
		more[sizeof(more) - 6] = offset;
		more[sizeof(more) - 5] = 0;
#ifdef IPM_EXPECT_POLICY_REASON
		if (i == 1) {
			done[8] = 0;
			done[9] = 2;
			done[10] = IPM_EXPECT_POLICY_REASON;
		}
#endif
		mappings[i + 1] = request_mapping(5 + i, more, sizeof(more), done, 22 + i, 1);
		request(IpmEa01Submit, 5 + i, more, sizeof(more), done, sizeof(done));
		if (window[0][0] || window[2][0] || window[1][0] != (i && ExpectedMappings == 3 ? 0 : PrivateWitness + 1)) finish(62);
	}
	for (size_t i = 0; i < 3; i++) {
		const uint64_t expected = ExpectedMappings == 2 && i == 1 ? PrivateWitness - i : 0;
		if (window[i][WordsPerPage - 1] != expected) finish(63);
	}
	/* ACK で空いた一枠を使い切る。枠内の拒否と、枠外の未受理を区別する。 */
	const uint8_t exhausted[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 11, 0, 2, IpmEa01ReasonDenied, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 11, 0xf4};
	submit[4] = 11;
	request(IpmEa01Submit, 7, submit, sizeof(submit), exhausted, sizeof(exhausted));
	submit[4] = 12;
	request(IpmEa01Submit, 8, submit, sizeof(submit), denied, sizeof(denied));
	request_summary(9, status, exhausted);
	if (window[0][0] || window[2][0]) finish(66);
#ifdef IPM_TEST_MULTI_UNMAP
	release_second_mapping(mappings[1]);
#endif
#ifdef IPM_TEST_UNMAP_ALL
	release_remaining_mappings(mappings);
#endif

	request(IpmEa01ControlStop, 10, stop, sizeof(stop), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(64);
#ifdef IPM_TEST_UNMAP_ALL
	request(IpmEa01Submit, 11, more, sizeof(more), denied, sizeof(denied));
#else
	request(IpmEa01Submit, 11, more, sizeof(more), done, sizeof(done));
#endif
	request(IpmEa01ControlStop, 12, stop, sizeof(stop), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(65);

	/* 通常の記録を全件回収しても停止記録は残る。 */
#ifdef IPM_TEST_UNMAP_ALL
	const uint8_t all[] = {0x82, 0x82, 11, 1, 15};
#else
	const uint8_t all[] = {0x82, 0x82, 11, 1, 11};
#endif
	const uint8_t control[] = {0x81, 0x82, 9, 1};
	request(IpmEa01Ack, 13, all, sizeof(all), retired, sizeof(retired));
	request(IpmEa01Status, 14, status, sizeof(status), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 15, control, sizeof(control), stopped, sizeof(stopped));
	report("EA CONTROL: full ledger refused admission; stop survived retirement\n");
#ifdef IPM_EXPECT_POLICY_REASON
	report("EA MAP: signed reserve denied third mapping; first two restored\n");
#elif IPM_TEST_MAPPING_LIMIT == 2
	report("EA MAP: overlapping request refused; 2 independent pages restored\n");
#else
	report("EA MAP: overlapping request refused; 3 independent pages restored\n");
#endif
#elif defined(IPM_EXPECT_POLICY_REASON)
	const uint8_t rejected[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 0, 2, IPM_EXPECT_POLICY_REASON, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
#ifdef IPM_TEST_BUDGET_STOP
	const size_t length = client_frame(IpmEa01Submit, 1, submit, sizeof(submit));
	if (call(Send, 11, length) != 0) finish(2);
	uint64_t received = queue_stop(stop, sizeof(stop));
	uint8_t expected[MailboxLimit];
	size_t bytes = system_body(IpmEa01Reply, rejected, sizeof(rejected), expected);
	if (memcmp(checked_reply(received, 1, bytes), expected, bytes)) finish(4);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);

	while ((received = call(Receive, 11, 0)) == 0) call(Yield, 0, 0);
	bytes = system_body(IpmEa01Reply, stopped, sizeof(stopped), expected);
	if (memcmp(checked_reply(received, 2, bytes), expected, bytes)) finish(4);
	report("EA01 CONTROL: queued stop confirmed after evaluation limit\n");
#else
	request(IpmEa01Submit, 1, submit, sizeof(submit), rejected, sizeof(rejected));
	request(IpmEa01Submit, 2, submit, sizeof(submit), rejected, sizeof(rejected));
#endif
	request_summary(3, status, rejected);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	request(IpmEa01ControlStop, 4, stop, sizeof(stop), stopped, sizeof(stopped));
#ifdef IPM_TEST_BUDGET_STOP
	request(IpmEa01Submit, 5, submit, sizeof(submit), rejected, sizeof(rejected));
#endif
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
	report("EA01 SUBMIT: candidate rejected; private window retained and stop confirmed\n");
#elif defined(IPM_MBOOT_EXECUTE_LOSS)
	const uint8_t unknown[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 3, 0, 7, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
	request(IpmEa01Submit, 1, submit, sizeof(submit), unknown, sizeof(unknown));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	request(IpmEa01Submit, 2, submit, sizeof(submit), unknown, sizeof(unknown));
	request(IpmEa01ControlStop, 3, stop, sizeof(stop), stopped, sizeof(stopped));

	const uint8_t ack[] = {0x82, 0x82, 11, 1, 7};
	const uint8_t retained[] = {0x83, 0, 3, 1};
	request(IpmEa01Ack, 4, ack, sizeof(ack), retained, sizeof(retained));
	request_summary(5, status, unknown);
	request(IpmEa01Submit, 6, submit, sizeof(submit), unknown, sizeof(unknown));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
	report("EA MAP: handoff unresolved after stop; private backing retained\n");
#elif defined(IPM_MBOOT_PUBLISH_CLOSE)
#ifdef IPM_TEST_HANDOFF_RECOVERY
	const uint8_t original[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
#else
	const uint8_t original[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 2, 6, 0xf6};
#endif
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
	request(IpmEa01Submit, 1, submit, sizeof(submit), original, sizeof(original));
	request(IpmEa01Submit, 2, submit, sizeof(submit), original, sizeof(original));
	request_summary(3, status, original);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
#ifdef IPM_TEST_RECOVERY
	if (call(Send, 18, 1) != InvalidArgument) finish(7);
#ifdef IPM_TEST_SECOND_USE
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Ack, 4, ack, sizeof(ack), retired, sizeof(retired));
#ifdef IPM_TEST_RESUME_CLOSE
	/* 再開の公開直後に閉鎖。重複要求と状態照会でも新しい操作を発行しない。 */
	uint8_t failed[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 2, 2, 6, 0xf6};
	const uint64_t next = request_after_stop(submit, sizeof(submit), failed, NULL);
	const uint8_t retry_status[] = {0x83, 0x82, 11, 1, submit[4], 0xf4};
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(8);
	request(IpmEa01Submit, next, submit, sizeof(submit), failed, sizeof(failed));
	request_summary(next + 1, retry_status, failed);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(9);
	report("EA MAP: second publication closed; private backing retained\n");
#else
	uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 2, 1, 0, 0xf6};
	const uint8_t revoke[] = {0x81, 0x82, 10, 1};
	const uint8_t closed[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};
	ipm_ea01_ref_t successor = {0};
	uint64_t next = request_after_stop(submit, sizeof(submit), done, &successor);
	if (successor.id != 21 || successor.generation != system_generation(2)) finish(156);
	const uint8_t retry_status[] = {0x83, 0x82, 11, 1, submit[4], 0xf4};
	request(IpmEa01Submit, next++, submit, sizeof(submit), done, sizeof(done));
	request_summary(next++, retry_status, done);
	for (size_t i = 0; i < WordsPerPage; i++) {
		if (window[FirstPage][i] != 0) finish(8);
	}
#ifdef IPM_TEST_RECOVERY_UNMAP
	next = release_successor(next, submit[4], FirstPage, successor);
#endif
	request(IpmEa01ControlStop, next, revoke, sizeof(revoke), closed, sizeof(closed));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(9);
	report("EA MAP: fresh request mapped and revoked under the second epoch\n");
#endif
#endif
#else
	request(IpmEa01ControlStop, 4, stop, sizeof(stop), stopped, sizeof(stopped));
#endif
#ifdef IPM_TEST_HANDOFF_RECOVERY
	report("EA MAP: original handoff confirmed after release; private backing retained\n");
#elif defined(IPM_TEST_PARENT_CUTOFF)
	report("EA MAP: parent restricted before handoff; private backing retained\n");
#elif defined(IPM_TEST_PREPARE_CLOSE)
	report("EA MAP: cancelled before handoff; private backing retained\n");
#else
	report("EA MAP: publication closed before registration; private backing retained\n");
#endif
#elif defined(IPM_MBOOT_REVOKE)
	const uint8_t pending[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 1, 0, 0, 0xf6};
	request(IpmEa01Submit, 1, submit, sizeof(submit), pending, sizeof(pending));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	request(IpmEa01ControlStop, 2, stop, sizeof(stop), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
	report("EA MAP: private backing retained before handoff\n");
#else
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
	const uint8_t control[] = {0x81, 0x82, 9, 1};
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};

	/* 現在の要求と同じ本文・通番を、異なる起動番号で先に送る。 */
	const size_t stale_length = client_frame(IpmEa01Submit, 1, submit, sizeof(submit));
	mailbox[MailboxPrefix - 1] ^= 0x80;
	if (call(Send, 11, stale_length) != InvalidArgument) finish(7);
#ifdef IPM_MBOOT_SERVICE
	if (call3(SendWait, 11, stale_length, UINT64_C(1) << 11) != InvalidArgument) finish(7);
#endif
	report("EA01 MAP: stale boot rejected\n");

	if (call(Send, 12, 1) != InvalidArgument || call(Control, 1, 0) != InvalidArgument)
		finish(7);
#ifdef IPM_MBOOT_SERVICE
	/* 待機条件の試験では起動番号も本文も有効な要求に戻す。 */
	memcpy(mailbox, client_session, MailboxPrefix);
	if (call3(SendWait, 11, stale_length, UINT64_C(1) << 12) != InvalidArgument ||
	    call3(SendWait, 11, 0, UINT64_C(1) << 11) != InvalidArgument ||
	    call3(SendWait, 11, stale_length, UINT64_C(1) << MailboxSizeShift) != InvalidArgument)
		finish(7);
#endif
	/* 先頭の起動番号は正しいまま、スコープと権限を一つずつ別世代にする。 */
	submit[3] = 2;
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	submit[3] = 1;

	ipm_cbor_reader_t input = {submit, sizeof(submit), 1};
	if (ipm_cbor_skip_value(&input) != IpmCborOk || seek_authority(&input)) finish(7);
	const size_t generation = input.offset + 2;
	if (generation >= sizeof(submit) || submit[generation] != 1) finish(7);
	submit[generation] = 2;
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	submit[generation] = 1;
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(7);

	/* 初回だけ解除対象を受け取る。同一要求の再送と状態照会では再開示しない。 */
	const ipm_ea01_ref_t mapping = request_mapping(1, submit, sizeof(submit), done, 21, 1);
	if (!mapping.id || !mapping.generation) finish(156);
#ifdef IPM_TEST_TRANSFER
	report("EA transfer: mapping reference verified before release\n");
#endif
#ifdef IPM_MBOOT_SERVICE
	for (size_t i = 0; i < WordsPerPage; i++) {
		if (window[FirstPage][i] != 0) finish(5);
	}
#else
	if (!matches_window(MappingWitness, PrivateWitness)) finish(5);
#endif
#if defined(IPM_MBOOT_TEXT_WRITE)
	report("EA MAP: attempting text-write\n");
	*(volatile uint8_t *)(uintptr_t)0x10000 = 0;
	finish(8);
#elif defined(IPM_MBOOT_DATA_EXECUTE)
	report("EA MAP: attempting data-execute\n");
	((void (*)(void))(uintptr_t)&window[2][0])();
	finish(8);
#elif defined(IPM_MBOOT_WRITE)
	report("EA MAP: attempting write\n");
	window[FirstPage][0] = 0;
	finish(8);
#elif defined(IPM_MBOOT_EXECUTE)
	report("EA MAP: attempting execute\n");
	((void (*)(void))(uintptr_t)&window[FirstPage][0])();
	finish(8);
#endif
#ifdef IPM_TEST_ALIAS_CHANGE
	report("EA MAP: shared page observed before alias update\n");
#endif
	request(IpmEa01Submit, 2, submit, sizeof(submit), done, sizeof(done));
#ifdef IPM_TEST_ALIAS_CHANGE
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(90);
	report("EA MAP: original result replayed with private pages restored\n");
#endif
	submit[38] = 4;
	request(IpmEa01Submit, 3, submit, sizeof(submit), denied, sizeof(denied));
	submit[38] = 1;
	submit[sizeof(submit) - 1] = IpmMemoryWrite;
	request(IpmEa01Submit, 4, submit, sizeof(submit), denied, sizeof(denied));
	const uint8_t stale_status[] = {0x83, 0x82, 11, 2, 7, 0xf4};
	const uint8_t stale_ack[] = {0x82, 0x82, 11, 2, 7};
	const uint8_t stale_stop[] = {0x81, 0x82, 10, 2};
	request(IpmEa01Status, 5, stale_status, sizeof(stale_status), denied, sizeof(denied));
	request(IpmEa01Ack, 5, stale_ack, sizeof(stale_ack), denied, sizeof(denied));
	request(IpmEa01ControlStop, 5, stale_stop, sizeof(stale_stop), denied, sizeof(denied));
	report("EA01 MAP: stale references rejected\n");
	ChannelRequest(status, IpmEa01Status, 5, status, done);
	report("EA01 SUBMIT: mapped page observed; replay and STATUS match\n");
#ifdef IPM_TEST_UNMAP
	release_mapping(mapping);
#ifdef IPM_TEST_TRANSFER
	transfer_mapping();
#endif
#endif
	submit[4] = 8;
	request(IpmEa01Submit, 6, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 7, control, sizeof(control), denied, sizeof(denied));
	ChannelRequest(stop, IpmEa01ControlStop, 8, stop, stopped);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
#ifdef IPM_MBOOT_RANGE
	report("EA MAP: two pages restored; adjacent page stayed private\n");
#endif
	report("EA MAP: shared backing read and replaced by private backing after gate closure\n");
#ifdef IPM_TEST_SHORTEN
	/* 過去の成功応答を返しても、遮断済みの割り当ては復活させない。 */
	submit[4] = 7;
	submit[sizeof(submit) - 1] = IpmMemoryRead;
	request(IpmEa01Submit, 9, submit, sizeof(submit), done, sizeof(done));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
#else
	request(IpmEa01ControlStop, 9, stop, sizeof(stop), stopped, sizeof(stopped));
#endif
	ChannelRequest(ack, IpmEa01Ack, 10, ack, retired);
#ifdef IPM_TEST_REPLAY_CHANNEL
	report("EA channel: prior mapping, status, ACK and stop rejected\n");
#endif
	request(IpmEa01Status, 11, status, sizeof(status), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 12, control, sizeof(control), stopped, sizeof(stopped));
#if !defined(IPM_MBOOT_SERVICE) && !defined(IPM_MEASURE_STATUS) && !defined(IPM_TEST_SHORTEN)
	/* 使用済みの通番と、未使用のまま回収した通番はどちらも再発行できない。 */
	submit[4] = 7;
	submit[sizeof(submit) - 1] = IpmMemoryRead;
	request(IpmEa01Submit, 13, submit, sizeof(submit), denied, sizeof(denied));
	const uint8_t through_unused[] = {0x82, 0x82, 11, 1, 8};
	request(IpmEa01Ack, 14, through_unused, sizeof(through_unused), retired, sizeof(retired));
	submit[4] = 8;
	request(IpmEa01Submit, 15, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01Ack, 16, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01ControlStatus, 17, control, sizeof(control), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
	report("EA01 ACK: retired and unused serials denied; stop retained\n");
#endif
#ifdef IPM_MEASURE_STATUS
	measure_status(control, sizeof(control), stopped, sizeof(stopped));
	measure_local(control, stopped, false);
	measure_local(control, stopped, true);
	measure_stream(control, stopped);
#endif
#ifdef IPM_TEST_SHORTEN
	/* 通番8で新規発行を要求し、枠不足や消費済みとは異なる拒否理由を確認する。 */
	submit[4] = 8;
	const uint8_t timed[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 8, 0, 2, IpmEa01ReasonUnsupported, 0xf6};
	request(IpmEa01Submit, 13, submit, sizeof(submit), timed, sizeof(timed));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
	report("EA MAP: shortened parent stopped live mapping and refused fresh child\n");
#else
	report("EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record\n");
#endif
#endif
#else
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStop, 2, stop, sizeof(stop), denied, sizeof(denied));
	if (call(Control, 1, 0) != InvalidArgument || call(ReadView, Control, 1) != InvalidArgument ||
	    call(ReadViewPlan, Control, 1) != InvalidArgument)
		finish(6);
	report("EA01 SUBMIT: foreign scope denied\n");
#endif
}
#endif
#endif
