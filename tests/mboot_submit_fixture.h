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
	if (call(ReadView, view.id, view.generation + 1) != InvalidArgument) finish(28);
	if (call(ReadView, view.id, view.generation) != 131 ||
	    ipm_read_le64(page) != session->boot_epoch || ipm_read_le64(page + 8) != 2 ||
	    ipm_read_le64(page + 56) != 0 ||
	    memcmp(page + 64, mapping.candidate_digest, 32) != 0 ||
	    memcmp(page + 96, mapping.projection_digest, 32) != 0 ||
	    page[128] != 0 || page[129] != 0xff || page[130] != 0xff)
		finish(29);

	size_t size;
	if (ipm_eap1_view_release(session, view, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(24);
	receive_control(session, size);
	if (call(ReadView, view.id, view.generation) != InvalidArgument) finish(30);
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
				       const ipm_memory_mapping_t *authorized) {
	struct fixture *fixture = context;
	uint8_t plan[MailboxLimit];
	const size_t length = ipm_memory_plan(authorized, &permit, plan, sizeof(plan));
	if (length == 0) finish(33);

	static const uint8_t reserved[] = {0x82, 0, 0};
	ipm_eap1_status_session_t *session = &fixture->session;
	if (++fixture->attempts != 1) finish(10);
	const ipm_eap1_ref_t view = publish_mapping(session, submit->arguments, authorized);
	if (!protected_exchange(session, IpmEap1PlanRegister, plan,
				length, reserved, sizeof(reserved)))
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

static void test_submit(void) {
	struct fixture fixture = {0};
	ipm_memory_capability_t parent = serve((ipm_stream_t){0}, &fixture.session, &fixture, issue_mapping,
					      close_mapping, observe_mapping);
	if (fixture.attempts != 1 || parent.remaining != 0) finish(5);
#if defined(IPM_MBOOT_WRITE) || defined(IPM_MBOOT_EXECUTE)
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
static void request(uint16_t kind, uint64_t sequence, const uint8_t *payload,
		    size_t size, const uint8_t *expected, size_t expected_size) {
	const unsigned port = IPM_MBOOT_DOMAIN == 1 ? 11u : 12u;
	ipm_write_frame_header(mailbox, '0', kind, (uint32_t)size, sequence);
	memcpy(mailbox + IpmFrameHeaderSize, payload, size);
#ifdef IPM_MBOOT_SERVICE
	const uint64_t mask = UINT64_C(1) << port;
	const uint64_t ready = call3(SendWait, port, IpmFrameHeaderSize + size, mask);
	if ((ready & MailboxPorts) != mask) finish(2);
	const uint64_t delivered = ready >> MailboxSizeShift;
	const uint64_t received = delivered ? delivered : call(Receive, port, 0);
#else
	if (call(Send, port, IpmFrameHeaderSize + size) != 0) finish(2);
	uint64_t received;
	while ((received = call(Receive, port, 0)) == 0) call(Yield, 0, 0);
#endif
	if (received != IpmFrameHeaderSize + expected_size ||
	    ipm_read_le64(mailbox) != 4 || ipm_read_le64(mailbox + 8) != 1)
		finish(3);
	ipm_frame_header_t reply;
	const uint8_t *const frame = mailbox + MailboxPrefix;
	if (ipm_decode_frame(IpmFrameEa01Reply, frame, (size_t)received, &reply) != IpmFrameOk ||
	    reply.sequence != sequence ||
	    memcmp(frame + IpmFrameHeaderSize, expected, expected_size) != 0)
		finish(4);
}

#ifdef IPM_MEASURE_STATUS
#include "ea01_stream.h"

static uint64_t grant_start;

/* Diagnostic only. The guest clock never authorizes an operation. */
static uint64_t timestamp(void) {
	uint32_t low, high;
	__asm__ volatile("lfence; rdtsc; lfence" : "=a"(low), "=d"(high) : : "memory");
	return ((uint64_t)high << 32) | low;
}

static void stream_sample(char *line, size_t size, uint64_t ticks) {
	for (size_t i = size - 3; ticks && i; i--) {
		line[i] = (char)('0' + ticks % 10);
		ticks /= 10;
	}
	report(line);
}

/* Mirror the fixture's confirmed stopped record in this guest. The reference
 * path decodes the same EA01 frames without a cross-domain transfer. */
static void measure_local(const uint8_t *control, const uint8_t *stopped, bool reuse) {
	ipm_ea01_control_record_t record = {
		.target = {10, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1},
		.closed = true, .phase = IpmEa01ControlStopped};
	ipm_ea01_scope_t scope = {.config.controls = {.records = &record, .count = 1}};
	const ipm_ea01_source_t source = {{1, 1}, {1, 1}};
	uint8_t input[IpmFrameHeaderSize + 4], output[IpmEa01ReplyCapacity];
	uint8_t previous[IpmFrameHeaderSize + 8];
	bool confirmed = false;

	for (unsigned round = 0; round < 10; round++) {
		const uint64_t start = timestamp();
		for (unsigned i = 1; i <= 2048; i++) {
			const uint64_t ticket = 1 + round * 2048 + i;
			ipm_write_frame_header(input, '0', IpmEa01ControlStatus, 4, ticket);
			memcpy(input + IpmFrameHeaderSize, control, 4);
			const size_t n = ipm_ea01_receive(&scope, source, input, sizeof(input),
							 output, sizeof(output));
			if (reuse && confirmed &&
			    ipm_stream_matches(output, n, previous, sizeof(previous), ticket))
				continue;
			ipm_frame_header_t header;
			if (n != sizeof(previous) ||
			    ipm_decode_frame(IpmFrameEa01Reply, output, n, &header) != IpmFrameOk ||
			    header.sequence != ticket || memcmp(output + IpmFrameHeaderSize, stopped, 8))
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
		if (reuse) stream_sample(cached, sizeof(cached), (end - start) / 2048);
		else stream_sample(line, sizeof(line), (end - start) / 2048);
	}
}

static bool check_stream_reply(ipm_stream_t stream, uint64_t ticket, const uint8_t *stopped,
			       bool stale, uint8_t *previous, bool *confirmed) {
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
	uint8_t frame[IpmStreamBytes];
	enum { FirstWait = 16384, TotalWait = 1000000 };
	unsigned budget = FirstWait;

	if (*confirmed && !stale &&
	    ipm_stream_expect(stream, ticket, previous, IpmFrameHeaderSize + 8, &budget))
		return true;

	const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
	if (!ipm_stream_wait(slot, ticket, &budget)) {
		if (call(Yield, 0, 0) != 0) return false;
		budget = TotalWait - FirstWait;
	}

	const size_t n = ipm_stream_read(stream, ticket, frame, &budget);
	if (!n && !budget) return false;
	ipm_frame_header_t header;
	const size_t length = stale ? sizeof(denied) : 8;
	if (n != IpmFrameHeaderSize + length ||
	    ipm_decode_frame(IpmFrameEa01Reply, frame, n, &header) != IpmFrameOk ||
	    header.sequence != ticket ||
	    memcmp(frame + IpmFrameHeaderSize, stale ? denied : stopped, length))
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

	memcpy(mailbox, notice, sizeof(notice));
	return call(Send, 11, sizeof(notice)) == 0;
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
	uint8_t previous[IpmFrameHeaderSize + 8];
	bool confirmed = false;
	uint8_t frame[IpmFrameHeaderSize + 4];
	ipm_write_frame_header(frame, '0', IpmEa01ControlStatus, 4, 1);
	memcpy(frame + IpmFrameHeaderSize, control, 4);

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
					if (!round)
						frame[sizeof(frame) - 1] = i + k == 1 ? 2 : control[3];
					if (!ipm_stream_repeat(stream, ticket, frame, sizeof(frame)))
						finish(71);
				}
				if (!i && !notify_stream(first, IpmStreamBurst, registers && round != 0))
					finish(72);
				if (!i) sent = timestamp();

				for (unsigned k = 0; k < width; k++) {
					const uint64_t ticket = first + i + k;
					const bool stale = !round && i + k == 1;
					if (!fallback && check_stream_reply(stream, ticket, stopped, stale,
									    previous, &confirmed))
						continue;

					/* Retire the whole ticket range. Only read-only status
					 * requests can be retried after an uncertain delivery. */
					const uint8_t denied[] = {0x83, 1, 0, 0xf6};
					const uint8_t old[] = {0x81, 0x82, 9, 2};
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
		stream_sample(send, sizeof(send), samples[i].send);
		char wait[] = "EA stream wait ticks: 00000000000000000000\n";
		stream_sample(wait, sizeof(wait), samples[i].wait);
		char initial[] = "EA stream first ticks: 00000000000000000000\n";
		stream_sample(initial, sizeof(initial), samples[i].first);
		char active[] = "EA stream active ticks: 00000000000000000000\n";
		stream_sample(active, sizeof(active), samples[i].active);
		char inclusive[] = "EA stream inclusive ticks: 00000000000000000000\n";
		stream_sample(inclusive, sizeof(inclusive), samples[i].inclusive);
		char width2[] = "EA stream width 2 ticks: 00000000000000000000\n";
		stream_sample(width2, sizeof(width2), samples[i].width2);
		char width8[] = "EA stream width 8 ticks: 00000000000000000000\n";
		stream_sample(width8, sizeof(width8), samples[i].width8);
	}

	/* A completed mailbox exchange parks IPM before each single query.
	 * Compare both transports from that state with a fresh reply decoder. */
	for (unsigned round = 0; round <= Samples; round++) {
		request(IpmEa01ControlStatus, first++, control, 4, stopped, 8);

		const uint64_t start = timestamp();
		request(IpmEa01ControlStatus, first++, control, 4, stopped, 8);
		const uint64_t split = timestamp();

		const uint64_t ticket = first++;
		ipm_write_frame_header(frame, '0', IpmEa01ControlStatus, 4, ticket);
		memcpy(frame + IpmFrameHeaderSize, control, 4);
		confirmed = false;
		if (!ipm_stream_publish(stream, ticket, frame, sizeof(frame)) ||
		    !notify_stream(ticket, 1, registers))
			finish(72);
		if (!check_stream_reply(stream, ticket, stopped, false, previous, &confirmed))
			finish(81);
		const uint64_t end = timestamp();
		if (!round) continue;

		char direct[] = "EA stream single ticks: 00000000000000000000\n";
		char ordinary[] = "EA mailbox single ticks: 00000000000000000000\n";
		stream_sample(direct, sizeof(direct), end - split);
		stream_sample(ordinary, sizeof(ordinary), split - start);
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

static void test_submit(void) {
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
#if IPM_MBOOT_DOMAIN != 1 || (!defined(IPM_MBOOT_REVOKE) && !defined(IPM_MBOOT_PUBLISH_CLOSE))
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
#endif
	const uint8_t stop[] = {0x81, 0x82, 10, 1};
#if IPM_MBOOT_DOMAIN == 1
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};
	mark_window(PrivateWitness);
#ifdef IPM_MBOOT_PUBLISH_CLOSE
	const uint8_t unknown[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 3, 0, 7, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
	request(IpmEa01Submit, 1, submit, sizeof(submit), unknown, sizeof(unknown));
	request(IpmEa01Submit, 2, submit, sizeof(submit), unknown, sizeof(unknown));
	request(IpmEa01Status, 3, status, sizeof(status), unknown, sizeof(unknown));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	request(IpmEa01ControlStop, 4, stop, sizeof(stop), stopped, sizeof(stopped));
	report("EA MAP: publication closed before registration; private backing retained\n");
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
	if (call(Send, 12, 1) != InvalidArgument || call(Control, 1, 0) != InvalidArgument)
		finish(7);
#ifdef IPM_MBOOT_SERVICE
	if (call3(SendWait, 11, 1, UINT64_C(1) << 12) != InvalidArgument ||
	    call3(SendWait, 11, 0, UINT64_C(1) << 11) != InvalidArgument ||
	    call3(SendWait, 11, 1, UINT64_C(1) << MailboxSizeShift) != InvalidArgument)
		finish(7);
#endif
	request(IpmEa01Submit, 1, submit, sizeof(submit), done, sizeof(done));
#ifdef IPM_MBOOT_SERVICE
	for (size_t i = 0; i < WordsPerPage; i++) {
		if (window[FirstPage][i] != 0) finish(5);
	}
#else
	if (!matches_window(MappingWitness, PrivateWitness)) finish(5);
#endif
#if defined(IPM_MBOOT_WRITE)
	report("EA MAP: attempting write\n");
	window[FirstPage][0] = 0;
	finish(8);
#elif defined(IPM_MBOOT_EXECUTE)
	report("EA MAP: attempting execute\n");
	((void (*)(void))(uintptr_t)&window[FirstPage][0])();
	finish(8);
#endif
	request(IpmEa01Submit, 2, submit, sizeof(submit), done, sizeof(done));
	submit[38] = 4;
	request(IpmEa01Submit, 3, submit, sizeof(submit), denied, sizeof(denied));
	submit[38] = 1;
	submit[sizeof(submit) - 1] = IpmMemoryWrite;
	request(IpmEa01Submit, 4, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01Status, 5, status, sizeof(status), done, sizeof(done));
	report("EA01 SUBMIT: mapped page observed; replay and STATUS match\n");
	submit[4] = 8;
	request(IpmEa01Submit, 6, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 7, control, sizeof(control), denied, sizeof(denied));
	request(IpmEa01ControlStop, 8, stop, sizeof(stop), stopped, sizeof(stopped));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(6);
#ifdef IPM_MBOOT_RANGE
	report("EA MAP: two pages restored; adjacent page stayed private\n");
#endif
	report("EA MAP: shared backing read and replaced by private backing after gate closure\n");
	request(IpmEa01ControlStop, 9, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01Ack, 10, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Status, 11, status, sizeof(status), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 12, control, sizeof(control), stopped, sizeof(stopped));
#ifdef IPM_MEASURE_STATUS
	measure_status(control, sizeof(control), stopped, sizeof(stopped));
	measure_local(control, stopped, false);
	measure_local(control, stopped, true);
	measure_stream(control, stopped);
#endif
	report("EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record\n");
#endif
#else
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStop, 2, stop, sizeof(stop), denied, sizeof(denied));
	if (call(Control, 1, 0) != InvalidArgument || call(ReadView, Control, 1) != InvalidArgument)
		finish(6);
	report("EA01 SUBMIT: foreign scope denied\n");
#endif
}
#endif
