/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

enum {
	Yield = 1,
	Send = 0x45410100,
	Receive = 0x45410101,
	Control = 0x45410102,
	Seal = 0x45410103,
	ReadView = 0x45410107,
	MailboxPrefix = 16,
	MailboxLimit = 128,
};

#define MappingWitness UINT64_C(0x45415f5348415245)
#define PrivateWitness UINT64_C(0x45415f5052495641)

static uint8_t mailbox[4096] __attribute__((section(".ea_mailbox"), used));
enum {
	WindowSize = 3 * 4096,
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

static const ipm_memory_gate_t gates[] = {
	{{11, 1}, 0}, {{12, 1}, 1}, {{13, 1}, 2}, {{14, 1}, 2},
	{{15, 1}, 3}, {{16, 1}, 4}, {{17, 1}, 5}, {{18, 1}, 6}};
static const ipm_memory_permit_t permit = {
	.operation = {7, 1}, .step = 1, .epoch = 1, .reservation = {9, 1},
	.gates = gates, .count = sizeof(gates) / sizeof(gates[0])};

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

static ipm_eap1_status_reply_t receive_control(ipm_eap1_status_session_t *session, size_t size) {
	const uint64_t received = call(Control, size, 0);
	ipm_eap1_status_reply_t reply;
	if (received > StatusFrameLimit ||
	    ipm_eap1_status_accept(session, session->peer, page, (size_t)received,
				   &reply) != IpmEap1StatusOk ||
	    reply.status != IpmEap1Ok)
		finish(17);
	return reply;
}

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
	ipm_memory_object_t objects[] = {
		{.ref = {1, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{2, 1}, 1, IpmMemoryRegion, IpmActive,
		 {.region = {{{1, 1}, 0, WindowSize}, {1, 1}, true}}},
		{{3, 1}, 1, IpmAddressSpace, IpmActive, {.space = {{1, 1}, 0x32000, WindowSize}}},
		{.ref = {4, 1}, .version = 1, .type = IpmPrincipal, .state = IpmActive},
		{{8, 1}, 1, IpmCapability, IpmActive,
		 {.capability = {.holder = {1, 1}, .target = {2, 1}, .parent = {10, 1},
				 .range = {{1, 1}, 0, WindowSize}, .rights = IpmMemoryMap | IpmMemoryRead,
				 .mask = UINT64_MAX}}},
		{{10, 1}, 2, IpmCapability, IpmActive,
		 {.capability = {.holder = {4, 1}, .target = {2, 1}, .range = {{1, 1}, 0, WindowSize},
				 .rights = IpmMemoryMap | IpmMemoryRead | IpmMemoryDelegate,
				 .mask = UINT64_MAX, .limited = true, .remaining = 1}}}};
	ipm_memory_policy_t policy = {
		.objects = objects, .count = sizeof(objects) / sizeof(objects[0]),
		.publish = issue_mapping, .close = close_mapping, .context = &fixture};
	ipm_ea01_record_t records[1];
	uint8_t requests[MailboxLimit];
	ipm_ea01_control_record_t control = {
		.target = {10, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	ipm_ea01_scope_t scope;
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {1, 1},
		.records = records, .count = 1, .envelopes = requests,
		.envelope_capacity = sizeof(requests), .issue = ipm_memory_issue,
		.context = &policy,
		.controls = {&control, 1, ipm_memory_revoke, observe_mapping, &policy}};
	if (ipm_eap1_status_bind(&fixture.session, (ipm_eap1_peer_t){Control, 1}) != IpmEap1StatusOk)
		finish(2);
	if (!ipm_ea01_bind(&scope, &config)) finish(2);

	bool connected[2] = {true, true};
	while (connected[0] || connected[1]) {
		for (unsigned i = 0; i < 2; i++) {
			if (!connected[i]) continue;
			const unsigned port = 11 + i;
			const uint64_t size = call(Receive, port, 0);
			if (size == InvalidArgument) {
				connected[i] = false;
				continue;
			}
			if (size == 0) continue;
			if (size > MailboxLimit) finish(3);
			const ipm_ea01_ref_t sender = {ipm_read_le64(mailbox),
						       ipm_read_le64(mailbox + 8)};
			uint8_t frame[MailboxLimit];
			memcpy(frame, mailbox + MailboxPrefix, (size_t)size);
			/* This manifest assigns each guest exactly one EA01 channel. */
			const ipm_ea01_source_t source = {sender, sender};
			const size_t reply = ipm_ea01_receive(&scope, source, frame,
							     (size_t)size, mailbox, MailboxLimit);
			if (reply == 0 || call(Send, port, reply) != 0) finish(4);
		}
		if (connected[0] || connected[1]) call(Yield, 0, 0);
	}
	if (fixture.attempts != 1 || objects[5].value.capability.remaining != 0) finish(5);
#if defined(IPM_MBOOT_WRITE) || defined(IPM_MBOOT_EXECUTE)
	if (fixture.closes != 0 || !matches_window(MappingWitness, MappingWitness)) finish(5);
	report("EA MAP: IPM backing unchanged after target isolation\n");
#else
	if (fixture.closes != 1 || objects[5].value.capability.mask != 0) finish(5);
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
	if (call(Send, port, IpmFrameHeaderSize + size) != 0) finish(2);
	uint64_t received;
	while ((received = call(Receive, port, 0)) == 0) call(Yield, 0, 0);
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
#if IPM_MBOOT_DOMAIN != 1 || !defined(IPM_MBOOT_REVOKE)
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
#endif
	const uint8_t stop[] = {0x81, 0x82, 10, 1};
#if IPM_MBOOT_DOMAIN == 1
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};
	mark_window(PrivateWitness);
#ifdef IPM_MBOOT_REVOKE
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
	request(IpmEa01Submit, 1, submit, sizeof(submit), done, sizeof(done));
	if (!matches_window(MappingWitness, PrivateWitness)) finish(5);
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
