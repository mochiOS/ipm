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
static volatile uint64_t mapping_page __attribute__((section(".ea_mapping"), used));

#if IPM_MBOOT_DOMAIN == 4
struct fixture {
	unsigned attempts;
	unsigned closes;
	ipm_eap1_status_session_t session;
};

#define CONTRACT 0x74, 'm', 'e', 'm', 'o', 'r', 'y', '.', 'm', 'a', 'p', '_', \
	'r', 'e', 'g', 'i', 'o', 'n', '.', 'v', '1'
#define ARGUMENTS 0x86, 0x82, 1, 1, 0x82, 1, 1, 0, 0x19, 0x10, 0, 0x1a, 0, 3, 0x20, 0, 1
#define ENVELOPE 0x87, 0x82, 1, 1, 0, 0x19, 0x10, 0, 1, 0, 0x82, 1, 1, 0xf6
#define GATE(id, kind) 0x83, 0x82, id, 1, 1, kind
#define DEPENDENCY(id) 0x82, 0x82, id, 1, 1

static const ipm_eap1_descriptor_t mapping = {
	.candidate = {1, 1},
	.candidate_digest = {
		0x89, 0x97, 0x2a, 0xef, 0xf7, 0x41, 0xb1, 0x2a,
		0x33, 0xe9, 0x0e, 0x43, 0x51, 0xde, 0xc8, 0x4f,
		0x09, 0x2d, 0x7d, 0x9f, 0xb0, 0x02, 0x0d, 0x35,
		0x56, 0x1f, 0xb1, 0xa3, 0xd6, 0xd5, 0xf1, 0x65,
	},
	.projection = {2, 1},
	.projection_digest = {
		0x38, 0x77, 0x3e, 0x95, 0x37, 0xe5, 0x74, 0xd5,
		0xd7, 0xc0, 0x5a, 0xbe, 0x1b, 0x92, 0x93, 0x64,
		0x24, 0x0b, 0x09, 0x27, 0xa0, 0xc1, 0x5f, 0x7a,
		0x97, 0xbc, 0xdb, 0x20, 0x0f, 0xe9, 0xb7, 0x1c,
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

static ipm_eap1_ref_t publish_mapping(ipm_eap1_status_session_t *session) {
	static const uint8_t candidate[] = {ARGUMENTS};
	static const uint8_t projection[] = {
		0x83,
		0x87, GATE(11, 0), GATE(12, 1), GATE(13, 2), GATE(14, 3),
		GATE(15, 4), GATE(16, 5), GATE(17, 6),

		0x81, 0x8e, 0x82, 7, 1, 1, 1, CONTRACT,
		0x82, 1, 1, 0x82, 1, 1, 0xf6, 0x81, 0x82, 8, 1,
		0x87, DEPENDENCY(11), DEPENDENCY(12), DEPENDENCY(13), DEPENDENCY(14),
		DEPENDENCY(15), DEPENDENCY(16), DEPENDENCY(17), 0xf6,
		0x58, 32,
		0x89, 0x97, 0x2a, 0xef, 0xf7, 0x41, 0xb1, 0x2a,
		0x33, 0xe9, 0x0e, 0x43, 0x51, 0xde, 0xc8, 0x4f,
		0x09, 0x2d, 0x7d, 0x9f, 0xb0, 0x02, 0x0d, 0x35,
		0x56, 0x1f, 0xb1, 0xa3, 0xd6, 0xd5, 0xf1, 0x65,
		ENVELOPE, 0x82, 9, 1, 0,
		0x80,
	};

	size_t size;
	if (ipm_eap1_state_begin(session, page, sizeof(page), &size) != IpmEap1StatusOk)
		finish(18);
	const ipm_eap1_state_t initial = receive_control(session, size).state;
	if (initial.published || initial.gate_closed || initial.generation != 1) finish(19);

	memcpy(page, candidate, sizeof(candidate));
	memcpy(page + sizeof(candidate), projection, sizeof(projection));
	if (call(Seal, sizeof(candidate) + sizeof(projection), 0) != 1) finish(11);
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

static ipm_ea01_result_t issue_mapping(void *context, const ipm_ea01_submit_t *submit) {
	struct fixture *fixture = context;
	static const char operation[] = "::ea::test::map";
	if (submit->version != 1 || submit->authority.id != 8 ||
	    submit->authority.generation != 1 ||
	    submit->operation.len != sizeof(operation) - 1 ||
	    memcmp(submit->operation.data, operation, sizeof(operation) - 1) != 0 ||
	    submit->arguments.len != 1 || submit->arguments.data[0] != 0x80)
		return (ipm_ea01_result_t){IpmEa01NotIssued, IpmEa01OutcomeFailure,
					  IpmEa01ReasonDenied};

	static const uint8_t plan[] = {
		0x88, 0x82, 7, 1, 1, 1, CONTRACT, 0x82, 1, 1, ARGUMENTS, ENVELOPE, 0x82, 9, 1};
	static const uint8_t execute[] = {0x86, 0x82, 7, 1, 1, 1, 0xf6, 0xf6, 0xf6};
	static const uint8_t reserved[] = {0x82, 0, 0};
	static const uint8_t issued[] = {0x82, 0, 2};
	static const uint8_t duplicate[] = {0x82, 3, 0xf6};
	static const uint8_t status[] = {0x86, 0x82, 7, 1, 1, 1, 2, 0xf5, 0xf6};

	ipm_eap1_status_session_t *session = &fixture->session;
	if (++fixture->attempts != 1) finish(10);
	const ipm_eap1_ref_t view = publish_mapping(session);
	if (!protected_exchange(session, IpmEap1PlanRegister, plan,
				sizeof(plan), reserved, sizeof(reserved)))
		finish(13);

	mapping_page = MappingWitness;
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
	report("EA PUBLISH: lost reply recovered; permit spent once\n");
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess,
				  IpmEa01ReasonNone};
}

static bool close_mapping(void *context, ipm_ea01_ref_t target) {
	struct fixture *fixture = context;
	static const uint8_t close[] = {0x84, 0x82, 9, 1, 0x82, 1, 1, 1, 0};
	static const uint8_t closed[] = {0x82, 0, 0xf6};
	if (++fixture->closes != 1 || target.id != 1 || target.generation != 1)
		finish(15);
	return protected_exchange(&fixture->session, IpmEap1CloseGate,
				  close, sizeof(close), closed, sizeof(closed));
}

static ipm_ea01_control_phase_t observe_mapping(void *context, ipm_ea01_ref_t target) {
	struct fixture *fixture = context;
	const ipm_eap1_status_query_t query = {.id = 9, .generation = 1};
	const uint8_t stopped[] = {0x84, 0x82, 9, 1, 0x82, 1, 1, 1, 2};
	size_t size;
	if (target.id != 1 || target.generation != 1 ||
	    ipm_eap1_status_begin(&fixture->session, &query, page, sizeof(page), &size) !=
		    IpmEap1StatusOk)
		return IpmEa01ControlQuarantined;

	const ipm_cbor_span_t value = receive_control(&fixture->session, size).value;
	if (value.len != sizeof(stopped) || memcmp(value.data, stopped, value.len) != 0)
		return IpmEa01ControlQuarantined;
	if (mapping_page != MappingWitness) finish(16);
	return IpmEa01ControlStopped;
}

static void test_submit(void) {
	struct fixture fixture = {0};
	ipm_ea01_record_t records[1];
	uint8_t requests[MailboxLimit];
	ipm_ea01_control_record_t control = {
		.target = {1, 1}, .id = {9, 1}, .stopper = {1, 1}, .observer = {1, 1}};
	ipm_ea01_scope_t scope;
	const ipm_ea01_scope_config_t config = {
		.scope = {11, 1}, .owner = {1, 1}, .recipient = {1, 1},
		.records = records, .count = 1, .envelopes = requests,
		.envelope_capacity = sizeof(requests), .issue = issue_mapping,
		.context = &fixture,
		.controls = {&control, 1, close_mapping, observe_mapping, &fixture}};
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
	if (fixture.attempts != 1) finish(5);
#if defined(IPM_MBOOT_WRITE) || defined(IPM_MBOOT_EXECUTE)
	if (fixture.closes != 0 || mapping_page != MappingWitness) finish(5);
	report("EA MAP: IPM backing unchanged after target isolation\n");
#else
	if (fixture.closes != 1) finish(5);
#endif
	report("EA01 SUBMIT: exactly one protected mapping issued\n");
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
	uint8_t submit[] = {0x8a, 0x82, 11, 1, 7, 0, 0x6f,
			    ':', ':', 'e', 'a', ':', ':', 't', 'e', 's', 't',
			    ':', ':', 'm', 'a', 'p', 1, 0x82, 1, 1,
			    0x82, 8, 1, 0xf6, 0x82, 1, 1, 0x80};
	const uint8_t denied[] = {0x83, 1, 0, 0xf6};
	const uint8_t stop[] = {0x81, 0x82, 1, 1};
#if IPM_MBOOT_DOMAIN == 1
	const uint8_t done[] = {0x83, 0, 1, 0x86, 0x82, 11, 1, 7, 2, 1, 0, 0xf6};
	const uint8_t status[] = {0x83, 0x82, 11, 1, 7, 0xf4};
	const uint8_t control[] = {0x81, 0x82, 9, 1};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 9, 1, 2};
	const uint8_t ack[] = {0x82, 0x82, 11, 1, 7};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	if (call(Send, 12, 1) != InvalidArgument || call(Control, 1, 0) != InvalidArgument)
		finish(7);
	mapping_page = PrivateWitness;
	request(IpmEa01Submit, 1, submit, sizeof(submit), done, sizeof(done));
	if (mapping_page != MappingWitness) finish(5);
#if defined(IPM_MBOOT_WRITE)
	report("EA MAP: attempting write\n");
	mapping_page = 0;
	finish(8);
#elif defined(IPM_MBOOT_EXECUTE)
	report("EA MAP: attempting execute\n");
	((void (*)(void))(uintptr_t)&mapping_page)();
	finish(8);
#endif
	request(IpmEa01Submit, 2, submit, sizeof(submit), done, sizeof(done));
	submit[sizeof(submit) - 3] = 4;
	request(IpmEa01Submit, 3, submit, sizeof(submit), denied, sizeof(denied));
	submit[sizeof(submit) - 3] = 1;
	submit[sizeof(submit) - 1] = 0xf6;
	request(IpmEa01Submit, 4, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01Status, 5, status, sizeof(status), done, sizeof(done));
	report("EA01 SUBMIT: mapped page observed; replay and STATUS match\n");
	submit[4] = 8;
	request(IpmEa01Submit, 6, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 7, control, sizeof(control), denied, sizeof(denied));
	request(IpmEa01ControlStop, 8, stop, sizeof(stop), stopped, sizeof(stopped));
	if (mapping_page != PrivateWitness) finish(6);
	report("EA MAP: shared backing read and replaced by private backing after gate closure\n");
	request(IpmEa01ControlStop, 9, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01Ack, 10, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Status, 11, status, sizeof(status), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 12, control, sizeof(control), stopped, sizeof(stopped));
	report("EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record\n");
#else
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStop, 2, stop, sizeof(stop), denied, sizeof(denied));
	if (call(Control, 1, 0) != InvalidArgument || call(ReadView, Control, 1) != InvalidArgument)
		finish(6);
	report("EA01 SUBMIT: foreign scope denied\n");
#endif
}
#endif
