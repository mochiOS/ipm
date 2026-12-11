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
	Map = 0x45410104,
	MappingStopped = 0x45410106,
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
};

static bool protected_exchange(uint16_t kind, uint64_t sequence,
			       const uint8_t *payload, size_t size,
			       const uint8_t *expected, size_t expected_size) {
	ipm_write_frame_header(page, 'P', kind, (uint32_t)size, sequence);
	memcpy(page + IpmFrameHeaderSize, payload, size);
	const uint64_t received = call(Control, IpmFrameHeaderSize + size, 0);
	ipm_frame_header_t reply;
	return received == IpmFrameHeaderSize + expected_size &&
	       ipm_decode_frame(IpmFrameEap1Response, page, (size_t)received, &reply) == IpmFrameOk &&
	       reply.sequence == sequence &&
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
		0x86, 0x82, 1, 1, 0x82, 1, 1, 0, 0x19, 0x10, 0,
		0x1a, 0, 3, 0x20, 0, 1};
	static const uint8_t publish[] = {
		0x84, 1, 0x82, 1, 1, 0x58, 32,
		0x89, 0x97, 0x2a, 0xef, 0xf7, 0x41, 0xb1, 0x2a,
		0x33, 0xe9, 0x0e, 0x43, 0x51, 0xde, 0xc8, 0x4f,
		0x09, 0x2d, 0x7d, 0x9f, 0xb0, 0x02, 0x0d, 0x35,
		0x56, 0x1f, 0xb1, 0xa3, 0xd6, 0xd5, 0xf1, 0x65, 0xf6};
	static const uint8_t published[] = {0x82, 0, 0x82, 2, 0x82, 1, 1};

	fixture->attempts++;
	if (fixture->attempts != 1) finish(10);
	memcpy(page, plan, sizeof(plan));
	if (call(Seal, sizeof(plan), 0) != 1) finish(11);
	if (!protected_exchange(IpmEap1Publish, 1, publish, sizeof(publish),
			       published, sizeof(published)))
		finish(12);

	mapping_page = MappingWitness;
	if (call(Map, 2, 1) != 0) finish(14);
	return (ipm_ea01_result_t){IpmEa01Completed, IpmEa01OutcomeSuccess,
				  IpmEa01ReasonNone};
}

static bool close_mapping(void *context, ipm_ea01_ref_t target) {
	struct fixture *fixture = context;
	static const uint8_t close[] = {0x84, 0x82, 1, 1, 0x82, 1, 1, 1, 0};
	static const uint8_t closed[] = {0x82, 0, 0xf6};
	if (++fixture->closes != 1 || target.id != 1 || target.generation != 1)
		finish(15);
	return protected_exchange(IpmEap1CloseGate, 2, close, sizeof(close), closed, sizeof(closed));
}

static ipm_ea01_control_phase_t observe_mapping(void *context, ipm_ea01_ref_t target) {
	(void)context;
	if (call(MappingStopped, target.id, target.generation) != 0)
		return IpmEa01ControlQuarantined;
	if (call(Map, 2, 1) != InvalidArgument || mapping_page != MappingWitness)
		finish(16);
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
	if (!ipm_ea01_bind(&scope, &config)) finish(2);
	if (call(MappingStopped, 1, 1) != InvalidArgument) finish(6);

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
	if (fixture.attempts != 1 || fixture.closes != 1) finish(5);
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
	mapping_page = PrivateWitness;
	request(IpmEa01Submit, 1, submit, sizeof(submit), done, sizeof(done));
	if (mapping_page != MappingWitness) finish(5);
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
	request(IpmEa01ControlStop, 9, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01Ack, 10, ack, sizeof(ack), retired, sizeof(retired));
	request(IpmEa01Status, 11, status, sizeof(status), denied, sizeof(denied));
	request(IpmEa01ControlStatus, 12, control, sizeof(control), stopped, sizeof(stopped));
	report("EA01 CONTROL: old mapping revoked despite full ledger; ACK preserved stop record\n");
#else
	request(IpmEa01Submit, 1, submit, sizeof(submit), denied, sizeof(denied));
	request(IpmEa01ControlStop, 2, stop, sizeof(stop), denied, sizeof(denied));
	if (call(MappingStopped, 1, 1) != InvalidArgument) finish(6);
	report("EA01 SUBMIT: foreign scope denied\n");
#endif
}
#endif
