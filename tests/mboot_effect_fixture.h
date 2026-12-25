/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MBOOT_EFFECT_FIXTURE_H
#define IPM_MBOOT_EFFECT_FIXTURE_H

static void test_effect(const char *operation, uint8_t serial, uint8_t authority, uint8_t index,
			uint8_t value, uint8_t reason) {
	uint8_t submit[] = {
		0x8a, 0x82, 22, 1, serial, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 0, 0, 0,
		1, 0x82, 1, 1, 0x82, authority, 1, 0xf6, 0x82, 1, 1, 0x82, index, value};
	memcpy(submit + 19, operation, 3);
	const uint8_t expected[] = {0x83, 0, 1, 0x86, 0x82, 22, 1, serial,
				    reason ? 0 : 2, reason ? 2 : 1, reason, 0xf6};
	const uint8_t ack[] = {0x82, 0x82, 22, 1, serial};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	const uint64_t seq = 4 * serial;
	request(IpmEa01Submit, seq, submit, sizeof(submit), expected, sizeof(expected));
	request(IpmEa01Submit, seq + 1, submit, sizeof(submit), expected, sizeof(expected));
	request(IpmEa01Ack, seq + 2, ack, sizeof(ack), retired, sizeof(retired));
}

static void test_submit(void) {
	mark_window(PrivateWitness);
#ifdef IPM_TEST_TIMED_OPERATION
	test_effect("duo", 1, 23, 0, 7, 1);
	test_effect("duo", 2, 23, 0, 7, 1);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 EFFECT: unbounded clock denied commit and retry\n");
	return;
#endif
	test_effect("duo", 1, 19, 0, 7, 1);
	test_effect("duo", 2, 23, 0, 7, 0);

	uint8_t submit[] = {
		0x8a, 0x82, 21, 1, 1, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 'g', 'e', 't',
		1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1, 0x82, 0, 0};
	uint8_t value[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 1, 2, 1, 0, 7};
	request(IpmEa01Submit, 11, submit, sizeof(submit), value, sizeof(value));
	test_effect("set", 3, 23, 0, 8, 0);

	/* 返却枠が残っていても確定後の再送には値を含めない。 */
	value[11] = 0xf6;
	request(IpmEa01Submit, 15, submit, sizeof(submit), value, sizeof(value));
	test_effect("set", 4, 23, 0, 16, 1);
	test_effect("del", 5, 23, 0, 0, 1);
	test_effect("get", 6, 23, 0, 0, 1);

	/* 署名されていても起動設定にない操作には変更権限を使えない。 */
	test_effect("put", 7, 23, 1, 9, 1);

	uint8_t ack[] = {0x82, 0x82, 21, 1, 1};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Ack, 31, ack, sizeof(ack), retired, sizeof(retired));

	test_effect("aud", 8, 23, 1, 0, 0);
	test_effect("tie", 9, 23, 0, 1, 0);
	test_effect("own", 10, 23, 1, 0, 1);
	test_effect("rev", 11, 23, 0, 12, 1);
	test_effect("rev", 12, 23, 0, 4, 0);
	test_effect("cut", 13, 23, 0, 0, 0);
	test_effect("own", 14, 23, 1, 0, 0);
	test_effect("tie", 15, 23, 0, 1, 1);

	test_effect("use", 16, 23, 0, 8, 0);
	test_effect("zap", 17, 23, 0, 0, 1);
	test_effect("via", 18, 23, 1, 8, 1);
	test_effect("set", 19, 23, 0, 9, 1);
	test_effect("via", 20, 23, 1, 0, 0);
	test_effect("zap", 21, 23, 0, 0, 0);

	const uint8_t stop[] = {0x81, 0x82, 23, 1};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, 1, 2};
	request(IpmEa01ControlStop, 88, stop, sizeof(stop), stopped, sizeof(stopped));

	/* 変更の停止後も独立した照会から最後に確定した値を読める。 */
	submit[4] = value[7] = ack[4] = 2;
	value[11] = 8;
	request(IpmEa01Submit, 89, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Submit, 90, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Ack, 91, ack, sizeof(ack), retired, sizeof(retired));

	submit[4] = value[7] = 3;
	submit[sizeof(submit) - 2] = 1;
	value[11] = 0;
	request(IpmEa01Submit, 92, submit, sizeof(submit), value, sizeof(value));

	submit[2] = 22;
	submit[4] = 22;
	submit[27] = 23;
	memcpy(submit + 19, "set", 3);
	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};
	request(IpmEa01Submit, 93, submit, sizeof(submit), hidden, sizeof(hidden));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 EFFECT: target, authority, relation, projection, replay, constraint and stop verified\n");
}

#endif
