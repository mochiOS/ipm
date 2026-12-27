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
	const size_t length = client_frame(IpmEa01Submit, seq, submit, sizeof(submit));
	if (serial == 2) CheckChannel(effect, length);
	expect_message(length, seq, expected, sizeof(expected));
	request(IpmEa01Submit, seq + 1, submit, sizeof(submit), expected, sizeof(expected));
	request(IpmEa01Ack, seq + 2, ack, sizeof(ack), retired, sizeof(retired));
}

#ifdef IPM_TEST_LOGICAL_ISSUE
/* 旧世代の制御参照は照会専用。停止を再送しても現世代を閉じない。 */
static void check_prior_stop(uint64_t seq, uint8_t generation) {
	const uint8_t change[] = {0x81, 0x82, 0x18, 24, generation};
	const uint8_t read[] = {0x81, 0x82, 20, generation};
	const uint8_t changed[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, generation, 2};
	const uint8_t closed[] = {0x83, 0, 2, 0x82, 0x82, 20, generation, 2};
	request(IpmEa01ControlStatus, seq, change, sizeof(change), changed, sizeof(changed));
	request(IpmEa01ControlStatus, seq + 1, read, sizeof(read), closed, sizeof(closed));

	const uint8_t stop[] = {0x81, 0x82, 23, generation};
	const uint8_t query[] = {0x81, 0x82, 19, generation};
	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};
	request(IpmEa01ControlStop, seq + 2, stop, sizeof(stop), hidden, sizeof(hidden));
	request(IpmEa01ControlStop, seq + 3, query, sizeof(query), hidden, sizeof(hidden));
}

/* この試験の変更通番は 24 以上。値と ACK の通番を同じ正準表現で送る。 */
static void successor_change(uint64_t seq, uint8_t generation, uint8_t serial, bool allowed) {
	const uint8_t submit[] = {
		0x8a, 0x82, 22, 1, 0x18, serial, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 's', 'e', 't',
		1, 0x82, 1, 1, 0x82, 23, generation, 0xf6, 0x82, 1, 1, 0x82, 0, 8};
	const uint8_t result[] = {0x83, 0, 1, 0x86, 0x82, 22, 1, 0x18, serial,
				  allowed ? 2 : 0, allowed ? 1 : 2, allowed ? 0 : 1, 0xf6};
	const uint8_t ack[] = {0x82, 0x82, 22, 1, 0x18, serial};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Submit, seq, submit, sizeof(submit), result, sizeof(result));
	request(IpmEa01Ack, seq + 1, ack, sizeof(ack), retired, sizeof(retired));
}

static void test_successor(uint64_t seq, uint8_t generation, uint8_t query, uint8_t effect) {
	for (uint8_t old = 1; old < generation; old++) {
		check_prior_stop(seq, old);
		seq += 4;
	}
	successor_change(seq, generation - 1, effect, false);

	const uint8_t submit[] = {
		0x8a, 0x82, 21, 1, query, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 'g', 'e', 't',
		1, 0x82, 1, 1, 0x82, 19, generation, 0xf6, 0x82, 1, 1, 0x82, 0, 0};
	const uint8_t value[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, query, 2, 1, 0, 11};
	const uint8_t ack[] = {0x82, 0x82, 21, 1, query};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Submit, seq + 2, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Ack, seq + 3, ack, sizeof(ack), retired, sizeof(retired));
	successor_change(seq + 4, generation, effect + 1, true);

	const uint8_t stop[] = {0x81, 0x82, 23, generation};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, generation, 2};
	const uint8_t close[] = {0x81, 0x82, 19, generation};
	const uint8_t closed[] = {0x83, 0, 2, 0x82, 0x82, 20, generation, 2};
	request(IpmEa01ControlStop, seq + 6, stop, sizeof(stop), stopped, sizeof(stopped));
	request(IpmEa01ControlStop, seq + 7, close, sizeof(close), closed, sizeof(closed));
}
#endif

#ifdef IPM_TEST_EFFECT_PENDING
/* 要求枠は一つ。短いフレームが二つ通れば、回答を読まずに変更処理の終了を待てる。 */
static void queue_change(uint64_t sequence, uint8_t serial, uint8_t state) {
	const uint8_t change[] = {
		0x8a, 0x82, 22, 1, serial, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 's', 'e', 't',
		1, 0x82, 1, 1, 0x82, 23, 1, 0xf6, 0x82, 1, 1, 0x82, 0, state};
	queue_request(IpmEa01Submit, sequence, change, sizeof(change));
	queue_fence();
}

/* 照会と変更の記録を同時に保持し、通常枠を回収せず両方の制御を止める。 */
static void stop_full_scopes(uint8_t *query, size_t size) {
	uint8_t change[] = {
		0x8a, 0x82, 22, 1, 14, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 's', 'e', 't',
		1, 0x82, 1, 1, 0x82, 23, 1, 0xf6, 0x82, 1, 1, 0x82, 0, 7};
	const uint8_t applied[] = {0x83, 0, 1, 0x86, 0x82, 22, 1, 14, 2, 1, 0, 0xf6};
	uint8_t value[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 5, 2, 1, 0, 7};
	query[4] = 5;
	request(IpmEa01Submit, 59, change, sizeof(change), applied, sizeof(applied));
	request(IpmEa01Submit, 60, query, size, value, sizeof(value));

	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};
	query[4] = 6;
	change[4] = 15;
	request(IpmEa01Submit, 61, query, size, hidden, sizeof(hidden));
	request(IpmEa01Submit, 62, change, sizeof(change), hidden, sizeof(hidden));

	const uint8_t read[] = {0x81, 0x82, 19, 1}, write[] = {0x81, 0x82, 23, 1};
	const uint8_t closed[] = {0x83, 0, 2, 0x82, 0x82, 20, 1, 2};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, 1, 2};
	request(IpmEa01ControlStop, 63, read, sizeof(read), closed, sizeof(closed));
	request(IpmEa01ControlStop, 64, write, sizeof(write), stopped, sizeof(stopped));

	/* 同じ要求の結果だけを返す。停止した照会の本文は再送しない。 */
	query[4] = 5;
	change[4] = 14;
	value[11] = 0xf6;
	request(IpmEa01Submit, 65, query, size, value, sizeof(value));
	request(IpmEa01Submit, 66, change, sizeof(change), applied, sizeof(applied));

	const uint8_t release[] = {0x82, 0x82, 21, 1, 5}, retire[] = {0x82, 0x82, 22, 1, 14};
	const uint8_t ack[] = {0x83, 0, 3, 0};
	request(IpmEa01Ack, 67, release, sizeof(release), ack, sizeof(ack));
	request(IpmEa01Ack, 68, retire, sizeof(retire), ack, sizeof(ack));

	const uint8_t reader[] = {0x81, 0x82, 20, 1}, writer[] = {0x81, 0x82, 0x18, 24, 1};
	request(IpmEa01ControlStatus, 69, reader, sizeof(reader), closed, sizeof(closed));
	request(IpmEa01ControlStatus, 70, writer, sizeof(writer), stopped, sizeof(stopped));
	query[4] = 6;
	change[4] = 15;
	request(IpmEa01Submit, 71, query, size, hidden, sizeof(hidden));
	request(IpmEa01Submit, 72, change, sizeof(change), hidden, sizeof(hidden));
	report("EA01 EFFECT: full query and effect scopes stopped before ACK and stayed closed\n");
}

static void test_pending_change(uint8_t *submit, size_t size, const uint8_t *value, size_t length) {
	uint8_t release[] = {0x82, 0x82, 21, 1, 1};
	const uint8_t released[] = {0x83, 0, 3, 0};

	/* 制約で拒否された変更は元の回答を残す。失った変更応答は同じ要求で再取得する。 */
	queue_request(IpmEa01Submit, 11, submit, size);
	queue_change(12, 3, 16);
	queued_reply(11, value, length);
	test_effect("set", 3, 23, 0, 16, 1);
	request(IpmEa01Ack, 15, release, sizeof(release), released, sizeof(released));
	report("EA01 EFFECT: rejected change preserved pending disclosure\n");

	/* 同じ公開状態を再照会し、今度は受信前に非公開への変更を確定させる。 */
	submit[4] = release[4] = 2;
	const uint8_t changed[] = {0x83, 0, 1, 0x86, 0x82, 22, 1, 4, 2, 1, 0, 0xf6};
	queue_request(IpmEa01Submit, 16, submit, size);
	queue_change(17, 4, 15);
	queued_reply(17, changed, sizeof(changed));

	const uint8_t status[] = {0x83, 0x82, 21, 1, 2, 0xf5};
	const uint8_t empty[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 2, 2, 1, 0, 0xf6};
	const uint8_t denied[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 3, 0, 2, 1, 0xf6};
	request(IpmEa01Status, 18, status, sizeof(status), empty, sizeof(empty));
	request(IpmEa01Ack, 19, release, sizeof(release), released, sizeof(released));
	submit[4] = 3;
	request(IpmEa01Submit, 20, submit, size, denied, sizeof(denied));
	report("EA01 EFFECT: private state denied pending and new disclosure\n");

	/* 変更4の応答を確認した後、端点への同じ変更を関係の解除前後で比較する。 */
	const uint8_t applied[] = {0x82, 0x82, 22, 1, 4};
	request(IpmEa01Ack, 21, applied, sizeof(applied), released, sizeof(released));
	test_effect("tie", 6, 23, 1, 0, 0);
	test_effect("set", 7, 23, 0, 14, 1);
	test_effect("cut", 8, 23, 0, 0, 0);
	test_effect("set", 9, 23, 0, 14, 0);
	report("EA01 EFFECT: relation constrained endpoint until unlink\n");

	/* 監査関係の両端は95。設定32だけの書き換えも制約の対象になる。 */
	test_effect("aud", 10, 23, 1, 1, 1);
	test_effect("set", 11, 23, 0, 7, 0);
	test_effect("aud", 12, 23, 1, 1, 0);
	test_effect("set", 13, 23, 0, 14, 1);

	release[4] = 3;
	request(IpmEa01Ack, 56, release, sizeof(release), released, sizeof(released));
	const uint8_t unchanged[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, 4, 2, 1, 0, 7};
	submit[4] = release[4] = 4;
	request(IpmEa01Submit, 57, submit, size, unchanged, sizeof(unchanged));
	request(IpmEa01Ack, 58, release, sizeof(release), released, sizeof(released));
	stop_full_scopes(submit, size);
	report("EA01 EFFECT: independent setting and audit relation enforced both ways\n");
}
#endif

#ifdef IPM_TEST_LIFETIME
static void check_count(uint8_t serial, uint64_t sequence, uint8_t expected) {
	const uint8_t submit[] = {
		0x8a, 0x82, 21, 1, serial, 0, 0x6f, ':', ':', 'i', 'p', 'm', ':', ':',
		'O', 'p', 's', ':', ':', 'g', 'e', 't',
		1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1, 0x82, 0, 0};
	const uint8_t value[] = {0x83, 0, 1, 0x86, 0x82, 21, 1, serial, 2, 1, 0, expected};
	const uint8_t ack[] = {0x82, 0x82, 21, 1, serial};
	const uint8_t retired[] = {0x83, 0, 3, 0};
	request(IpmEa01Submit, sequence, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Ack, sequence + 1, ack, sizeof(ack), retired, sizeof(retired));
}

static void test_submit(void) {
	mark_window(PrivateWitness);
	test_effect("gen", 1, 23, 0, 7, 0);
	test_effect("use", 2, 23, 0, 0, 0);
	test_effect("cut", 3, 23, 0, 0, 0);

	/* 最後の解除に必要な書込み宣言を持たない操作は全体を拒否する。 */
	test_effect("cut", 4, 23, 0, 0, 1);
	check_count(1, 19, 1);
	test_effect("aud", 6, 23, 0, 1, 0);
	test_effect("dep", 7, 23, 0, 0, 0);
	test_effect("pin", 8, 23, 0, 0, 0);
	test_effect("zap", 9, 23, 0, 0, 0);
	test_effect("pin", 10, 23, 0, 0, 1);
	test_effect("rel", 11, 23, 0, 0, 0);
	check_count(2, 47, 1);
	test_effect("use", 13, 23, 0, 0, 1);
	test_effect("dep", 14, 23, 0, 0, 1);
	test_effect("off", 15, 23, 0, 0, 0);
	check_count(3, 63, 0);
	test_effect("gen", 17, 23, 0, 7, 1);
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 EFFECT: explicit and automatic retirement blocked new references; dependency released; reuse denied\n");
}
#else
static void test_submit(void) {
	mark_window(PrivateWitness);
#ifdef IPM_TEST_TIMED_OPERATION
	test_effect("duo", 1, 23, 0, 7, 1);
	test_effect("duo", 2, 23, 0, 7, 1);
	const uint8_t timed_stop[] = {0x81, 0x82, 23, 1};
	const uint8_t timed_closed[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, 1, 2};
	request(IpmEa01ControlStop, 9, timed_stop, sizeof(timed_stop), timed_closed, sizeof(timed_closed));
	request(IpmEa01ControlStop, 10, timed_stop, sizeof(timed_stop), timed_closed, sizeof(timed_closed));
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
#ifdef IPM_TEST_EFFECT_PENDING
	test_pending_change(submit, sizeof(submit), value, sizeof(value));
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	return;
#endif
	ChannelRequest(query, IpmEa01Submit, 11, submit, value);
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
	ChannelRequest(ack, IpmEa01Ack, 31, ack, retired);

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
	test_effect("pin", 20, 23, 1, 5, 0);
	test_effect("pop", 21, 23, 0, 5, 0);
	report("EA01 EFFECT: typed relation linked, filtered and removed\n");
	test_effect("via", 22, 23, 1, 0, 0);
	test_effect("zap", 23, 23, 0, 0, 0);

	const uint8_t stop[] = {0x81, 0x82, 23, 1};
	const uint8_t stopped[] = {0x83, 0, 2, 0x82, 0x82, 0x18, 24, 1, 2};
	ChannelRequest(effect_stop, IpmEa01ControlStop, 96, stop, stopped);

	/* 変更の停止後も独立した照会から最後に確定した値を読める。 */
	submit[4] = value[7] = ack[4] = 2;
	value[11] = 8;
	request(IpmEa01Submit, 97, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Submit, 98, submit, sizeof(submit), value, sizeof(value));
	request(IpmEa01Ack, 99, ack, sizeof(ack), retired, sizeof(retired));

	submit[4] = value[7] = 3;
	submit[sizeof(submit) - 2] = 1;
	value[11] = 0;
	request(IpmEa01Submit, 100, submit, sizeof(submit), value, sizeof(value));

	/* 照会の停止と、残っている開示記録の回収を別の要求で行う。 */
	const uint8_t close_read[] = {0x81, 0x82, 19, 1};
	const uint8_t read_stopped[] = {0x83, 0, 2, 0x82, 0x82, 20, 1, 2};
	ChannelRequest(query_stop, IpmEa01ControlStop, 101, close_read, read_stopped);
	value[11] = 0xf6;
	request(IpmEa01Submit, 102, submit, sizeof(submit), value, sizeof(value));
	ack[4] = 3;
	request(IpmEa01Ack, 103, ack, sizeof(ack), retired, sizeof(retired));
#ifdef IPM_TEST_REPLAY_CHANNEL
	report("EA channel: prior query, effect, ACK and both stops rejected\n");
#endif

	submit[2] = 22;
	submit[27] = 23;
	memcpy(submit + 19, "set", 3);
	const uint8_t hidden[] = {0x83, 1, 0, 0xf6};

	/* 連番24からは正準CBORの整数が2バイトになる。 */
	uint8_t fresh[sizeof(submit) + 1];
	memcpy(fresh, submit, 4);
	fresh[4] = 0x18;
	fresh[5] = 24;
	memcpy(fresh + 6, submit + 5, sizeof(submit) - 5);
	request(IpmEa01Submit, 104, fresh, sizeof(fresh), hidden, sizeof(hidden));
#ifdef IPM_TEST_LOGICAL_ISSUE
	test_successor(105, 2, 4, 24);
	report("EA01 EFFECT: new authorities used and stopped\n");
	test_successor(120, 3, 5, 26);
	report("EA01 EFFECT: two prior generations retained through third stop\n");
#endif
	if (!matches_window(PrivateWitness, PrivateWitness)) finish(5);
	report("EA01 EFFECT: target, authority, relation, projection, replay, constraint and stop verified\n");
}
#endif

#endif
