/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_NETWORK_TEST_FRAME_H
#define IPM_NETWORK_TEST_FRAME_H

/* 試験専用。起動番号と通番はリトルエンディアン、ポートはネットワーク順。 */
struct network_test_frame {
	uint8_t epoch[8], serial[8];
	uint8_t family, protocol, address[4], port[2];
	uint8_t payload[3];
};

_Static_assert(sizeof(struct network_test_frame) == 27, "network test frame size");

static inline void network_test_encode(struct network_test_frame *frame, uint64_t epoch, uint64_t serial,
				       uint16_t port, const uint8_t *payload) {
	for (unsigned i = 0; i < 8; ++i) {
		frame->epoch[i] = (uint8_t)(epoch >> (8 * i));
		frame->serial[i] = (uint8_t)(serial >> (8 * i));
	}
	frame->port[0] = (uint8_t)(port >> 8);
	frame->port[1] = (uint8_t)port;
	memcpy(frame->payload, payload, sizeof(frame->payload));
}

#endif
