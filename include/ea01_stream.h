/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_EA01_STREAM_H
#define IPM_EA01_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Bind(port, first grant GPA, version) reserves two pages until disconnect.
 * The first page is local output. The second is read-only peer output.
 * A sender must consume the previous reply before reusing a slot. */
enum {
	IpmStreamBind = 0x4541010d,
	IpmStreamVersion = 1,
	IpmStreamPage = 4096,
	IpmStreamSlots = 16,
	IpmStreamBytes = 48,
	IpmStreamBurst = 128,
	IpmStreamNotice = 16,
};

typedef struct {
	uint64_t ticket;
	uint64_t size;
	uint8_t frame[IpmStreamBytes];
} ipm_stream_slot_t;

typedef struct {
	volatile ipm_stream_slot_t *out;
	const volatile ipm_stream_slot_t *in;
} ipm_stream_t;

static inline ipm_stream_t ipm_stream_pages(uintptr_t base) {
	return (ipm_stream_t){
		.out = (volatile ipm_stream_slot_t *)base,
		.in = (const volatile ipm_stream_slot_t *)(base + IpmStreamPage)};
}

/* Send this notice on the bound mailbox after publishing the first request.
 * A fresh ticket range is required even after a timeout. */
static inline bool ipm_stream_notice(uint8_t notice[IpmStreamNotice], uint64_t first,
				     unsigned count) {
	if (!first || !count || count > IpmStreamBurst || first > UINT64_MAX - (count - 1))
		return false;

	notice[0] = 'E';
	notice[1] = 'A';
	notice[2] = 'S';
	notice[3] = '1';
	notice[4] = (uint8_t)count;
	notice[5] = notice[6] = notice[7] = 0;
	for (unsigned i = 0; i < 8; i++) notice[8 + i] = (uint8_t)(first >> (8 * i));
	return true;
}

static inline bool ipm_stream_publish(ipm_stream_t stream, uint64_t ticket,
				      const uint8_t *frame, size_t size) {
	if (!ticket || !size || size > IpmStreamBytes) return false;

	volatile ipm_stream_slot_t *slot = &stream.out[ticket % IpmStreamSlots];
	for (size_t i = 0; i < size; i++) slot->frame[i] = frame[i];
	slot->size = size;
	__atomic_store_n(&slot->ticket, ticket, __ATOMIC_RELEASE);
	return true;
}

static inline size_t ipm_stream_read(ipm_stream_t stream, uint64_t ticket,
				     uint8_t frame[IpmStreamBytes], unsigned *budget) {
	if (!ticket) return 0;
	const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
	while (__atomic_load_n(&slot->ticket, __ATOMIC_ACQUIRE) != ticket) {
		if (!*budget) return 0;
		(*budget)--;
#if defined(__x86_64__) || defined(__i386__)
		__asm__ volatile("pause");
#endif
	}

	/* Peer memory is untrusted. Only parse the bounded private copy. */
	const uint64_t size = slot->size;
	if (!size || size > IpmStreamBytes) return 0;
	for (size_t i = 0; i < size; i++) frame[i] = slot->frame[i];
	return __atomic_load_n(&slot->ticket, __ATOMIC_ACQUIRE) == ticket ? (size_t)size : 0;
}

#endif
