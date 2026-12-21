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
	IpmStreamNotify = 0x4541010e,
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
	__extension__ union {
		uint8_t frame[IpmStreamBytes];
		uint64_t words[IpmStreamBytes / 8];
		uint32_t halves[IpmStreamBytes / 4];
	};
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

/* After publishing the first request, send the notice with IpmStreamNotify
 * (bound port, first eight bytes LE, last eight bytes LE) or mailbox SEND.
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

static inline bool ipm_stream_store(ipm_stream_t stream, uint64_t ticket,
				    const uint8_t *frame, size_t size, bool repeat) {
	if (!ticket || !size || size > IpmStreamBytes) return false;

	volatile ipm_stream_slot_t *slot = &stream.out[ticket % IpmStreamSlots];
	size_t i = 0;
	if (repeat) {
		if (size < 24) return false;
		for (; i < 16; i += 8) {
			uint64_t word;
			__builtin_memcpy(&word, frame + i, 8);
			slot->words[i / 8] = word;
		}
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
		slot->words[2] = __builtin_bswap64(ticket);
#else
		slot->words[2] = ticket;
#endif
		i = 24;
	}
	for (; i + 8 <= size; i += 8) {
		uint64_t word;
		__builtin_memcpy(&word, frame + i, 8);
		slot->words[i / 8] = word;
	}
	if (i + 4 <= size) {
		uint32_t word;
		__builtin_memcpy(&word, frame + i, 4);
		slot->halves[i / 4] = word;
		i += 4;
	}
	for (; i < size; i++) slot->frame[i] = frame[i];
	slot->size = size;
	__atomic_store_n(&slot->ticket, ticket, __ATOMIC_RELEASE);
	return true;
}

static inline bool ipm_stream_publish(ipm_stream_t stream, uint64_t ticket,
				      const uint8_t *frame, size_t size) {
	return ipm_stream_store(stream, ticket, frame, size, false);
}

/* Reissue a private EA01 frame with a fresh sequence, without modifying it. */
static inline bool ipm_stream_repeat(ipm_stream_t stream, uint64_t ticket,
				     const uint8_t *frame, size_t size) {
	return ipm_stream_store(stream, ticket, frame, size, true);
}

static inline bool ipm_stream_wait(const volatile ipm_stream_slot_t *slot, uint64_t ticket,
				   unsigned *budget) {
	unsigned remaining = *budget;
#if defined(__x86_64__) || defined(__i386__)
	/* Retry once immediately, then pause between probes while the peer
	 * publishes the cache line. All probes share the caller's budget. */
	const unsigned pause_at = remaining > 1 ? remaining - 1 : 0;
#endif

	while (__atomic_load_n(&slot->ticket, __ATOMIC_ACQUIRE) != ticket) {
		if (!remaining) {
			*budget = 0;
			return false;
		}
#if defined(__x86_64__) || defined(__i386__)
		if (remaining <= pause_at) __asm__ volatile("pause");
#endif
		remaining--;
	}

	*budget = remaining;
	return true;
}

/* Only use the trusted private template on a hit. Never expose or parse the
 * peer buffer. A miss requires an independent, fully validated copy. */
static inline bool ipm_stream_expect(ipm_stream_t stream, uint64_t ticket,
				     const uint8_t *previous, size_t size, unsigned *budget) {
	if (!ticket || size < 24 || size > IpmStreamBytes) return false;
	const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
	if (!ipm_stream_wait(slot, ticket, budget) || slot->size != size) return false;

	uint64_t sequence = ticket;
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	sequence = __builtin_bswap64(sequence);
#endif
	uint64_t first, second;
	__builtin_memcpy(&first, previous, 8);
	__builtin_memcpy(&second, previous + 8, 8);
	if (slot->words[0] != first || slot->words[1] != second || slot->words[2] != sequence)
		return false;

	size_t i = 24;
	for (; i + 8 <= size; i += 8) {
		uint64_t word;
		__builtin_memcpy(&word, previous + i, 8);
		if (slot->words[i / 8] != word) return false;
	}
	if (i + 4 <= size) {
		uint32_t word;
		__builtin_memcpy(&word, previous + i, 4);
		if (slot->halves[i / 4] != word) return false;
		i += 4;
	}
	for (; i < size; i++)
		if (slot->frame[i] != previous[i]) return false;

	return __atomic_load_n(&slot->ticket, __ATOMIC_ACQUIRE) == ticket;
}

static inline size_t ipm_stream_read(ipm_stream_t stream, uint64_t ticket,
				     uint8_t frame[IpmStreamBytes], unsigned *budget) {
	if (!ticket) return 0;
	const volatile ipm_stream_slot_t *slot = &stream.in[ticket % IpmStreamSlots];
	if (!ipm_stream_wait(slot, ticket, budget)) return 0;

	/* Peer memory is untrusted. Only parse the bounded private copy. */
	const uint64_t size = slot->size;
	if (!size || size > IpmStreamBytes) return 0;
	size_t i = 0;
	for (; i + 8 <= size; i += 8) {
		const uint64_t word = slot->words[i / 8];
		__builtin_memcpy(frame + i, &word, 8);
	}
	if (i + 4 <= size) {
		const uint32_t word = slot->halves[i / 4];
		__builtin_memcpy(frame + i, &word, 4);
		i += 4;
	}
	for (; i < size; i++) frame[i] = slot->frame[i];
	return __atomic_load_n(&slot->ticket, __ATOMIC_ACQUIRE) == ticket ? (size_t)size : 0;
}

/* Compare a private copy against a previously validated EA01 frame.
 * All fields except the sequence must match byte for byte. */
static inline bool ipm_stream_matches(const uint8_t *frame, size_t size,
				      const uint8_t *previous, size_t length, uint64_t ticket) {
	if (!ticket || size != length || size < 24 || size > IpmStreamBytes) return false;

	uint64_t actual, expected;
	for (size_t offset = 0; offset < 16; offset += 8) {
		__builtin_memcpy(&actual, frame + offset, 8);
		__builtin_memcpy(&expected, previous + offset, 8);
		if (actual != expected) return false;
	}

	__builtin_memcpy(&actual, frame + 16, 8);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	ticket = __builtin_bswap64(ticket);
#endif
	if (actual != ticket) return false;

	size_t i = 24;
	for (; i + 8 <= size; i += 8) {
		__builtin_memcpy(&actual, frame + i, 8);
		__builtin_memcpy(&expected, previous + i, 8);
		if (actual != expected) return false;
	}
	for (; i < size; i++)
		if (frame[i] != previous[i]) return false;
	return true;
}

#endif
