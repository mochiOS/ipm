/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_PLATFORM_H
#define IPM_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

enum {
	Yield = 1,
	Send = 0x45410100,
	Receive = 0x45410101,
	WaitMailbox = 0x45410109,
	SendWait = 0x4541010a,
	DeviceInventory = 0x4541010b,
	DeviceQuarantined = 0x4541010c,
	CheckRevocation = 0x45410131,
	TrackedSend = 0x45410132,
	TakeReceipt = 0x45410133,
	CancelDelivery = 0x45410134,
	TimedSend = 0x45410140,
	CodeSubmit = 0x45410113,
	CodeFetch = 0x45410114,
	CodeDecide = 0x45410115,
	ReadCodeImage = 0x45410110,
	VerifyCodeRule = 0x4541010f,
	Control = 0x45410102,
	Measure = 0x45410108,
	Seal = 0x45410103,
	ReadView = 0x45410107,
	ReadViewPlan = 0x4541012a,
	ReleaseMapping = 0x45410141,
	ClearMapping = 0x45410142,
	TransferReady = 0x45410143,
	AllocateWindow = 0x45410144,
	DescribeProcess = 0x45410145,
	CreateProcess = 0x45410146,
	StartThread = 0x45410147,
	SuspendExecution = 0x45410148,
	TerminateProcess = 0x45410149,
	ConfirmProcessStop = 0x4541014a,
	ReserveProcessShare = 0x4541014b,
	CloseProcessShare = 0x4541014c,
	InspectProcessShare = 0x4541014d,
	PublishProcessShare = 0x4541014e,
	LogicalStop = 0x4541012b,
	CheckLogicalResume = 0x4541012c,
	SealLogicalResume = 0x4541012d,
	VerifyLogicalResume = 0x4541012f,
	LogicalPublish = 0x45410130,
	MailboxSizeShift = 48,
	MailboxPrefix = 16,
	MailboxLimit = 128,
};

enum {
	Console = 0,
	Shutdown = 2,
	Ready = 3,
	StatusExchange = 0x45410105,
	StatusPrefix = 16,
	StatusFrameLimit = 256,
};

#define ApplicationExit (UINT64_C(1) << 63)
#define MailboxPorts ((UINT64_C(1) << MailboxSizeShift) - 1)
#define InvalidArgument (UINT64_MAX - 1)

struct boot_prefix {
	uint64_t magic;
	uint32_t version, size, domain, vcpu, backend, role;
	uint64_t memory_size, module_start, module_size;
	uint64_t features, grant_start, grant_size;
};

static uint32_t backend;
static uint8_t mailbox[4096] __attribute__((section(".ea_mailbox"), used));
static uint8_t page[4096] __attribute__((section(".ea_control"), used));

/* 制御ページなどの可変長コピーは各呼出し元に複製しない。 */
__attribute__((noinline)) void *memcpy(void *dest, const void *src, size_t len) {
	uint8_t *out = dest;
	const uint8_t *in = src;
	for (size_t i = 0; i < len; i++) out[i] = in[i];
	return dest;
}

void *memmove(void *dest, const void *src, size_t len) {
	uint8_t *out = dest;
	const uint8_t *in = src;
	if (out == in || !len) return dest;

	if ((uintptr_t)out < (uintptr_t)in) {
		for (size_t i = 0; i < len; i++) out[i] = in[i];
	} else {
		for (size_t i = len; i > 0; i--) out[i - 1] = in[i - 1];
	}
	return dest;
}

void *memset(void *dest, int value, size_t len) {
	uint8_t *out = dest;
	for (size_t i = 0; i < len; i++) out[i] = (uint8_t)value;
	return dest;
}

int memcmp(const void *left, const void *right, size_t len) {
	const uint8_t *a = left;
	const uint8_t *b = right;
	for (size_t i = 0; i < len; i++) {
		if (a[i] != b[i]) return (int)a[i] - (int)b[i];
	}
	return 0;
}

static uint64_t call3(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2) {
	if (backend == 1)
		__asm__ volatile("vmcall" : "+a"(number), "+D"(arg0), "+S"(arg1)
				 : "d"(arg2) : "memory");
	else
		__asm__ volatile("vmmcall" : "+a"(number), "+D"(arg0), "+S"(arg1)
				 : "d"(arg2) : "memory");
	return number;
}

static uint64_t call(uint64_t number, uint64_t arg0, uint64_t arg1) {
	return call3(number, arg0, arg1, 0);
}

static void finish(uint64_t code) __attribute__((noreturn));

static void finish(uint64_t code) {
	call(Shutdown, code, 0);
	for (;;) __asm__ volatile("hlt");
}

#endif
