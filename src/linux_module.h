/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef IPM_LINUX_MODULE_H
#define IPM_LINUX_MODULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { IpmLinuxModuleLimit = 32 };

typedef struct {
	uint8_t file[32], relocated[32];
	uint32_t pages, dependencies;
	uint64_t guest_start;
} ipm_linux_image_t;

typedef struct {
	uint64_t epoch, generation;
	uint32_t owner, slot;
} ipm_linux_ticket_t;

typedef struct {
	uint64_t epoch;
	uint32_t owner, count, pending, active, stopping;
	ipm_linux_image_t images[IpmLinuxModuleLimit];
	uint64_t generations[IpmLinuxModuleLimit];
} ipm_linux_modules_t;

/* 一覧と測定値の提供元は mBoot。VM から転送された申告値には使わない。 */
bool ipm_linux_bind(ipm_linux_modules_t *, uint64_t epoch, uint32_t owner, const uint8_t kernel[32],
		    const uint8_t *verified, size_t size);
bool ipm_linux_bind_boot(ipm_linux_modules_t *, uint64_t epoch, const uint8_t *inventory, size_t size);
bool ipm_linux_prepare(ipm_linux_modules_t *, ipm_linux_ticket_t, const ipm_linux_image_t *);
bool ipm_linux_publish(ipm_linux_modules_t *, ipm_linux_ticket_t);
bool ipm_linux_stop(ipm_linux_modules_t *, ipm_linux_ticket_t);
bool ipm_linux_retire(ipm_linux_modules_t *, ipm_linux_ticket_t, bool execution_stopped,
		      bool translations_flushed, bool memory_cleared);

#endif
