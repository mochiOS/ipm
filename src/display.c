/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "display.h"
#include "ea01_ref.h"
#include "ipm_endian.h"

/* 表示単体でも入力併用でも、System だけに画素の書き込みを許す。 */
bool ipm_display_check_plan(const uint8_t *plan, size_t length,
			    const ipm_device_lease_t *display, size_t bytes) {
	if (!plan || length != IpmDisplayPlanBytes || !display || !bytes ||
	    display->phase != IpmDeviceIssued || display->contract.profile.id != IpmDisplayProfile)
		return false;

	return ipm_read_le32(plan) == 1 && ipm_read_le32(plan + 4) == (IpmMemoryRead | IpmMemoryWrite) &&
	       ipm_read_le32(plan + 8) == display->contract.driver.id &&
	       ipm_read_le32(plan + 12) == IpmMemoryRead && ipm_read_le64(plan + 16) == bytes;
}

static bool fits(const ipm_display_surface_t *surface, size_t bytes) {
	/* stride は画素単位。最後のページの余白も初期化と排他検査の対象にする。 */
	if (!surface->width || !surface->height || surface->width > surface->stride)
		return false;

	const uint64_t pixels = (uint64_t)surface->stride * surface->height;
	if (pixels > (SIZE_MAX - 4095) / 4) return false;

	return ((pixels * 4 + 4095) & ~UINT64_C(4095)) == bytes;
}

static bool assigned(const ipm_display_surface_t *surface, const ipm_device_lease_t *lease,
		     uint64_t now) {
	if (!lease || lease->phase != IpmDeviceIssued || !lease->sequence ||
	    surface->sequence != lease->sequence || now >= lease->contract.expires)
		return false;

	const ipm_device_contract_t *device = &lease->contract;
	const ipm_ea01_ref_t reader = surface->pixels.value.region.reader;
	return device->profile.id == IpmDisplayProfile && device->profile.generation == 1 &&
	       device->driver.id == reader.id && device->driver.generation == reader.generation &&
	       surface->producer.id == 1 && surface->producer.generation == 1 && surface->producer.id != reader.id;
}

static bool allowed(const ipm_display_surface_t *surface, const ipm_display_mapping_t *mapping) {
	return mapping && same_ref(surface->producer, mapping->producer) &&
	       same_ref(surface->pixels.value.region.reader, mapping->reader) &&
	       mapping->writer_rights == (IpmMemoryRead | IpmMemoryWrite) &&
	       mapping->reader_rights == IpmMemoryRead;
}

bool ipm_display_publish(ipm_display_surface_t *surface, ipm_frame_table_t *frames,
			 ipm_memory_policy_t *memory, const ipm_device_lease_t *lease,
			 const ipm_display_mapping_t *mapping, const volatile void *window,
			 size_t bytes, uint64_t now) {
	if (!surface || surface->issued || surface->pixels.type != IpmMemoryRegion ||
	    !memory || memory->gate_closed || memory->quarantined ||
	    !allowed(surface, mapping) || !fits(surface, bytes) || !assigned(surface, lease, now))
		return false;

	/* 同じ物理ページの実行・DMA・別用途の予約と競合した場合は公開しない。 */
	if (!ipm_frame_share(frames, memory, &surface->pixels, surface->producer, window, bytes)) return false;

	surface->issued = true;
	return true;
}
