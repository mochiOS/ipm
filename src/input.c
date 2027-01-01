/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "input.h"
#include "display.h"
#include "ea01_ref.h"
#include "ipm_endian.h"

/* 画面と入力では書き込み側が逆になる。VM の申告は判断に使わない。 */
bool ipm_input_check_plans(const uint8_t *plans, size_t length,
			   const ipm_device_lease_t *display, const ipm_device_lease_t *input,
			   size_t display_bytes) {
	return plans && length == IpmDisplayPlanBytes + IpmInputPlanBytes &&
	       ipm_display_check_plan(plans, IpmDisplayPlanBytes, display, display_bytes) &&
	       ipm_input_check_plan(plans + IpmDisplayPlanBytes, IpmInputPlanBytes, input);
}

bool ipm_input_check_plan(const uint8_t *events, size_t length, const ipm_device_lease_t *input) {
	if (!events || length != IpmInputPlanBytes || !input || input->phase != IpmDeviceIssued ||
	    input->contract.profile.id != IpmInputProfile || input->contract.profile.generation != 1 ||
	    !input->sequence || input->contract.driver.id == 1 || !input->contract.driver.id ||
	    !input->contract.driver.generation) return false;

	const uint32_t rw = IpmMemoryRead | IpmMemoryWrite;
	return ipm_read_le32(events) == 1 && ipm_read_le32(events + 4) == IpmMemoryRead &&
	       ipm_read_le32(events + 8) == input->contract.driver.id &&
	       ipm_read_le32(events + 12) == rw && ipm_read_le64(events + 16) == IpmInputBytes;
}

static bool assigned(const ipm_input_channel_t *channel, const ipm_device_lease_t *lease,
		     const ipm_input_mapping_t *mapping, uint64_t now) {
	if (!lease || lease->phase != IpmDeviceIssued || !lease->sequence ||
	    channel->sequence != lease->sequence || now >= lease->contract.expires)
		return false;

	const ipm_device_contract_t *device = &lease->contract;
	return device->profile.id == IpmInputProfile && device->profile.generation == 1 &&
	       valid_ref(mapping->driver) && device->driver.id == mapping->driver.id &&
	       device->driver.generation == mapping->driver.generation;
}

static bool allowed(const ipm_input_channel_t *channel, const ipm_input_mapping_t *mapping) {
	return mapping && channel->system.id == 1 && channel->system.generation == 1 &&
	       mapping->driver.id != channel->system.id &&
	       same_ref(mapping->system, channel->system) &&
	       same_ref(channel->reports.value.region.reader, channel->system) &&
	       mapping->driver_rights == (IpmMemoryRead | IpmMemoryWrite) &&
	       mapping->system_rights == IpmMemoryRead;
}

bool ipm_input_publish(ipm_input_channel_t *channel, ipm_frame_table_t *frames,
		       ipm_memory_policy_t *memory, const ipm_device_lease_t *lease,
		       const ipm_input_mapping_t *mapping, const volatile void *window,
		       size_t bytes, uint64_t now) {
	if (!channel || channel->issued || channel->reports.type != IpmMemoryRegion ||
	    !memory || memory->allocation || memory->gate_closed || memory->quarantined ||
	    bytes != IpmInputBytes || !allowed(channel, mapping) ||
	    !assigned(channel, lease, mapping, now))
		return false;

	/* 許可するのは一方向の転送だけ。入力内容の真正性は保証しない。 */
	if (!ipm_frame_share(frames, memory, &channel->reports, mapping->driver, window, bytes)) return false;

	channel->issued = true;
	return true;
}
