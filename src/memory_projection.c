/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "memory.h"
#include "ea01_ref.h"
#include "wire_write.h"

#include <string.h>

struct writer {
	uint8_t *data;
	size_t size;
	size_t capacity;
};

static bool append(struct writer *out, const uint8_t *data, size_t length) {
	if (length > out->capacity - out->size) return false;
	if (out->data) memcpy(out->data + out->size, data, length);
	out->size += length;
	return true;
}

static bool byte(struct writer *out, uint8_t value) {
	return append(out, &value, 1);
}

static bool number(struct writer *out, uint64_t value) {
	uint8_t encoded[9];
	const size_t size = ipm_write_cbor_uint(encoded, value);
	return append(out, encoded, size);
}

static bool reference(struct writer *out, ipm_ea01_ref_t ref) {
	return valid_ref(ref) && byte(out, 0x82) && number(out, ref.id) &&
	       number(out, ref.generation);
}

static bool gates(struct writer *out, const ipm_memory_permit_t *permit, bool dependencies) {
	if (!byte(out, (uint8_t)(0x80 + permit->count))) return false;
	for (size_t i = 0; i < permit->count; i++) {
		const ipm_memory_gate_t gate = permit->gates[i];
		if (!byte(out, dependencies ? 0x82 : 0x83) || !reference(out, gate.ref) ||
		    !number(out, permit->epoch) || (!dependencies && !number(out, gate.kind)))
			return false;
	}
	return true;
}

static bool envelope(struct writer *out, const ipm_memory_mapping_t *mapping) {
	const ipm_memory_range_t extent = mapping->extent;
	return byte(out, 0x87) && byte(out, 0x82) &&
	       number(out, extent.resource.id) && number(out, extent.resource.generation) &&
	       number(out, extent.start) && number(out, extent.length) &&
	       number(out, mapping->rights) && number(out, 0) &&
	       reference(out, mapping->principal) && byte(out, 0xf6);
}

static bool valid_permit(const ipm_memory_mapping_t *mapping, const ipm_memory_permit_t *permit) {
	if (mapping == NULL || permit == NULL || permit->deadline || permit->gates == NULL ||
	    permit->epoch == 0 || permit->step == 0 || mapping->count == 0 ||
	    mapping->count > IpmMemoryMaxLineage || permit->count != mapping->count + 6)
		return false;

	size_t counts[7] = {0};
	uint64_t previous = 0;
	for (size_t i = 0; i < permit->count; i++) {
		const ipm_memory_gate_t gate = permit->gates[i];
		if (!valid_ref(gate.ref) || gate.ref.id <= previous || gate.kind >= 7) return false;
		counts[gate.kind]++;
		previous = gate.ref.id;
	}
	for (size_t i = 0; i < 7; i++) {
		if (counts[i] != (i == 2 ? mapping->count : 1)) return false;
	}
	return true;
}

static bool plan_header(struct writer *out, const ipm_memory_permit_t *permit) {
	static const uint8_t contract[] = "memory.map_region.v1";
	return reference(out, permit->operation) && number(out, permit->step) &&
	       number(out, permit->epoch) && byte(out, 0x74) &&
	       append(out, contract, sizeof(contract) - 1);
}

static size_t projection(const ipm_memory_mapping_t *mapping, const ipm_memory_permit_t *permit,
			 const uint8_t *digest, struct writer out) {
	if (!valid_permit(mapping, permit)) return 0;
	if (!byte(&out, 0x83) || !gates(&out, permit, false) ||
	    !byte(&out, 0x81) || !byte(&out, 0x8e) || !plan_header(&out, permit) ||
	    !reference(&out, mapping->principal) ||
	    !reference(&out, mapping->region) || !byte(&out, 0xf6) ||
	    !byte(&out, (uint8_t)(0x80 + mapping->count)))
		return 0;

	uint64_t previous = 0;
	for (size_t i = 0; i < mapping->count; i++) {
		const ipm_authority_version_t entry = mapping->lineage[i];
		if (entry.ref.id <= previous || entry.version == 0 || !byte(&out, 0x82) ||
		    !reference(&out, entry.ref) || !number(&out, entry.version))
			return 0;
		previous = entry.ref.id;
	}

	if (!gates(&out, permit, true) || !byte(&out, 0xf6) ||
	    !byte(&out, 0x58) || !byte(&out, 32) || !append(&out, digest, 32) ||
	    !envelope(&out, mapping) || !reference(&out, permit->reservation) ||
	    !byte(&out, 0) || !byte(&out, 0x80))
		return 0;
	return out.size;
}

/* 受理前にも同じ符号化を通し、可変長の世代番号や全祖先を含めて収まるか確認する。 */
bool ipm_memory_publication_fits(const ipm_memory_mapping_t *mapping,
				 const ipm_memory_permit_t *permit, size_t candidate_size) {
	if (!candidate_size || candidate_size >= IpmMemoryPublicationCapacity) return false;
	const struct writer measure = {.capacity = IpmMemoryPublicationCapacity - candidate_size};
	return projection(mapping, permit, NULL, measure) != 0;
}

size_t ipm_memory_projection(const ipm_memory_mapping_t *mapping,
			     const ipm_memory_permit_t *permit, const uint8_t digest[32],
			     uint8_t *buffer, size_t capacity) {
	if (!buffer || !digest) return 0;
	return projection(mapping, permit, digest, (struct writer){buffer, 0, capacity});
}

size_t ipm_memory_plan(const ipm_memory_mapping_t *mapping,
		       const ipm_memory_permit_t *permit, uint8_t *buffer, size_t capacity) {
	if (buffer == NULL || !valid_permit(mapping, permit)) return 0;
	struct writer out = {buffer, 0, capacity};
	if (!byte(&out, 0x88) || !plan_header(&out, permit) ||
	    !reference(&out, mapping->region) || !byte(&out, 0x86) ||
	    !reference(&out, mapping->space) || !reference(&out, mapping->region) ||
	    !number(&out, mapping->gpa) || !number(&out, mapping->offset) ||
	    !number(&out, mapping->length) || !number(&out, mapping->rights) ||
	    !envelope(&out, mapping) || !reference(&out, permit->reservation))
		return 0;
	return out.size;
}
