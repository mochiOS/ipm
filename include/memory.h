/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef IPM_MEMORY_H
#define IPM_MEMORY_H

#include "ea01_dispatch.h"

#define IpmMemoryMaxLineage 8u

enum {
	IpmMemoryRead = 1u << 0,
	IpmMemoryWrite = 1u << 1,
	IpmMemoryExecute = 1u << 2,
	IpmMemoryMap = 1u << 8,
	IpmMemoryDelegate = 1u << 9,
};

typedef enum ipm_object_type {
	IpmPrincipal = 1,
	IpmAddressSpace,
	IpmMemoryRegion,
	IpmCapability,
} ipm_object_type_t;

typedef enum ipm_lifecycle {
	IpmActive = 1,
	IpmRetiring,
	IpmDestroyed,
} ipm_lifecycle_t;

typedef struct ipm_resource_ref {
	uint64_t id;
	uint64_t generation;
} ipm_resource_ref_t;

typedef struct ipm_memory_range {
	ipm_resource_ref_t resource;
	uint64_t start;
	uint64_t length;
} ipm_memory_range_t;

typedef struct ipm_memory_capability {
	ipm_ea01_ref_t holder;
	ipm_ea01_ref_t target;
	ipm_ea01_ref_t parent;
	ipm_memory_range_t range;
	uint64_t rights;

	/* Protected controls may only narrow the original grant. */
	uint64_t mask;
	bool limited;
	bool closing;
	uint64_t remaining;
} ipm_memory_capability_t;

typedef struct ipm_memory_object {
	ipm_ea01_ref_t ref;
	uint64_t version;
	ipm_object_type_t type;
	ipm_lifecycle_t state;
	union {
		struct {
			ipm_ea01_ref_t principal;
			uint64_t gpa;
			uint64_t length;
		} space;
		struct {
			ipm_memory_range_t claim;
			ipm_ea01_ref_t reader;
			bool initialized;
		} region;
		ipm_memory_capability_t capability;
	} value;
} ipm_memory_object_t;

typedef struct ipm_authority_version {
	ipm_ea01_ref_t ref;
	uint64_t version;
} ipm_authority_version_t;

typedef struct ipm_memory_mapping {
	ipm_ea01_ref_t principal;
	ipm_ea01_ref_t space;
	ipm_ea01_ref_t region;
	uint64_t gpa;
	uint64_t offset;
	uint64_t length;
	uint64_t rights;

	ipm_memory_range_t extent;
	ipm_authority_version_t lineage[IpmMemoryMaxLineage];
	size_t count;
} ipm_memory_mapping_t;

typedef struct ipm_memory_gate {
	ipm_ea01_ref_t ref;
	uint8_t kind;
} ipm_memory_gate_t;

typedef struct ipm_memory_permit {
	ipm_ea01_ref_t operation;
	uint32_t step;
	uint64_t epoch;
	ipm_ea01_ref_t reservation;
	const ipm_memory_gate_t *gates;
	size_t count;
} ipm_memory_permit_t;

/* Issue one untimed permit under a common cutoff for all registered gates. */
size_t ipm_memory_projection(const ipm_memory_mapping_t *mapping,
			     const ipm_memory_permit_t *permit, const uint8_t digest[32],
			     uint8_t *buffer, size_t capacity);
size_t ipm_memory_plan(const ipm_memory_mapping_t *mapping,
		       const ipm_memory_permit_t *permit, uint8_t *buffer, size_t capacity);

/* The protected owner serializes issue and cutoff for one boot registry.
 * Only an unambiguous pre-publication refusal may return NotIssued. */
typedef struct ipm_memory_policy {
	ipm_memory_object_t *objects;
	size_t count;
	ipm_ea01_result_t (*publish)(void *, const ipm_ea01_submit_t *,
				     const ipm_memory_mapping_t *);
	bool (*close)(void *, ipm_ea01_ref_t);
	void *context;
} ipm_memory_policy_t;

ipm_ea01_result_t ipm_memory_issue(void *context, const ipm_ea01_submit_t *submit);

/* Called only from a reserved, authenticated control path. */
bool ipm_memory_restrict(ipm_memory_policy_t *policy, ipm_ea01_ref_t target, uint64_t keep);
bool ipm_memory_revoke(void *context, ipm_ea01_ref_t target);

#endif
