/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_STATIC_H
#define IPM_STATIC_H

// This header file is only use in static assert in compiling.

/// Static assert in compile
#define StaticAssert(condition, name) \
	typedef char ipm_static_assert_##name[(condition) ? 1 : -1]

#endif // IPM_STATIC_H
