/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef IPM_TEST_H
#define IPM_TEST_H

#define Reset "\x1b[0m"
#define Red "\x1b[31m"
#define Green "\x1b[32m"
#define Yellow "\x1b[33m"
#define Blue "\x1b[34m"
#define Bold "\x1b[1m"

#define RunTest(fn) ipm_test_run(fn, #fn)

typedef void (*ipm_test_fn_t)(void);

void ipm_test_fail(int line, const char *file, const char *condition);
void ipm_test_run(ipm_test_fn_t fn, const char *name);
int ipm_test_end(void);

#define Assert(condition)                                              \
	do {                                                           \
		if (!(condition))                                      \
			ipm_test_fail(__LINE__, __FILE__, #condition); \
	} while (0)

#endif // IPM_TEST_H
