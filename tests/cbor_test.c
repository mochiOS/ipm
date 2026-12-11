/*
 * Copyright (C) 2026 tas0dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "cbor.h"
#include "framework/test.h"

static void test_status_payload(void) {
	const uint8_t buf[] = {0x82, 0x82, 0x01, 0x01, 0xf6};

	ipm_cbor_reader_t reader = {
		.buf = buf, .len = sizeof(buf), .offset = 0};

	uint64_t count = 0;
	uint64_t id = 0;
	uint64_t generation = 0;

	Assert(ipm_cbor_read_array(&reader, &count) == IpmCborOk);
	Assert(count == 2);

	Assert(ipm_cbor_read_array(&reader, &count) == IpmCborOk);
	Assert(count == 2);

	Assert(ipm_cbor_read_uint(&reader, &id) == IpmCborOk);
	Assert(id == 1);

	Assert(ipm_cbor_read_uint(&reader, &generation) == IpmCborOk);
	Assert(generation == 1);

	Assert(ipm_cbor_read_null(&reader) == IpmCborOk);
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
}

static void test_invalid_uint(void) {
	const struct {
		uint8_t buf[3];
		size_t len;
		ipm_cbor_error_t expected;
	} cases[] = {
		{{0x18},	     1, IpmCborInvalidLen  },
		{{0x18, 0x17},	     2, IpmCborInvalidByte },
		{{0x19, 0x00, 0xff}, 3, IpmCborInvalidByte },
		{{0x1c},	     1, IpmCborInvalidByte },
		{{0x1f},	     1, IpmCborInvalidByte },
		{{0x82},	     1, IpmCborInvalidTypes}
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_cbor_reader_t reader = {
			.buf = cases[i].buf, .len = cases[i].len, .offset = 0};

		uint64_t value = 123;

		Assert(ipm_cbor_read_uint(&reader, &value) ==
		       cases[i].expected);

		Assert(reader.offset == 0);
		Assert(value == 123);
	}
}

static void test_read_bool(void) {
	const uint8_t buf[] = {0xf4, 0xf5};

	ipm_cbor_reader_t reader = {
		.buf = buf, .len = sizeof(buf), .offset = 0};

	int value = -1;

	Assert(ipm_cbor_read_bool(&reader, &value) == IpmCborOk);
	Assert(value == 0);
	Assert(reader.offset == 1);

	Assert(ipm_cbor_read_bool(&reader, &value) == IpmCborOk);
	Assert(value == 1);
	Assert(reader.offset == 2);

	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
}

static void test_invalid_bool(void) {
	const struct {
		uint8_t buf[2];
		size_t len;
		ipm_cbor_error_t expected;
	} cases[] = {
		{{0x00},       0, IpmCborInvalidLen  },
		{{0x01},       1, IpmCborInvalidTypes},
		{{0x82},       1, IpmCborInvalidTypes},
		{{0xf6},       1, IpmCborInvalidByte },
		{{0xf7},       1, IpmCborInvalidByte },
		{{0xf8, 0x14}, 2, IpmCborInvalidByte },
		{{0xff},       1, IpmCborInvalidByte }
	       };

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_cbor_reader_t reader = {
			.buf = cases[i].buf, .len = cases[i].len, .offset = 0};

		int value = 42;

		Assert(ipm_cbor_read_bool(&reader, &value) ==
		       cases[i].expected);

		Assert(reader.offset == 0);
		Assert(reader.buf == cases[i].buf);
		Assert(reader.len == cases[i].len);
		Assert(value == 42);
	}
}

static void test_read_int(void) {
	const struct {
		uint8_t buf[9];
		size_t len;
		int64_t expected;
	} cases[] = {
		{{0x00},						 1, 0	     },
		{{0x04},						 1, 4	     },
		{{0x17},						 1, 23	     },
		{{0x18, 0x18},						 2, 24	     },

		{{0x19, 0x01, 0x00},					 3, 256	     },
		{{0x1a, 0x00, 0x01, 0x00, 0x00},			 5, 65536    },

		{{0x20},						 1, -1	     },
		{{0x24},						 1, -5	     },
		{{0x37},						 1, -24	     },
		{{0x38, 0x18},						 2, -25	     },

		{{0x39, 0x01, 0x00},					 3, -257     },
		{{0x3a, 0x00, 0x01, 0x00, 0x00},			 5, -65537   },

		{{0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		 9,							 INT64_MAX},
		{{0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		 9,							 INT64_MIN}
	   };

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_cbor_reader_t reader = {
			.buf = cases[i].buf, .len = cases[i].len, .offset = 0};

		int64_t value = 0;

		Assert(ipm_cbor_read_int(&reader, &value) == IpmCborOk);
		Assert(value == cases[i].expected);
		Assert(reader.offset == cases[i].len);
		Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	}
}

static void test_invalid_int(void) {
	const struct {
		uint8_t buf[9];
		size_t len;
		ipm_cbor_error_t expected;
	} cases[] = {
		{{0x00},						 0, IpmCborInvalidLen  },
		{{0x18},						 1, IpmCborInvalidLen  },
		{{0x38},						 1, IpmCborInvalidLen  },
		{{0x18, 0x17},						 2, IpmCborInvalidByte },
		{{0x38, 0x17},						 2, IpmCborInvalidByte },
		{{0x39, 0x00, 0xff},					 3, IpmCborInvalidByte },
		{{0x3c},						 1, IpmCborInvalidByte },
		{{0x3f},						 1, IpmCborInvalidByte },
		{{0xf4},						 1, IpmCborInvalidTypes},
		{{0x82},						 1, IpmCborInvalidTypes},

		{{0x1b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		 9,							 IpmCborInvalidTypes},
		{{0x3b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		 9,							 IpmCborInvalidTypes}
	     };

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_cbor_reader_t reader = {
			.buf = cases[i].buf, .len = cases[i].len, .offset = 0};

		int64_t value = 42;

		Assert(ipm_cbor_read_int(&reader, &value) == cases[i].expected);

		Assert(reader.offset == 0);
		Assert(reader.buf == cases[i].buf);
		Assert(reader.len == cases[i].len);
		Assert(value == 42);
	}
}

static void test_scalar_null_arguments(void) {
	const uint8_t buf[] = {0xf4};

	ipm_cbor_reader_t reader = {
		.buf = buf, .len = sizeof(buf), .offset = 0};

	ipm_cbor_reader_t invalid_reader = {.buf = NULL, .len = 0, .offset = 0};

	int boolean = 42;
	int64_t integer = 42;

	Assert(ipm_cbor_read_bool(NULL, &boolean) == IpmCborInvalidArgs);

	Assert(ipm_cbor_read_bool(&reader, NULL) == IpmCborInvalidArgs);

	Assert(ipm_cbor_read_bool(&invalid_reader, &boolean) ==
	       IpmCborInvalidArgs);

	Assert(ipm_cbor_read_int(NULL, &integer) == IpmCborInvalidArgs);

	Assert(ipm_cbor_read_int(&reader, NULL) == IpmCborInvalidArgs);

	Assert(ipm_cbor_read_int(&invalid_reader, &integer) ==
	       IpmCborInvalidArgs);

	Assert(boolean == 42);
	Assert(integer == 42);
	Assert(reader.offset == 0);
	Assert(invalid_reader.offset == 0);
}

static void test_read_strings(void) {
	const uint8_t buf[] = {0x42, 0xff, 0x00,
			       0x66, 0xc2, 0xa2, 0xf4, 0x8f, 0xbf, 0xbf};
	ipm_cbor_reader_t reader = {.buf = buf, .len = sizeof(buf)};
	ipm_cbor_span_t value = {0};
	Assert(ipm_cbor_read_bytes(&reader, &value) == IpmCborOk);
	Assert(value.data == buf + 1 && value.len == 2);
	Assert(ipm_cbor_read_text(&reader, &value) == IpmCborOk);
	Assert(value.data == buf + 4 && value.len == 6);
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
}

static void test_invalid_strings(void) {
	const struct {
		uint8_t buf[5];
		size_t len;
		ipm_cbor_error_t expected;
	} cases[] = {
		{{0x62, 0xc0, 0xaf}, 3, IpmCborInvalidByte},
		{{0x63, 0xed, 0xa0, 0x80}, 4, IpmCborInvalidByte},
		{{0x64, 0xf4, 0x90, 0x80, 0x80}, 5, IpmCborInvalidByte},
		{{0x61, 0xc2}, 2, IpmCborInvalidByte},
		{{0x62, 0xc2}, 2, IpmCborInvalidLen},
		{{0x78, 0x01, 'x'}, 3, IpmCborInvalidByte},
		{{0x7f}, 1, IpmCborInvalidByte},
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ipm_cbor_reader_t reader = {.buf = cases[i].buf, .len = cases[i].len};
		ipm_cbor_span_t value = {NULL, 17};
		Assert(ipm_cbor_read_text(&reader, &value) == cases[i].expected);
		Assert(reader.offset == 0 && value.data == NULL && value.len == 17);
	}
}

static void test_skip_value(void) {
	const uint8_t buf[] = {0x82, 0x81, 0x21, 0xf5, 0x04};
	ipm_cbor_reader_t reader = {.buf = buf, .len = sizeof(buf)};
	Assert(ipm_cbor_skip_value(&reader) == IpmCborOk);
	Assert(reader.offset == 4);
	Assert(ipm_cbor_finish(&reader) == IpmCborInvalidLen);

	uint8_t nested[34];
	for (size_t i = 0; i < 33; i++) nested[i] = 0x81;
	nested[33] = 0xf6;
	reader = (ipm_cbor_reader_t){.buf = nested + 1, .len = 33};
	Assert(ipm_cbor_skip_value(&reader) == IpmCborOk);
	Assert(ipm_cbor_finish(&reader) == IpmCborOk);
	reader = (ipm_cbor_reader_t){.buf = nested, .len = sizeof(nested)};
	Assert(ipm_cbor_skip_value(&reader) == IpmCborInvalidLen);
	Assert(reader.offset == 0);

	const uint8_t rejected[] = {0xa0, 0xc0, 0xf9, 0x9f, 0x82};
	for (size_t i = 0; i < sizeof(rejected); i++) {
		reader = (ipm_cbor_reader_t){.buf = rejected + i, .len = 1};
		Assert(ipm_cbor_skip_value(&reader) != IpmCborOk);
		Assert(reader.offset == 0);
	}
}

int main(void) {
	RunTest(test_status_payload);
	RunTest(test_invalid_uint);
	RunTest(test_invalid_bool);
	RunTest(test_invalid_int);
	RunTest(test_read_bool);
	RunTest(test_read_int);
	RunTest(test_scalar_null_arguments);
	RunTest(test_read_strings);
	RunTest(test_invalid_strings);
	RunTest(test_skip_value);

	return ipm_test_end();
}
