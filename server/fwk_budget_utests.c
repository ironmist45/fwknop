/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private numeric tests. */

#include "fwk_budget.h"
#include <CUnit/Basic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct size_case {
    size_t a, b;
    bool valid;
    size_t expected;
};

static void
check_size_cases(bool (*op)(size_t, size_t, size_t *),
        const struct size_case *cases, size_t count)
{
    size_t i;
    for (i = 0; i < count; ++i)
    {
        size_t out = SIZE_MAX;
        bool valid = op(cases[i].a, cases[i].b, &out);
        CU_ASSERT(valid == cases[i].valid);
        CU_ASSERT(out == cases[i].expected);
    }
}

static void
test_add(void)
{
    static const struct size_case cases[] = {
        {0, 0, true, 0}, {0, SIZE_MAX, true, SIZE_MAX},
        {SIZE_MAX, 0, true, SIZE_MAX}, {SIZE_MAX - 1, 1, true, SIZE_MAX},
        {1, SIZE_MAX - 1, true, SIZE_MAX}, {12, 30, true, 42},
        {SIZE_MAX, 1, false, 0}, {1, SIZE_MAX, false, 0},
        {SIZE_MAX, SIZE_MAX, false, 0}
    };
    check_size_cases(fwk_size_add, cases, sizeof(cases) / sizeof(cases[0]));
    CU_ASSERT(!fwk_size_add(0, 0, NULL));
    CU_ASSERT(!fwk_size_add(SIZE_MAX, 1, NULL));
}

static void
test_mul(void)
{
    static const struct size_case cases[] = {
        {0, 0, true, 0}, {0, SIZE_MAX, true, 0},
        {SIZE_MAX, 0, true, 0}, {SIZE_MAX, 1, true, SIZE_MAX},
        {1, SIZE_MAX, true, SIZE_MAX}, {6, 7, true, 42},
        {SIZE_MAX / 2, 2, true, SIZE_MAX - 1},
        {2, SIZE_MAX / 2, true, SIZE_MAX - 1},
        {SIZE_MAX / 2 + 1, 2, false, 0},
        {2, SIZE_MAX / 2 + 1, false, 0},
        {SIZE_MAX, 2, false, 0}, {SIZE_MAX, SIZE_MAX, false, 0}
    };
    check_size_cases(fwk_size_mul, cases, sizeof(cases) / sizeof(cases[0]));
    CU_ASSERT(!fwk_size_mul(0, 0, NULL));
    CU_ASSERT(!fwk_size_mul(SIZE_MAX, 2, NULL));
}

static void
test_expiration(void)
{
    static const struct {
        int64_t now;
        uint64_t timeout;
        bool valid;
        uint32_t expected;
    } cases[] = {
        {0, 1, true, 1}, {1, 41, true, 42},
        {0, UINT32_MAX, true, UINT32_MAX},
        {1, UINT32_MAX - 1, true, UINT32_MAX},
        {UINT32_MAX - 1, 1, true, UINT32_MAX},
        {UINT32_MAX - 2, 1, true, UINT32_MAX - 1},
        {-1, 1, false, 0}, {INT64_MIN, 1, false, 0},
        {0, 0, false, 0}, {1, 0, false, 0},
        {UINT32_MAX, 0, false, 0}, {UINT32_MAX, 1, false, 0},
        {UINT32_MAX - 1, 2, false, 0},
        {(int64_t)UINT32_MAX + 1, 1, false, 0},
        {INT64_MAX, 1, false, 0},
        {0, (uint64_t)UINT32_MAX + 1, false, 0},
        {0, UINT64_MAX, false, 0}, {INT64_MAX, UINT64_MAX, false, 0}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        uint32_t out = UINT32_MAX;
        bool valid = fwk_expiration(cases[i].now, cases[i].timeout, &out);
        CU_ASSERT(valid == cases[i].valid);
        CU_ASSERT(out == cases[i].expected);
    }
    CU_ASSERT(!fwk_expiration(0, 1, NULL));
    CU_ASSERT(!fwk_expiration(-1, 1, NULL));
}

static void
test_reused_output(void)
{
    size_t size = 0;
    uint32_t expiration = 0;
    CU_ASSERT(fwk_size_add(20, 22, &size));
    CU_ASSERT(size == 42);
    CU_ASSERT(!fwk_size_add(SIZE_MAX, 1, &size));
    CU_ASSERT(size == 0);
    CU_ASSERT(fwk_size_mul(6, 7, &size));
    CU_ASSERT(size == 42);
    CU_ASSERT(!fwk_size_mul(SIZE_MAX, 2, &size));
    CU_ASSERT(size == 0);
    CU_ASSERT(fwk_expiration(1, 41, &expiration));
    CU_ASSERT(expiration == 42);
    CU_ASSERT(!fwk_expiration(-1, 1, &expiration));
    CU_ASSERT(expiration == 0);
}

static void
test_intentional_failure(void)
{
    CU_FAIL("P02.2A runner negative control: intentional assertion failure");
}

int
main(int argc, char **argv)
{
    CU_pSuite suite;
    CU_ErrorCode run_rc;
    unsigned int expected_tests = 4;
    unsigned int expected_asserts = 96;
    int rc = 2;
    bool negative = argc == 2 && strcmp(argv[1], "--negative-control") == 0;

    if (argc != 1 && !negative)
    {
        fprintf(stderr, "Usage: %s [--negative-control]\n", argv[0]);
        return 2;
    }
    if (CU_initialize_registry() != CUE_SUCCESS)
        return 2;
    suite = CU_add_suite("fwk_budget", NULL, NULL);
    if (suite == NULL ||
            CU_add_test(suite, "size addition", test_add) == NULL ||
            CU_add_test(suite, "size multiplication", test_mul) == NULL ||
            CU_add_test(suite, "grant expiration", test_expiration) == NULL ||
            CU_add_test(suite, "reused output", test_reused_output) == NULL)
        goto done;
    if (negative)
    {
        if (CU_add_test(suite, "intentional failure", test_intentional_failure) == NULL)
            goto done;
        ++expected_tests;
        ++expected_asserts;
    }
    CU_basic_set_mode(CU_BRM_VERBOSE);
    run_rc = CU_basic_run_tests();
    if (run_rc == CUE_SUCCESS && CU_get_error() == CUE_SUCCESS &&
            CU_get_number_of_tests_run() == expected_tests &&
            CU_get_number_of_asserts() == expected_asserts &&
            CU_get_number_of_suites_failed() == 0)
        rc = CU_get_number_of_tests_failed() != 0 ||
                CU_get_number_of_failures() != 0 ? 1 : 0;
    printf("FWK_BUDGET_TESTS_RUN=%u\nFWK_BUDGET_ASSERTS_FAILED=%u\n"
            "FWK_BUDGET_RUNNER_EXIT=%d\n", CU_get_number_of_tests_run(),
            CU_get_number_of_failures(), rc);
done:
    CU_cleanup_registry();
    return rc;
}
