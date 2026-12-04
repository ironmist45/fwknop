/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdio.h>
#include <string.h>
#include "cunit_common.h"

static const char *mode;
static c_unit_test_suite_t suite;
static void check(void)
{
    if (strcmp(mode, "zero-asserts") != 0)
        CU_ASSERT(strcmp(mode, "fail") != 0);
}
static int setup(void)
{
    unsigned int i;
    char name[32];
    ts_init(&suite, "THR control suite", NULL, NULL);
    if (strcmp(mode, "empty") == 0)
        return register_ts(&suite);
    if (strcmp(mode, "overflow") == 0) {
        for (i = 0; i < 13; ++i) {
            snprintf(name, sizeof(name), "control-%u", i);
            ts_add_utest(&suite, check, name);
        }
    } else {
        ts_add_utest(&suite, check, "control");
        if (strcmp(mode, "duplicate") == 0)
            ts_add_utest(&suite, check, "control");
    }
    return register_ts(&suite);
}
int main(int argc, char **argv)
{
    if (argc != 2)
        return 64;
    mode = argv[1];
    return thr_run_tests(setup, 1, 1);
}
