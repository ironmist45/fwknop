/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#ifdef CONTROL_ASAN
/* Keep the allocation outside main's stack frame for LSan reachability. */
static __attribute__((noinline)) int exercise(int release)
{
    volatile unsigned char *p = malloc(32);
    if (!p)
        return 65;
    p[0] = 1;
    if (release)
        free((void *)p);
    return 0;
}
#endif

int main(int argc, char **argv)
{
    if (argc != 2)
        return 64;
    if (!strcmp(argv[1], "clean"))
        return 0;
#ifdef CONTROL_ASAN
    if (!strcmp(argv[1], "overflow")) {
        volatile size_t index = 8;
        volatile unsigned char *p = malloc(8);
        if (!p)
            return 65;
        p[index] = 1;
        free((void *)p);
        return 0;
    }
    if (!strcmp(argv[1], "free"))
        return exercise(1);
    if (!strcmp(argv[1], "leak"))
        return exercise(0);
#else
    if (!strcmp(argv[1], "overflow")) {
        volatile int a = INT_MAX;
        volatile int b = 1;
        volatile int result = a + b;
        (void)result;
        return 0;
    }
#endif
    return 64;
}
