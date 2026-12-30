/* Server-private clock unit runner. */ /* SPDX-License-Identifier: GPL-2.0-or-later */
#include "fwk_clock.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
static const fwk_mono_epoch epoch_a = {{{1}}};
static const fwk_mono_epoch epoch_b = {{{2}}};

static void
check(bool result, const char *expression, int line)
{
    ++checks;
    if (!result) {
        fprintf(stderr, "FAIL line=%d: %s\n", line, expression);
        exit(1);
    }
}
#define CHECK(x) check((x), #x, __LINE__)

static fwk_mono_sample
sample(uint64_t ns)
{
    return (fwk_mono_sample){true, epoch_a, ns};
}

static bool
zero_epoch(fwk_mono_epoch epoch)
{
    const fwk_uuid zero = {{0}};
    return memcmp(epoch.value.bytes, zero.bytes, sizeof(zero.bytes)) == 0;
}

static bool
invalid_duration(fwk_duration value)
{
    return !value.valid && value.ns == 0;
}

static bool
invalid_budget(fwk_budget value)
{
    return !value.valid && zero_epoch(value.epoch) && value.anchor_ns == 0 &&
        value.deadline_ns == 0;
}

static bool
invalid_mono(fwk_mono_sample value)
{
    return !value.valid && zero_epoch(value.epoch) && value.ns == 0;
}

static void
wall_tests(void)
{
    const int64_t seconds[] = {0, 1, INT32_MAX, INT64_C(2147483648),
        UINT32_MAX, INT64_C(4294967296), INT64_MAX};
    const struct timespec bad[] = {{-1, 0}, {1, -1}, {1, 1000000000L}};
    const fwk_wall_sample invalid[] = {{false, 100}, {true, -1}};
    size_t i;
    int64_t out;
    fwk_wall_sample wall;
    bool due;
    uint32_t exp;

    CHECK(!fwk_time_to_nonnegative_i64(0, NULL));
    out = 42;
    CHECK(!fwk_time_to_nonnegative_i64(-1, &out) && out == 0);
    out = 42;
    CHECK(!fwk_time_to_nonnegative_i64((time_t)INT64_MIN, &out) && out == 0);
    for (i = 0; i < sizeof(seconds) / sizeof(seconds[0]); ++i) {
        struct timespec ts = {(time_t)seconds[i], 999999999L};
        CHECK(fwk_time_to_nonnegative_i64(ts.tv_sec, &out) && out == seconds[i]);
        CHECK(fwk_wall_decode(&ts, &wall) && wall.valid && wall.seconds == seconds[i]);
    }
    CHECK(fwk_wall_decode(&(struct timespec){0, 0}, &wall) && wall.valid && wall.seconds == 0);
    CHECK(!fwk_wall_decode(&(struct timespec){0, 0}, NULL));
    wall = (fwk_wall_sample){true, 42};
    CHECK(!fwk_wall_decode(NULL, &wall) && !wall.valid && wall.seconds == 0);
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        wall = (fwk_wall_sample){true, 42};
        CHECK(!fwk_wall_decode(&bad[i], &wall) && !wall.valid && wall.seconds == 0);
    }
    CHECK(!fwk_wall_due((fwk_wall_sample){true, 100}, 100, NULL));
    CHECK(fwk_wall_due((fwk_wall_sample){true, 99}, 100, &due) && !due);
    CHECK(fwk_wall_due((fwk_wall_sample){true, 100}, 100, &due) && due);
    CHECK(fwk_wall_due((fwk_wall_sample){true, 101}, 100, &due) && due);
    CHECK(fwk_wall_due((fwk_wall_sample){true, 0}, 1, &due) && !due);
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        due = true;
        CHECK(!fwk_wall_due(invalid[i], 100, &due) && !due);
    }
    due = true;
    CHECK(!fwk_wall_due((fwk_wall_sample){true, 100}, 0, &due) && !due);
    CHECK(fwk_wall_due((fwk_wall_sample){true, INT64_C(4294967296)}, UINT32_MAX, &due) && due);
    CHECK(fwk_wall_due((fwk_wall_sample){true, INT64_MAX}, UINT32_MAX, &due) && due);
    exp = 42;
    CHECK(!fwk_expiration(INT64_C(4294967296), 1, &exp) && exp == 0);
}

static void
mono_tests(void)
{
    const struct timespec bad[] = {{-1, 0}, {1, -1}, {1, 1000000000L},
        {INT64_C(18446744073), 709551616L}, {INT64_C(18446744074), 0}};
    const fwk_mono_sample invalid[] = {{false, {{{1}}}, 5}, {true, {{{0}}}, 5},
        {true, {{{2}}}, 5}};
    fwk_mono_sample mono;
    fwk_duration elapsed;
    size_t i;

    CHECK(!fwk_mono_decode(epoch_a, &(struct timespec){0, 0}, NULL));
    mono = sample(42);
    CHECK(!fwk_mono_decode(epoch_a, NULL, &mono) && invalid_mono(mono));
    mono = sample(42);
    CHECK(!fwk_mono_decode((fwk_mono_epoch){0}, &(struct timespec){0, 0}, &mono) && invalid_mono(mono));
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        mono = sample(42);
        CHECK(!fwk_mono_decode(epoch_a, &bad[i], &mono) && invalid_mono(mono));
    }
    CHECK(fwk_mono_decode(epoch_a, &(struct timespec){0, 0}, &mono) && mono.valid && mono.ns == 0 && fwk_uuid_equal(mono.epoch.value, epoch_a.value));
    CHECK(fwk_mono_decode(epoch_b, &(struct timespec){1, 999999999L}, &mono) && mono.valid && mono.ns == UINT64_C(1999999999) && fwk_uuid_equal(mono.epoch.value, epoch_b.value));
    CHECK(fwk_mono_decode(epoch_a, &(struct timespec){INT64_C(18446744073), 709551615L}, &mono) && mono.valid && mono.ns == UINT64_MAX);
    CHECK(!fwk_mono_elapsed(sample(0), sample(0), NULL));
    CHECK(fwk_mono_elapsed(sample(0), sample(0), &elapsed) && elapsed.valid && elapsed.ns == 0);
    CHECK(fwk_mono_elapsed(sample(0), sample(UINT64_MAX), &elapsed) && elapsed.valid && elapsed.ns == UINT64_MAX);
    elapsed = fwk_duration_known(42);
    CHECK(!fwk_mono_elapsed(sample(10), sample(9), &elapsed) && invalid_duration(elapsed));
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        elapsed = fwk_duration_known(42);
        CHECK(!fwk_mono_elapsed(invalid[i], sample(10), &elapsed) && invalid_duration(elapsed));
        elapsed = fwk_duration_known(42);
        CHECK(!fwk_mono_elapsed(sample(0), invalid[i], &elapsed) && invalid_duration(elapsed));
    }
}

static void
duration_tests(void)
{
    const fwk_duration zero = fwk_duration_known(0);
    const fwk_duration one = fwk_duration_known(1);
    const fwk_duration max = fwk_duration_known(UINT64_MAX);
    const fwk_duration unknown = {false, 17};
    fwk_duration out;

    CHECK(zero.valid && zero.ns == 0 && invalid_duration((fwk_duration){0}));
    CHECK(!fwk_duration_add(zero, zero, NULL));
    CHECK(fwk_duration_add(zero, zero, &out) && out.valid && out.ns == 0);
    CHECK(fwk_duration_add(max, zero, &out) && out.valid && out.ns == UINT64_MAX);
    CHECK(fwk_duration_add(zero, max, &out) && out.valid && out.ns == UINT64_MAX);
    out = max;
    CHECK(!fwk_duration_add(max, one, &out) && invalid_duration(out));
    out = max;
    CHECK(!fwk_duration_add(unknown, zero, &out) && invalid_duration(out));
    out = max;
    CHECK(!fwk_duration_add(zero, unknown, &out) && invalid_duration(out));
    CHECK(!fwk_duration_scale(zero, 0, NULL));
    CHECK(fwk_duration_scale(max, 1, &out) && out.valid && out.ns == UINT64_MAX);
    CHECK(fwk_duration_scale(max, 0, &out) && out.valid && out.ns == 0);
    CHECK(fwk_duration_scale(zero, UINT64_MAX, &out) && out.valid && out.ns == 0);
    out = max;
    CHECK(!fwk_duration_scale(max, 2, &out) && invalid_duration(out));
    out = max;
    CHECK(!fwk_duration_scale(unknown, 0, &out) && invalid_duration(out));
    out = one;
    CHECK(fwk_duration_add(out, one, &out) && out.valid && out.ns == 2);
    CHECK(fwk_duration_scale(out, 3, &out) && out.valid && out.ns == 6);
}

static void
budget_tests(void)
{
    const fwk_duration zero = fwk_duration_known(0);
    const fwk_duration one = fwk_duration_known(1);
    const fwk_duration unknown = {false, 17};
    const fwk_mono_sample wrong = {true, {{{2}}}, 10};
    const fwk_mono_sample bad_mono = {true, {{{0}}}, 10};
    const fwk_budget parent = {true, {{{1}}}, 0, 100};
    const fwk_budget bad[] = {{0}, {true, {{{0}}}, 0, 100},
        {true, {{{1}}}, 10, 10}, {true, {{{1}}}, 11, 10}};
    fwk_budget out, budget;
    fwk_duration remaining, required, envelope;
    size_t i;

    CHECK(!fwk_budget_root(sample(0), one, NULL));
    CHECK(fwk_budget_root(sample(UINT64_MAX - 1), one, &out) && out.valid && out.anchor_ns == UINT64_MAX - 1 && out.deadline_ns == UINT64_MAX && fwk_uuid_equal(out.epoch.value, epoch_a.value));
    out = parent;
    CHECK(!fwk_budget_root(sample(UINT64_MAX), one, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_root(sample(0), zero, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_root(sample(0), unknown, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_root((fwk_mono_sample){0}, one, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_root(bad_mono, one, &out) && invalid_budget(out));
    CHECK(fwk_budget_root(sample(10), fwk_duration_known(10), &budget));
    CHECK(!fwk_budget_remaining(budget, sample(10), NULL));
    for (i = 10; i <= 21; ++i) {
        CHECK(fwk_budget_remaining(budget, sample(i), &remaining) && remaining.valid && remaining.ns == (i >= 20 ? 0 : 20 - i));
    }
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        remaining = one;
        CHECK(!fwk_budget_remaining(bad[i], sample(10), &remaining) && invalid_duration(remaining));
    }
    remaining = one;
    CHECK(!fwk_budget_remaining(budget, wrong, &remaining) && invalid_duration(remaining));
    remaining = one;
    CHECK(!fwk_budget_remaining(budget, sample(9), &remaining) && invalid_duration(remaining));
    remaining = one;
    CHECK(!fwk_budget_remaining(budget, bad_mono, &remaining) && invalid_duration(remaining));
    remaining = one;
    CHECK(!fwk_budget_remaining(budget, (fwk_mono_sample){0}, &remaining) && invalid_duration(remaining));
    CHECK(fwk_budget_fit(parent, sample(70), fwk_duration_known(29)) == FWK_BUDGET_FITS);
    CHECK(fwk_budget_fit(parent, sample(70), fwk_duration_known(30)) == FWK_BUDGET_FITS);
    CHECK(fwk_budget_fit(parent, sample(70), fwk_duration_known(31)) == FWK_BUDGET_INSUFFICIENT);
    CHECK(fwk_budget_fit(parent, sample(100), one) == FWK_BUDGET_INSUFFICIENT);
    CHECK(fwk_budget_fit(parent, sample(UINT64_MAX), one) == FWK_BUDGET_INSUFFICIENT);
    CHECK(fwk_budget_fit(parent, sample(0), unknown) == FWK_BUDGET_INVALID);
    CHECK(fwk_budget_fit(parent, sample(0), zero) == FWK_BUDGET_INVALID);
    CHECK(fwk_budget_fit(parent, wrong, one) == FWK_BUDGET_INVALID);
    CHECK(fwk_budget_fit((fwk_budget){0}, sample(0), one) == FWK_BUDGET_INVALID);
    CHECK(!fwk_budget_child(parent, sample(10), one, zero, NULL));
    CHECK(fwk_budget_child(parent, sample(10), fwk_duration_known(60), fwk_duration_known(30), &out) && out.valid && out.anchor_ns == 10 && out.deadline_ns == 70 && fwk_uuid_equal(out.epoch.value, epoch_a.value));
    CHECK(parent.anchor_ns == 0 && parent.deadline_ns == 100);
    out = parent;
    CHECK(!fwk_budget_child(parent, sample(10), fwk_duration_known(61), fwk_duration_known(30), &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_child(parent, sample(10), unknown, zero, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_child(parent, sample(10), zero, one, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_child(parent, sample(10), one, unknown, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_child(parent, sample(10), fwk_duration_known(UINT64_MAX), one, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_child(parent, wrong, one, zero, &out) && invalid_budget(out));
    out = parent;
    CHECK(!fwk_budget_child(parent, sample(100), one, zero, &out) && invalid_budget(out));
    CHECK(fwk_budget_child(parent, sample(10), fwk_duration_known(90), zero, &out) && out.valid && out.anchor_ns == 10 && out.deadline_ns == 100);
    CHECK(fwk_budget_child(out, sample(20), fwk_duration_known(50), fwk_duration_known(30), &out) && out.valid && out.anchor_ns == 20 && out.deadline_ns == 70);
    CHECK(fwk_duration_add(fwk_duration_known(UINT64_C(10000000000)), fwk_duration_known(UINT64_C(2000000000)), &envelope));
    CHECK(fwk_duration_add(envelope, fwk_duration_known(UINT64_C(3000000000)), &envelope) && envelope.ns == UINT64_C(15000000000));
    CHECK(fwk_duration_scale(envelope, 3, &required) && required.valid && required.ns == UINT64_C(45000000000));
    CHECK(fwk_budget_root(sample(0), fwk_duration_known(UINT64_C(30000000000)), &budget));
    CHECK(fwk_budget_fit(budget, sample(0), required) == FWK_BUDGET_INSUFFICIENT);
    CHECK(fwk_budget_root(sample(0), required, &budget));
    CHECK(fwk_budget_fit(budget, sample(0), required) == FWK_BUDGET_FITS);
    CHECK(!fwk_duration_add(required, unknown, &remaining) && invalid_duration(remaining));
    CHECK(fwk_budget_fit(budget, sample(0), remaining) == FWK_BUDGET_INVALID);
}

int
main(int argc, char **argv)
{
    if (argc != 1 && (argc != 2 || strcmp(argv[1], "--negative-control") != 0)) {
        fprintf(stderr, "Usage: %s [--negative-control]\n", argv[0]);
        return 2;
    }
    /* Qualification fixture for signed 64-bit POSIX time_t. */
    if (CHAR_BIT != 8 || sizeof(time_t) != 8 || (time_t)-1 > (time_t)1) {
        fprintf(stderr, "Unsupported unit fixture time_t profile\n");
        return 2;
    }
    wall_tests();
    mono_tests();
    duration_tests();
    budget_tests();
    if (argc == 2)
        CHECK(false);
    printf("FWK_CLOCK_CHECKS=%u\nFWK_CLOCK_RESULT=PASS\n", checks);
    return 0;
}
