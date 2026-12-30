/* Server-private scalar fixtures. */ /* SPDX-License-Identifier: GPL-2.0-or-later */
#include "fwk_scalar.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;

#define CHECK(expr) do { \
    ++checks; \
    if (!(expr)) { \
        fprintf(stderr, "FAIL line=%d: %s\n", __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

static void
check_invalid_timeout(fwk_timeout_result value)
{
    CHECK(!value.valid && value.normalized_stanza == 0 &&
            value.normalized_max == 0 && value.selected == 0 &&
            value.effective == 0 && value.source == FWK_TIMEOUT_SOURCE_INVALID &&
            !value.capped);
}

static void
check_timeout(int64_t stanza, int64_t maximum, uint32_t client,
        uint32_t ns, uint32_t nm, uint32_t selected, uint32_t effective,
        fwk_timeout_source source, bool capped)
{
    fwk_timeout_result out = {0};

    CHECK(fwk_timeout_normalize(stanza, maximum, client, &out));
    CHECK(out.valid && out.normalized_stanza == ns && out.normalized_max == nm &&
            out.selected == selected && out.effective == effective &&
            out.source == source && out.capped == capped);
}

static void
check_bad_timeout(int64_t stanza, int64_t maximum, uint32_t client)
{
    fwk_timeout_result out = {true, 1, 2, 3, 4, FWK_TIMEOUT_SOURCE_CLIENT, true};

    CHECK(!fwk_timeout_normalize(stanza, maximum, client, &out));
    check_invalid_timeout(out);
}

static void
test_timeout(void)
{
    const int bad[] = {INT_MIN, -1, 65537, INT_MAX};
    const int good[] = {0, 1, 65536};
    size_t i;
    uint32_t out;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        out = UINT32_MAX;
        CHECK(!fwk_client_timeout_checked(bad[i], &out));
        CHECK(out == 0);
    }
    for (i = 0; i < sizeof(good) / sizeof(good[0]); ++i) {
        out = UINT32_MAX;
        CHECK(fwk_client_timeout_checked(good[i], &out));
        CHECK(out == (uint32_t)good[i]);
    }
    CHECK(!fwk_client_timeout_checked(1, NULL));
    CHECK(!fwk_timeout_normalize(1, 1, 0, NULL));
    check_timeout(0, 0, 0, 30, 300, 30, 30, FWK_TIMEOUT_SOURCE_STANZA, false);
    check_timeout(600, 300, 0, 600, 300, 600, 300, FWK_TIMEOUT_SOURCE_STANZA, true);
    check_timeout(600, 300, 100, 600, 300, 100, 100, FWK_TIMEOUT_SOURCE_CLIENT, false);
    check_timeout(30, 0, 65536, 30, 300, 65536, 300, FWK_TIMEOUT_SOURCE_CLIENT, true);
    check_timeout(300, 300, 0, 300, 300, 300, 300, FWK_TIMEOUT_SOURCE_STANZA, false);
    check_timeout(8388608, 8388608, 0, 8388608, 8388608, 8388608, 8388608,
            FWK_TIMEOUT_SOURCE_STANZA, false);
    check_timeout(1, 1, 1, 1, 1, 1, 1, FWK_TIMEOUT_SOURCE_CLIENT, false);
    check_bad_timeout(-1, 300, 1);
    check_bad_timeout(8388609, 300, 1);
    check_bad_timeout(30, -1, 1);
    check_bad_timeout(30, 8388609, 1);
    check_bad_timeout(INT64_MIN, 300, 0);
    check_bad_timeout(30, INT64_MAX, 0);
    check_bad_timeout(30, 300, 65537);
    check_bad_timeout(30, 300, UINT32_MAX);
}

static void
test_identity(void)
{
    fwk_uuid zero = {0};
    fwk_uuid base = {{1}};
    fwk_id invalid = {0};
    fwk_id a = {base, 1};
    fwk_id b = a;
    size_t i;

    CHECK(!fwk_uuid_valid(zero));
    CHECK(!fwk_uuid_equal(zero, zero));
    CHECK(!fwk_uuid_equal(base, zero));
    CHECK(!fwk_uuid_equal(zero, base));
    CHECK(!fwk_id_valid(invalid));
    CHECK(!fwk_id_equal(invalid, invalid));
    CHECK(!fwk_id_equal(a, invalid));
    CHECK(!fwk_id_equal(invalid, a));
    for (i = 0; i < sizeof(base.bytes); ++i) {
        fwk_uuid one = {0};
        fwk_uuid changed = base;

        one.bytes[i] = 1;
        changed.bytes[i] ^= 2;
        CHECK(fwk_uuid_valid(one));
        CHECK(fwk_uuid_equal(one, one));
        CHECK(!fwk_uuid_equal(base, changed));
    }
    CHECK(fwk_id_valid(a));
    CHECK(fwk_id_equal(a, b));
    b.serial = UINT64_MAX;
    CHECK(fwk_id_valid(b));
    CHECK(!fwk_id_equal(a, b));
    CHECK(fwk_id_equal(b, b));
    b = a;
    b.incarnation.bytes[15] = 1;
    CHECK(!fwk_id_equal(a, b));
    b = a;
    b.serial = 0;
    CHECK(!fwk_id_valid(b));
    b.serial = 1;
    b.incarnation = zero;
    CHECK(!fwk_id_valid(b));
}

static void
test_sequence_fd(void)
{
    uint64_t n = 0;
    fwk_fd_slot zero = {0};
    fwk_fd_slot empty = FWK_FD_SLOT_EMPTY;
    fwk_timeout_result timeout = {0};

    CHECK(fwk_sequence_next(0, &n) && n == 1);
    CHECK(fwk_sequence_next(n, &n) && n == 2);
    CHECK(fwk_sequence_next(UINT64_MAX - 1, &n) && n == UINT64_MAX);
    CHECK(!fwk_sequence_next(n, &n) && n == 0);
    CHECK(!fwk_sequence_next(0, NULL));
    CHECK(!fwk_fd_value_valid(INT_MIN));
    CHECK(!fwk_fd_value_valid(-2));
    CHECK(!fwk_fd_value_valid(-1));
    CHECK(fwk_fd_value_valid(0));
    CHECK(fwk_fd_value_valid(1));
    CHECK(fwk_fd_value_valid(2));
    CHECK(fwk_fd_value_valid(INT_MAX));
    CHECK(zero.fd == 0 && !zero.owned);
    CHECK(empty.fd == -1 && !empty.owned);
    check_invalid_timeout(timeout);
}

int
main(int argc, char **argv)
{
    bool negative = argc == 2 && strcmp(argv[1], "--negative-control") == 0;

    if (argc != 1 && !negative) {
        fprintf(stderr, "Usage: %s [--negative-control]\n", argv[0]);
        return 2;
    }
    test_timeout();
    test_identity();
    test_sequence_fd();
    if (negative)
        CHECK(false);
    printf("FWK_SCALAR_CHECKS=%lu\nFWK_SCALAR_RESULT=PASS\n", checks);
    return 0;
}
