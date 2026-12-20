// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache_v2.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error "Replay tests require assertions"
#endif

static const struct dc_policy normal = {
    .age = 120, .retention = 241, .interval = 60,
    .file_v2 = true, .persistent = true, .aging = true,
    .expire = true, .stable_profile = true
};

static void
record_count(void)
{
    static char buf[DC_MAX_RECORDS + 2];
    struct dc_history h = { .generation = 1, .floor = DC_NONE };
    struct dc_history decoded = {0};
    struct dc_record r = { .stamp = DC_NONE };
    size_t len = dc_header(buf, &h);
    assert(len && !dc_decode(buf, 0, &decoded));
    assert(!dc_decode(buf, len-1, &decoded));
    assert(dc_decode(buf, len, &decoded));
    assert(!decoded.count && !decoded.records);
    dc_release(&decoded);
    memset(r.digest, 'A', 43);
    len += dc_entry(buf+len, 1, &r);
    assert(dc_decode(buf, len, &decoded));
    assert(decoded.count == 1 && decoded.records);
    dc_release(&decoded);
    memset(buf, '\n', sizeof(buf));
    assert(!dc_decode(buf, sizeof(buf), &decoded));
    assert(!decoded.count && !decoded.records);
    puts("[PASS] DC2 empty input, header only, one append and record limit");
}

static void
codec(void)
{
    const char *names[] = {
        "empty", "mixed", "duplicate", "wrong-sequence", "wrong-count",
        "conflict", "overflow", "bad-time", "bad-port", "bad-address",
        "bad-spacing", "bad-type"
    };
    size_t i, j;
    for(i = 0; i < sizeof(names)/sizeof(*names); i++)
    {
        char path[96], buf[2048], line[DC_LINE];
        struct dc_history h = {0};
        FILE *f;
        size_t len, pos;
        snprintf(path, sizeof(path), "test/cache-v2/%s.dc2", names[i]);
        f = fopen(path, "rb");
        assert(f);
        len = fread(buf, 1, sizeof(buf), f);
        assert(len && feof(f) && !ferror(f));
        assert(!fclose(f));
        struct dc_error error;
        assert(dc_decode_checked(buf, len, &h, &error) == (i < 3));
        if(i >= 3)
        {
            static const char *const classes[] = {
                "sequence", "counts", "conflict", "header", "record",
                "record", "record", "syntax", "record"
            };
            const size_t numbers[] = {2,1,3,1,2,2,2,2,2};
            assert(error.kind && !strcmp(error.kind, classes[i-3]));
            assert(error.line == numbers[i-3]);
            assert(!h.records && !h.generation);
            continue;
        }
        assert(h.generation == (i == 1 ? 7u : 1u));
        assert(h.count == (i == 1 ? 3u : i == 2 ? 2u : 0u));
        pos = dc_header(line, &h);
        assert(pos && pos <= len && !memcmp(buf, line, pos));
        for(j = 0; j < h.count; j++)
        {
            size_t bytes = dc_entry(line, j+1, h.records+j);
            assert(bytes && bytes <= len-pos && !memcmp(buf+pos, line, bytes));
            pos += bytes;
        }
        assert(pos == len);
        if(i == 1)
        {
            assert(h.floor == 100 && h.records[0].stamp == DC_NONE);
            assert(h.records[0].created == INT64_C(2147483648));
            assert(h.records[1].stamp == 879 && h.records[2].stamp == 880);
            assert(!dc_admit_time(&normal, h.floor, 101, 100, true));
        }
        dc_release(&h);
        dc_release(&h);
        assert(!dc_decode(buf, len-1, &h));
        assert(!dc_decode(buf, DC_MAX_BYTES+1, &h));
        for(j = 0; j < len; j++)
        {
            buf[j] ^= 1;
            assert(!dc_decode(buf, len, &h));
            buf[j] ^= 1;
        }
        buf[0] = 0;
        assert(!dc_decode(buf, len, &h));
    }
    puts("[PASS] DC2 golden snapshots, append, legacy duplicates and corruption");
}

static void
policy(void)
{
    struct dc_policy p = normal;
    struct dc_record r = {0};
    int64_t v;
    int i;
    assert(dc_seconds("9223372036854775807", &v) && v == INT64_MAX);
    assert(!dc_seconds("9223372036854775808", &v));
    assert(!dc_seconds("-1", &v) && !dc_seconds("01", &v));
    assert(!dc_seconds("", &v) && !dc_seconds("1 ", &v));
    assert(dc_seconds("0", &v) && !v);
    assert(!dc_bind_stamp(&r, 1, 2, true));
    assert(!dc_bind_stamp(&r, -1, -1, true));
    assert(dc_bind_stamp(&r, 1, 1, false) && r.stamp == DC_NONE);
    assert(dc_bind_stamp(&r, 1, 1, true) && r.stamp == 1);
    for(i = -121; i <= 121; i++)
        assert(dc_admit_time(&p, DC_NONE, 1000, 1000+i, true) ==
                (i >= -120 && i <= 120));
    assert(!dc_admit_time(&p, DC_NONE, 0, INT64_MAX, true));
    assert(!dc_admit_time(&p, DC_NONE, INT64_MAX, 0, true));
    assert(dc_admit_time(&p, DC_NONE, INT64_MAX, INT64_MAX-120, true));
    assert(!dc_admit_time(&p, DC_NONE, 1, 1, false));
    for(i = 239; i <= 241; i++)
    {
        p.retention = i;
        assert(dc_options(&p, DC_NONE, 0) == (i == 241));
    }
    assert(!dc_options(&p, 880, 1000) && dc_options(&p, 879, 1000));
    p.retention = 86400;
    p.interval = 3600;
    p.age = 121;
    assert(!dc_options(&p, 879, 1000));
    p.age = INT64_MAX;
    assert(!dc_options(&p, DC_NONE, 1000));
#define REJECT(field, value) do { p = normal; p.field = (value); \
    assert(!dc_options(&p, DC_NONE, 1000)); } while(0)
    REJECT(age, 0);
    REJECT(interval, 0);
    REJECT(interval, 242);
    REJECT(retention, 31536001);
    REJECT(aging, false);
    REJECT(persistent, false);
    REJECT(file_v2, false);
    REJECT(offline, true);
    REJECT(stable_profile, false);
#undef REJECT
    p = normal;
    p.expire = false;
    assert(!dc_admit_time(&p, 100, 101, 100, true));
    assert(dc_admit_time(&p, 100, 101, 101, true));
    assert(!dc_admit_time(&p, 0, 0, 0, true));
    p.aging = false;
    assert(!dc_options(&p, 100, 1000));
    puts("[PASS] Stamp binding, age, retention, disabled GC and floor");
}

static void
selection(void)
{
    struct dc_observation t = {1000, 940, 200, 140, true, true, true};
    struct dc_record rows[] = {
        {.stamp=DC_NONE}, {.stamp=879, .created=759},
        {.stamp=880}, {.stamp=1001}, {.stamp=700, .created=760},
        {.stamp=250, .created=758}, {.stamp=1, .created=1001}
    };
    struct dc_history h = {1, 300, 1, 6, 7, rows, {0}};
    struct dc_plan plan;
    unsigned char mask[7], expected[] = {0,1,0,0,0,1,0};
    size_t i, k = 0;
    struct dc_policy p = normal;
#define SELECT() dc_select(&p, &t, &h, &plan, mask, sizeof(mask))
    assert(SELECT() == DC_COMPACT);
    assert(plan.removed == 2 && plan.floor == 879);
    assert(!memcmp(mask, expected, sizeof(mask)));
    h.generation = UINT64_MAX;
    assert(SELECT() == DC_INVALID);
    h.generation = 1;
    t.same_epoch = false;
    assert(SELECT() == DC_DEFER);
    t.same_epoch = true;
    t.previous_wall = 934;
    assert(SELECT() == DC_DEFER);
    t.previous_wall = 1001;
    assert(SELECT() == DC_DEFER);
    t.previous_wall = 940;
    t.synchronized = false;
    assert(SELECT() == DC_DEFER);
    t.synchronized = true;
    t.fully_loaded = false;
    assert(SELECT() == DC_DEFER);
    t.fully_loaded = true;
    p.expire = false;
    assert(SELECT() == DC_DEFER && plan.floor == 300);
    p.expire = true;
    assert(SELECT() == DC_COMPACT);
    for(i = 0; i < h.count; i++)
        if(!mask[i])
            rows[k++] = rows[i];
    h.floor = plan.floor;
    h.count = k;
    h.base_n = k-1;
    assert(SELECT() == DC_KEEP && !plan.removed && plan.floor == 879);
    t.wall++;
    t.mono++;
    assert(SELECT() == DC_COMPACT && plan.floor == 880 && plan.removed == 2);
#undef SELECT
    puts("[PASS] Unsorted selection, clock discontinuity, no-op and monotone floor");
}

/* Small-domain oracle uses addition rather than production subtraction. */
static void
boundaries(void)
{
    struct dc_policy p = normal;
    struct dc_observation t = {10, 0, 10, 0, true, true, true};
    struct dc_record r = {0};
    struct dc_history h = {1, DC_NONE, 0, 0, 1, &r, {0}};
    struct dc_plan plan;
    unsigned char mask;
    size_t cases = 0;
    p.interval = 1;
    for(p.age = 1; p.age <= 4; p.age++)
        for(p.retention = 2*p.age+1; p.retention <= 12; p.retention++)
            for(h.floor = DC_NONE; h.floor < t.wall-p.age; h.floor++)
                for(r.created = 0; r.created <= 11; r.created++)
                    for(r.stamp = DC_NONE; r.stamp <= 11; r.stamp++)
                    {
                        bool remove = r.stamp >= 0 &&
                            r.created + p.retention <= t.wall &&
                            r.stamp + p.age < t.wall;
                        int64_t floor = remove && r.stamp > h.floor ?
                            r.stamp : h.floor;
                        enum dc_result result;
                        h.base_l = r.stamp == DC_NONE;
                        h.base_n = 1-h.base_l;
                        result = dc_select(&p, &t, &h, &plan, &mask, 1);
                        assert(result == (remove ? DC_COMPACT : DC_KEEP));
                        assert(mask == remove && plan.removed == (size_t)remove);
                        assert(plan.floor == floor);
                        if(remove)
                            assert(!dc_admit_time(&p, floor, r.stamp, r.stamp, true));
                        cases++;
                    }
    printf("[PASS] Retention oracle: %zu cases\n", cases);
}

int
main(void)
{
    record_count();
    codec();
    puts("[PASS] T17 DC2 failure classes and physical line numbers");
    policy();
    selection();
    boundaries();
    return 0;
}
