// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef REPLAY_CACHE_POLICY_H
#define REPLAY_CACHE_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DC_NONE INT64_C(-1)
#define DC_MAX_RECORDS 500000u
#define DC_MAX_BYTES (64u * 1024u * 1024u)
#define DC_LINE 256u

struct dc_record {
    char digest[44];
    uint32_t src, dst; /* network byte order */
    uint16_t sport, dport;
    uint8_t proto;
    int64_t created, stamp; /* DC_NONE stamp pins an L record */
};

struct dc_history {
    uint64_t generation;
    int64_t floor;
    size_t base_l, base_n, count;
    struct dc_record *records;
    char profile[65]; /* Empty only for unbound codec fixtures. */
};

struct dc_policy {
    int64_t age, retention, interval;
    bool file_v2, persistent, aging, expire, offline, stable_profile;
};

struct dc_observation {
    int64_t wall, previous_wall, mono, previous_mono;
    bool same_epoch, synchronized, fully_loaded;
};

enum dc_result { DC_INVALID, DC_DEFER, DC_KEEP, DC_COMPACT };
struct dc_plan {
    int64_t floor;
    size_t removed;
};

bool dc_seconds(const char *, int64_t *);
bool dc_options(const struct dc_policy *, int64_t floor, int64_t now);
bool dc_admit_time(const struct dc_policy *, int64_t floor, int64_t now,
        int64_t stamp, bool trusted);
bool dc_bind_stamp(struct dc_record *, int64_t first, int64_t current,
        bool proven_unique);
enum dc_result dc_select(const struct dc_policy *, const struct dc_observation *,
        const struct dc_history *, struct dc_plan *, unsigned char *mask,
        size_t capacity);
#endif
