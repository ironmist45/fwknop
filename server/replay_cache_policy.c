// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache_policy.h"

bool
dc_seconds(const char *s, int64_t *out)
{
    int64_t v = 0;
    if(!s || !out || !*s || (*s == '0' && s[1]))
        return false;
    for(; *s; s++)
    {
        int d = *s - '0';
        if(d < 0 || d > 9 || v > (INT64_MAX - d) / 10)
            return false;
        v = 10 * v + d;
    }
    *out = v;
    return true;
}

static bool
valid_policy(const struct dc_policy *p, int64_t floor)
{
    /* R >= 2*A+1 without multiplying an untrusted age. */
    if(!p || floor < DC_NONE || p->age < 1 || p->age > 100000 || p->retention < 1 ||
            p->retention > 31536000 || p->interval < 1 ||
            p->interval > 86400 || p->interval > p->retention ||
            (p->file_v2 && (!p->persistent || p->age > (p->retention - 1) / 2)))
        return false;
    if(!p->expire && floor == DC_NONE)
        return true;
    return p->file_v2 && p->persistent && p->aging && !p->offline &&
        p->stable_profile;
}

bool
dc_options(const struct dc_policy *p, int64_t floor, int64_t now)
{
    return valid_policy(p, floor) && now >= 0 &&
        (floor == DC_NONE || (now > floor && now - floor > p->age));
}

/* Existing policies still enforce F after clock rollback or GC stop. */
bool
dc_admit_time(const struct dc_policy *p, int64_t floor, int64_t now,
        int64_t stamp, bool trusted)
{
    if(!valid_policy(p, floor) || now < 0 || stamp <= floor || (p->aging && !trusted))
        return false;
    return !p->aging || (now >= stamp ? now - stamp : stamp - now) <= p->age;
}

/* Equality within one message alone does not prove cross-policy stability. */
bool
dc_bind_stamp(struct dc_record *r, int64_t first, int64_t current,
        bool proven_unique)
{
    if(!r || first < 0 || first != current)
        return false;
    r->stamp = proven_unique ? first : DC_NONE;
    return true;
}

static bool
stable_clock(const struct dc_observation *o)
{
    int64_t w, m;
    if(!o->same_epoch || !o->synchronized || o->previous_wall < 0 ||
            o->previous_mono < 0 || o->wall < o->previous_wall ||
            o->mono <= o->previous_mono)
        return false;
    w = o->wall - o->previous_wall;
    m = o->mono - o->previous_mono;
    return (w >= m ? w - m : m - w) <= 5;
}

/* Borrow a fully validated snapshot. Only DC_COMPACT authorizes use of mask.
 * This is a selection, never a change to the active generation. */
enum dc_result
dc_select(const struct dc_policy *p, const struct dc_observation *o,
        const struct dc_history *h, struct dc_plan *plan,
        unsigned char *mask, size_t capacity)
{
    size_t i;
    if(!h || !o || !plan || !h->generation || h->count > DC_MAX_RECORDS ||
            h->base_l > h->count || h->base_n > h->count - h->base_l ||
            h->count > capacity || (h->count && (!h->records || !mask)) ||
            !valid_policy(p, h->floor))
        return DC_INVALID;
    plan->floor = h->floor;
    plan->removed = 0;
    if(!p->expire || !o->fully_loaded || !stable_clock(o) ||
            !dc_options(p, h->floor, o->wall))
        return DC_DEFER;
    for(i = 0; i < h->count; i++)
        if(h->records[i].created < 0 || h->records[i].stamp < DC_NONE)
            return DC_INVALID;
    for(i = 0; i < h->count; i++)
    {
        const struct dc_record *r = &h->records[i];
        mask[i] = r->stamp != DC_NONE && r->created <= o->wall &&
            o->wall - r->created >= p->retention && r->stamp < o->wall &&
            o->wall - r->stamp > p->age;
        if(mask[i])
        {
            plan->removed++;
            if(r->stamp > plan->floor)
                plan->floor = r->stamp;
        }
    }
    if(!plan->removed)
        return DC_KEEP;
    return h->generation == UINT64_MAX ? DC_INVALID : DC_COMPACT;
}
