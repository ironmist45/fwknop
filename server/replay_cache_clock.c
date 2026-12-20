// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache_clock.h"
#include <time.h>
#include <string.h>
#ifdef __linux__
#include <sys/timex.h>
#endif

#define US INT64_C(1000000)

static int64_t
usec(clockid_t id)
{
    struct timespec ts;
    if(clock_gettime(id, &ts) || ts.tv_sec < 0 ||
            ts.tv_sec >= INT64_MAX / US || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L)
        return -1;
    return ts.tv_sec * US + ts.tv_nsec / 1000;
}

static bool
sync_state(bool *bounded)
{
#ifdef __linux__
    struct timex tx = {0};
    if(adjtimex(&tx) != TIME_OK || (tx.status & (STA_UNSYNC | STA_CLOCKERR)) ||
            tx.maxerror < 0)
        return false;
    *bounded = tx.maxerror <= DC_CLOCK_MAXERROR_US;
    return true;
#else
    *bounded = false;
    return false;
#endif
}

static bool
aligned(int64_t elapsed, int64_t advance)
{
    return elapsed >= 0 && advance >= 0 &&
        (elapsed > advance ? elapsed - advance : advance - elapsed)
        <= DC_CLOCK_MAX_DRIFT_SEC * US;
}

/* Authorization needs usable wall time. Collection additionally requires
 * bounded uncertainty and an uninterrupted observation period. Packet
 * samples never postpone the idle timer. */
bool
dc_sample(struct dc_clock *c, struct dc_observation *o, bool timer)
{
    int64_t before = usec(CLOCK_MONOTONIC);
    int64_t w = usec(CLOCK_REALTIME);
    bool bounded = false;
    bool sync = sync_state(&bounded);
    int64_t m = usec(CLOCK_MONOTONIC);

    memset(o, 0, sizeof(*o));
    if(timer && m >= 0)
        c->checked = m;
    if(!sync || w < 0 || before < 0 || m < before || m-before > US/10 ||
            (c->tracking && (!aligned(m-c->last, w-c->recent) ||
                             !aligned(m-c->start, w-c->wall))))
    {
        c->tracking = c->ready = false;
        return false;
    }
    o->wall = w / US;
    o->mono = m / US;
    if(!bounded)
    {
        c->tracking = c->ready = false;
        return true;
    }
    if(!c->tracking || m-c->last > (DC_CLOCK_SAMPLE_SEC+5)*US)
    {
        c->start = m;
        c->wall = w;
        c->tracking = true;
    }
    c->last = m;
    c->recent = w;
    c->ready = m-c->start >= DC_CLOCK_STABLE_SEC*US;
    o->previous_wall = c->wall / US;
    o->previous_mono = c->start / US;
    o->same_epoch = o->synchronized = c->ready;
    return true;
}

bool
dc_due(struct dc_clock *c, int64_t interval, struct dc_observation *o)
{
    int64_t m = usec(CLOCK_MONOTONIC);
    int64_t poll = interval < DC_CLOCK_SAMPLE_SEC ? interval : DC_CLOCK_SAMPLE_SEC;
    if(m < 0 || m < c->checked)
    {
        memset(c, 0, sizeof(*c));
        return false;
    }
    if((c->checked && m-c->checked < poll*US) ||
            !dc_sample(c, o, true) || !c->ready ||
            (c->ran && c->last-c->attempted < interval*US))
        return false;
    c->ran = true;
    c->attempted = c->last;
    return true;
}
