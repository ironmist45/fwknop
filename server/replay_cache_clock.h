// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef REPLAY_CACHE_CLOCK_H
#define REPLAY_CACHE_CLOCK_H
#include "replay_cache_policy.h"

#define DC_CLOCK_MAXERROR_US 2500000L
#define DC_CLOCK_STABLE_SEC 300
#define DC_CLOCK_SAMPLE_SEC 60
#define DC_CLOCK_MAX_DRIFT_SEC 5

struct dc_clock {
    int64_t start, wall, last, recent, checked, attempted;
    bool tracking, ready, ran;
};

bool dc_sample(struct dc_clock *, struct dc_observation *, bool);
bool dc_due(struct dc_clock *, int64_t, struct dc_observation *);
#endif
