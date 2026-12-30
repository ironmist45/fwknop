/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private clock and budget value API. */

#ifndef FWK_CLOCK_H
#define FWK_CLOCK_H
#include <time.h>
#include "fwk_scalar.h"
#include "fwk_budget.h" /* Existing, qualified K13 API: do not redeclare. */

typedef struct { bool valid; int64_t seconds; } fwk_wall_sample;
typedef struct { bool valid; fwk_mono_epoch epoch; uint64_t ns; } fwk_mono_sample;
typedef struct { bool valid; uint64_t ns; } fwk_duration;
typedef struct {
    bool valid;
    fwk_mono_epoch epoch;
    uint64_t anchor_ns;
    uint64_t deadline_ns;
} fwk_budget;

typedef enum {
    FWK_BUDGET_INVALID = 0,
    FWK_BUDGET_INSUFFICIENT,
    FWK_BUDGET_FITS
} fwk_budget_fit_result;

bool fwk_time_to_nonnegative_i64(time_t value, int64_t *out);
bool fwk_wall_decode(const struct timespec *ts, fwk_wall_sample *out);
bool fwk_wall_due(fwk_wall_sample now, uint32_t expiration, bool *out);
bool fwk_mono_decode(fwk_mono_epoch epoch, const struct timespec *ts,
                     fwk_mono_sample *out);
bool fwk_mono_elapsed(fwk_mono_sample earlier, fwk_mono_sample later,
                      fwk_duration *out);

/* Explicit known zero is valid; default zero struct is unknown. */
fwk_duration fwk_duration_known(uint64_t ns);
bool fwk_duration_add(fwk_duration a, fwk_duration b, fwk_duration *out);
bool fwk_duration_scale(fwk_duration value, uint64_t count, fwk_duration *out);
bool fwk_budget_root(fwk_mono_sample now, fwk_duration span, fwk_budget *out);
bool fwk_budget_remaining(fwk_budget budget, fwk_mono_sample now,
                          fwk_duration *out);
fwk_budget_fit_result fwk_budget_fit(fwk_budget budget, fwk_mono_sample now,
                                     fwk_duration required);
bool fwk_budget_child(fwk_budget parent, fwk_mono_sample now,
                      fwk_duration work, fwk_duration tail, fwk_budget *out);
#endif
