/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private clock and budget arithmetic. */

#include "fwk_clock.h"

#define FWK_NS_PER_SECOND UINT64_C(1000000000)

/* Require integer time_t representable by the standard widest integer types. */
typedef char fwk_time_t_profile_check[
    (sizeof(time_t) <= sizeof(uintmax_t) &&
     ((time_t)1 | (time_t)0) == 1) ? 1 : -1];

static bool
mono_valid(fwk_mono_sample value)
{
    return value.valid && fwk_uuid_valid(value.epoch.value);
}

static bool
budget_valid(fwk_budget value)
{
    return value.valid && fwk_uuid_valid(value.epoch.value) &&
        value.deadline_ns > value.anchor_ns;
}

bool
fwk_time_to_nonnegative_i64(time_t value, int64_t *out)
{
    uintmax_t wide;

    if (out == NULL)
        return false;
    *out = 0;
    if ((time_t)-1 < (time_t)1 && (intmax_t)value < 0)
        return false;
    wide = (uintmax_t)value;
    if (wide > (uintmax_t)INT64_MAX)
        return false;
    *out = (int64_t)wide;
    return true;
}

static bool
timespec_decode(const struct timespec *ts, int64_t *seconds)
{
    return ts != NULL && ts->tv_nsec >= 0 &&
        ts->tv_nsec < 1000000000L &&
        fwk_time_to_nonnegative_i64(ts->tv_sec, seconds);
}

bool
fwk_wall_decode(const struct timespec *ts, fwk_wall_sample *out)
{
    int64_t seconds;

    if (out == NULL)
        return false;
    *out = (fwk_wall_sample){0};
    if (!timespec_decode(ts, &seconds))
        return false;
    *out = (fwk_wall_sample){true, seconds};
    return true;
}

bool
fwk_wall_due(fwk_wall_sample now, uint32_t expiration, bool *out)
{
    if (out == NULL)
        return false;
    *out = false;
    if (!now.valid || now.seconds < 0 || expiration == 0)
        return false;
    *out = now.seconds >= (int64_t)expiration;
    return true;
}

bool
fwk_mono_decode(fwk_mono_epoch epoch, const struct timespec *ts,
                fwk_mono_sample *out)
{
    int64_t seconds;
    uint64_t sec, nsec;

    if (out == NULL)
        return false;
    *out = (fwk_mono_sample){0};
    if (!fwk_uuid_valid(epoch.value) || !timespec_decode(ts, &seconds))
        return false;
    sec = (uint64_t)seconds;
    nsec = (uint64_t)ts->tv_nsec;
    if (sec > (UINT64_MAX - nsec) / FWK_NS_PER_SECOND)
        return false;
    *out = (fwk_mono_sample){true, epoch, sec * FWK_NS_PER_SECOND + nsec};
    return true;
}

bool
fwk_mono_elapsed(fwk_mono_sample earlier, fwk_mono_sample later,
                 fwk_duration *out)
{
    if (out == NULL)
        return false;
    *out = (fwk_duration){0};
    if (!mono_valid(earlier) || !mono_valid(later) ||
            !fwk_uuid_equal(earlier.epoch.value, later.epoch.value) ||
            later.ns < earlier.ns)
        return false;
    *out = fwk_duration_known(later.ns - earlier.ns);
    return true;
}

fwk_duration
fwk_duration_known(uint64_t ns)
{
    return (fwk_duration){true, ns};
}

bool
fwk_duration_add(fwk_duration a, fwk_duration b, fwk_duration *out)
{
    if (out == NULL)
        return false;
    *out = (fwk_duration){0};
    if (!a.valid || !b.valid || b.ns > UINT64_MAX - a.ns)
        return false;
    *out = fwk_duration_known(a.ns + b.ns);
    return true;
}

bool
fwk_duration_scale(fwk_duration value, uint64_t count, fwk_duration *out)
{
    if (out == NULL)
        return false;
    *out = (fwk_duration){0};
    if (!value.valid || (count != 0 && value.ns > UINT64_MAX / count))
        return false;
    *out = fwk_duration_known(value.ns * count);
    return true;
}

bool
fwk_budget_root(fwk_mono_sample now, fwk_duration span, fwk_budget *out)
{
    if (out == NULL)
        return false;
    *out = (fwk_budget){0};
    if (!mono_valid(now) || !span.valid || span.ns == 0 ||
            span.ns > UINT64_MAX - now.ns)
        return false;
    *out = (fwk_budget){true, now.epoch, now.ns, now.ns + span.ns};
    return true;
}

bool
fwk_budget_remaining(fwk_budget budget, fwk_mono_sample now,
                     fwk_duration *out)
{
    if (out == NULL)
        return false;
    *out = (fwk_duration){0};
    if (!budget_valid(budget) || !mono_valid(now) ||
            !fwk_uuid_equal(budget.epoch.value, now.epoch.value) ||
            now.ns < budget.anchor_ns)
        return false;
    *out = fwk_duration_known(now.ns >= budget.deadline_ns ?
                              0 : budget.deadline_ns - now.ns);
    return true;
}

fwk_budget_fit_result
fwk_budget_fit(fwk_budget budget, fwk_mono_sample now, fwk_duration required)
{
    fwk_duration remaining;

    if (!required.valid || required.ns == 0 ||
            !fwk_budget_remaining(budget, now, &remaining))
        return FWK_BUDGET_INVALID;
    return required.ns > remaining.ns ? FWK_BUDGET_INSUFFICIENT :
        FWK_BUDGET_FITS;
}

bool
fwk_budget_child(fwk_budget parent, fwk_mono_sample now, fwk_duration work,
                 fwk_duration tail, fwk_budget *out)
{
    fwk_duration required;

    if (out == NULL)
        return false;
    *out = (fwk_budget){0};
    if (!work.valid || work.ns == 0 ||
            !fwk_duration_add(work, tail, &required) ||
            fwk_budget_fit(parent, now, required) != FWK_BUDGET_FITS)
        return false;
    return fwk_budget_root(now, work, out);
}
