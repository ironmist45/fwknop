/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private checked numeric primitives. */

#include "fwk_budget.h"

bool
fwk_size_add(size_t a, size_t b, size_t *out)
{
    if (out == NULL)
        return false;
    *out = 0;
    if (b > SIZE_MAX - a)
        return false;
    *out = a + b;
    return true;
}

bool
fwk_size_mul(size_t a, size_t b, size_t *out)
{
    if (out == NULL)
        return false;
    *out = 0;
    if (a != 0 && b > SIZE_MAX / a)
        return false;
    *out = a * b;
    return true;
}

bool
fwk_expiration(int64_t now, uint64_t timeout, uint32_t *out)
{
    if (out == NULL)
        return false;
    *out = 0;
    if (now < 0 || timeout == 0 || timeout > UINT32_MAX ||
            (uint64_t)now > UINT32_MAX - timeout)
        return false;
    *out = (uint32_t)((uint64_t)now + timeout);
    return true;
}
