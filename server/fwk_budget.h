/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private checked numeric primitives. */

#ifndef FWK_BUDGET_H
#define FWK_BUDGET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A non-NULL out must point to a writable object of the declared type.
 * On failure, return false and clear *out if out is non-NULL.
 * Zero is a valid size result; callers must check the return value.
 */
bool fwk_size_add(size_t a, size_t b, size_t *out);
bool fwk_size_mul(size_t a, size_t b, size_t *out);

/* Grant expiration only: now >= 0, timeout > 0, result in 1..UINT32_MAX.
 * This is not a clock reader or an expired-rule comparison helper.
 */
bool fwk_expiration(int64_t now, uint64_t timeout, uint32_t *out);

#endif /* FWK_BUDGET_H */
