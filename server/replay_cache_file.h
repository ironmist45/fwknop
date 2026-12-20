// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef REPLAY_CACHE_FILE_H
#define REPLAY_CACHE_FILE_H

#include "replay_cache_policy.h"

struct dc_store;
enum dc_status {
    DC_UNCHANGED, DC_DELAYED, DC_PUBLISHED, DC_RETRY, DC_BLOCKED
};

/* Single event-loop owner. Never create missing history or promote leftovers.
 * The view expires on the next operation. After DC_BLOCKED close and reopen
 * the authoritative path before making any further authorization decisions. */
struct dc_store *dc_open(const char *);
void dc_close(struct dc_store *);
const struct dc_history *dc_view(struct dc_store *);
enum dc_status dc_compact(struct dc_store *, const struct dc_policy *,
        const struct dc_observation *);
/* Storage only. Caller validates packet time, stamp binding and floor. */
bool dc_append(struct dc_store *, const struct dc_record *);

#endif
