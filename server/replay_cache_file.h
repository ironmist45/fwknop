// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef REPLAY_CACHE_FILE_H
#define REPLAY_CACHE_FILE_H

#include "replay_cache_policy.h"

struct dc_store;
struct dc_error;
struct dc_store *dc_open_checked(const char *, struct dc_error *);
bool dc_read_checked(int, int64_t, struct dc_history *, struct dc_error *);
enum dc_status {
    DC_UNCHANGED, DC_DELAYED, DC_PUBLISHED, DC_RETRY, DC_BLOCKED
};

/* Single event-loop owner. Never create missing history or promote leftovers.
 * The view expires on the next operation. After DC_BLOCKED close and reopen
 * the authoritative path before making any further authorization decisions. */
struct dc_store *dc_open(const char *);
int64_t dc_size(const struct dc_store *);
void dc_close(struct dc_store *);
const struct dc_history *dc_view(struct dc_store *);
enum dc_status dc_compact(struct dc_store *, const struct dc_policy *,
        const struct dc_observation *, bool (*)(void *), void *);
bool dc_export_legacy(const char *, struct dc_store *);
bool dc_export_new(const char *, const struct dc_history *);
bool dc_read_snapshot(int, int64_t, struct dc_history *);
/* Storage only. Caller validates packet time, stamp binding and floor. */
bool dc_append_checked(struct dc_store *, const struct dc_record *, struct dc_error *);
bool dc_append(struct dc_store *, const struct dc_record *);

#endif
