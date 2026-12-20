// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef REPLAY_CACHE_V2_H
#define REPLAY_CACHE_V2_H
#include "replay_cache_policy.h"

/* Only constant labels and physical line numbers cross the log boundary.
 * Zero means that the failure is not attributable to an input line. */
struct dc_error {
    const char *kind;
    size_t line;
};
bool dc_decode_checked(const char *, size_t, struct dc_history *, struct dc_error *);

/* Input and output buffers are distinct. Pass an empty destination to decode.
 * No file I/O. Successful decode transfers ownership of records to caller. */
bool dc_decode(const char *, size_t, struct dc_history *);
void dc_release(struct dc_history *);
size_t dc_header(char line[DC_LINE], const struct dc_history *);
size_t dc_entry(char line[DC_LINE], size_t sequence, const struct dc_record *);
#endif
