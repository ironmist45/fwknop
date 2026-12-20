// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef REPLAY_CACHE_V2_H
#define REPLAY_CACHE_V2_H
#include "replay_cache_policy.h"

/* Input and output buffers are distinct. Pass an empty destination to decode.
 * No file I/O. Successful decode transfers ownership of records to caller. */
bool dc_decode(const char *, size_t, struct dc_history *);
void dc_release(struct dc_history *);
size_t dc_header(char line[DC_LINE], const struct dc_history *);
size_t dc_entry(char line[DC_LINE], size_t sequence, const struct dc_record *);
#endif
