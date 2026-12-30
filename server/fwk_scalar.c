/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private scalar and identity helpers. */

#include "fwk_scalar.h"

#include <string.h>

#define FWK_CLIENT_TIMEOUT_LIMIT UINT32_C(65536)
#define FWK_CONFIG_TIMEOUT_LIMIT INT64_C(8388608)
#define FWK_STANZA_TIMEOUT_DEFAULT UINT32_C(30)
#define FWK_MAX_TIMEOUT_DEFAULT UINT32_C(300)

bool
fwk_uuid_valid(fwk_uuid value)
{
    size_t i;

    for (i = 0; i < sizeof(value.bytes); ++i) {
        if (value.bytes[i] != 0)
            return true;
    }
    return false;
}

bool
fwk_uuid_equal(fwk_uuid a, fwk_uuid b)
{
    return fwk_uuid_valid(a) && fwk_uuid_valid(b) &&
        memcmp(a.bytes, b.bytes, sizeof(a.bytes)) == 0;
}

bool
fwk_id_valid(fwk_id value)
{
    return value.serial != 0 && fwk_uuid_valid(value.incarnation);
}

bool
fwk_id_equal(fwk_id a, fwk_id b)
{
    return fwk_id_valid(a) && fwk_id_valid(b) &&
        a.serial == b.serial && fwk_uuid_equal(a.incarnation, b.incarnation);
}

bool
fwk_sequence_next(uint64_t last, uint64_t *out)
{
    if (out == NULL)
        return false;
    *out = 0;
    if (last == UINT64_MAX)
        return false;
    *out = last + UINT64_C(1);
    return true;
}

bool
fwk_client_timeout_checked(int decoded, uint32_t *out)
{
    if (out == NULL)
        return false;
    *out = 0;
    if (decoded < 0 || (uintmax_t)decoded > FWK_CLIENT_TIMEOUT_LIMIT)
        return false;
    *out = (uint32_t)decoded;
    return true;
}

bool
fwk_timeout_normalize(int64_t stanza, int64_t maximum, uint32_t client,
        fwk_timeout_result *out)
{
    if (out == NULL)
        return false;
    *out = (fwk_timeout_result){0};
    if (stanza < 0 || stanza > FWK_CONFIG_TIMEOUT_LIMIT ||
            maximum < 0 || maximum > FWK_CONFIG_TIMEOUT_LIMIT ||
            client > FWK_CLIENT_TIMEOUT_LIMIT)
        return false;

    out->normalized_stanza = stanza == 0 ? FWK_STANZA_TIMEOUT_DEFAULT :
        (uint32_t)stanza;
    out->normalized_max = maximum == 0 ? FWK_MAX_TIMEOUT_DEFAULT :
        (uint32_t)maximum;
    out->source = client == 0 ? FWK_TIMEOUT_SOURCE_STANZA :
        FWK_TIMEOUT_SOURCE_CLIENT;
    out->selected = client == 0 ? out->normalized_stanza : client;
    out->capped = out->selected > out->normalized_max;
    out->effective = out->capped ? out->normalized_max : out->selected;
    out->valid = true;
    return true;
}

bool
fwk_fd_value_valid(int fd)
{
    return fd >= 0;
}
