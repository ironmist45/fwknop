// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache_v2.h"
#include "sha2.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t
seal(char *line, int n)
{
    static const char hex[] = "0123456789abcdef";
    SHA256_CTX ctx;
    uint8_t hash[SHA256_DIGEST_LEN];
    size_t i, pos;
    if(n < 1 || (size_t)n + 67 > DC_LINE)
        return 0;
    pos = (size_t)n;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, (const uint8_t *)line, pos);
    SHA256_Final(hash, &ctx);
    line[pos++] = ' ';
    for(i = 0; i < sizeof(hash); i++)
    {
        line[pos++] = hex[hash[i] >> 4];
        line[pos++] = hex[hash[i] & 15];
    }
    line[pos++] = '\n';
    line[pos] = 0;
    return pos;
}

size_t
dc_header(char line[DC_LINE], const struct dc_history *h)
{
    char floor[24] = "NONE";
    if(!line || !h || h->profile[64] || !h->generation || h->floor < DC_NONE ||
            h->base_l > DC_MAX_RECORDS || h->base_n > DC_MAX_RECORDS - h->base_l)
        return 0;
    if(h->floor != DC_NONE)
        snprintf(floor, sizeof(floor), "%" PRId64, h->floor);
    return seal(line, snprintf(line, DC_LINE, "FWKNOP-DC2 %" PRIu64 " %s %zu %zu%s%s",
                h->generation, floor, h->base_l, h->base_n,
                *h->profile ? " " : "", h->profile));
}

size_t
dc_entry(char line[DC_LINE], size_t seq, const struct dc_record *r)
{
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN], stamp[24] = "";
    if(!line || !seq || seq > DC_MAX_RECORDS || !r || r->created < 0 ||
            r->stamp < DC_NONE || r->digest[43] ||
            strspn(r->digest, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") != 43 ||
            !inet_ntop(AF_INET, &r->src, src, sizeof(src)) ||
            !inet_ntop(AF_INET, &r->dst, dst, sizeof(dst)))
        return 0;
    if(r->stamp != DC_NONE)
        snprintf(stamp, sizeof(stamp), " %" PRId64, r->stamp);
    return seal(line, snprintf(line, DC_LINE,
                "%c %zu %s %u %s %u %s %u %" PRId64 "%s",
                r->stamp == DC_NONE ? 'L' : 'N', seq, r->digest,
                (unsigned)r->proto, src, (unsigned)r->sport, dst,
                (unsigned)r->dport, r->created, stamp));
}

static bool
parse_header(char **v, size_t n, struct dc_history *h)
{
    int64_t l, k;
    uint64_t g = 0;
    const char *s;
    if(n == 7 && strlen(v[5]) == 64 && strspn(v[5], "0123456789abcdef") == 64)
        memcpy(h->profile, v[5], 65);
    else if(n != 6)
        return false;
    if(strcmp(v[0], "FWKNOP-DC2"))
        return false;
    for(s = v[1]; *s; s++)
    {
        unsigned d = (unsigned)(*s - '0');
        if(d > 9 || g > (UINT64_MAX - d) / 10)
            return false;
        g = 10 * g + d;
    }
    h->floor = DC_NONE;
    if(!g || (strcmp(v[2], "NONE") && !dc_seconds(v[2], &h->floor)) ||
            !dc_seconds(v[3], &l) || !dc_seconds(v[4], &k) ||
            l > DC_MAX_RECORDS || k > DC_MAX_RECORDS - l)
        return false;
    h->generation = g;
    h->base_l = (size_t)l;
    h->base_n = (size_t)k;
    return true;
}

static bool
parse_entry(char **v, size_t n, struct dc_record *r)
{
    int64_t proto, src, dst;
    r->stamp = DC_NONE;
    if(!((n == 10 && !strcmp(v[0], "L")) ||
                (n == 11 && !strcmp(v[0], "N") && dc_seconds(v[9], &r->stamp))))
        return false;
    if(strlen(v[2]) != 43 || !dc_seconds(v[3], &proto) || proto > UINT8_MAX ||
            inet_pton(AF_INET, v[4], &r->src) != 1 ||
            !dc_seconds(v[5], &src) || src > UINT16_MAX ||
            inet_pton(AF_INET, v[6], &r->dst) != 1 ||
            !dc_seconds(v[7], &dst) || dst > UINT16_MAX ||
            !dc_seconds(v[8], &r->created))
        return false;
    memcpy(r->digest, v[2], sizeof(r->digest));
    r->proto = (uint8_t)proto;
    r->sport = (uint16_t)src;
    r->dport = (uint16_t)dst;
    return true;
}

static int
by_digest(const void *a, const void *b)
{
    const struct dc_record *const *x = a, *const *y = b;
    return strcmp((*x)->digest, (*y)->digest);
}

/* Preserve identical historical duplicates, never merge conflicting history. */
static bool
consistent(const struct dc_history *h, struct dc_error *error)
{
    const struct dc_record **index;
    size_t i;
    if(h->count < 2)
        return true;
    index = malloc(h->count * sizeof(*index));
    if(!index)
    {
        *error = (struct dc_error){"allocation", 0};
        return false;
    }
    for(i = 0; i < h->count; i++)
        index[i] = h->records + i;
    qsort(index, h->count, sizeof(*index), by_digest);
    for(i = 1; i < h->count; i++)
    {
        const struct dc_record *a = index[i-1], *b = index[i];
        if(!strcmp(a->digest, b->digest) &&
                (a->stamp != DC_NONE || b->stamp != DC_NONE ||
                 a->created != b->created || a->proto != b->proto ||
                 a->src != b->src || a->dst != b->dst ||
                 a->sport != b->sport || a->dport != b->dport))
            break;
    }
    if(i < h->count)
    {
        const struct dc_record *later = index[i] > index[i-1] ? index[i] : index[i-1];
        *error = (struct dc_error){"conflict", (size_t)(later - h->records) + 2};
    }
    free(index);
    return i == h->count;
}

void
dc_release(struct dc_history *h)
{
    if(h)
    {
        free(h->records);
        *h = (struct dc_history){ .floor = DC_NONE };
    }
}

bool
dc_decode(const char *data, size_t size, struct dc_history *out)
{
    struct dc_error error;
    return dc_decode_checked(data, size, out, &error);
}

bool
dc_decode_checked(const char *data, size_t size, struct dc_history *out,
        struct dc_error *error)
{
    struct dc_history h = {0};
    size_t i, l = 0, n = 0;
    if(!error)
        return false;
    *error = (struct dc_error){"input", 0};
    if(!data || !out || out->records || size > DC_MAX_BYTES)
        return false;
    for(i = 0; i < size; i++)
    {
        if(!data[i])
        {
            *error = (struct dc_error){"nul", h.count+1};
            return false;
        }
        if(data[i] == '\n' && i+1 < size && ++h.count > DC_MAX_RECORDS)
        {
            *error = (struct dc_error){"limit", h.count+1};
            return false;
        }
    }
    if(!size || data[size-1] != '\n')
    {
        *error = (struct dc_error){"incomplete", h.count+1};
        return false;
    }
    if(h.count && !(h.records = calloc(h.count, sizeof(*h.records))))
    {
        *error = (struct dc_error){"allocation", 0};
        return false;
    }
    for(i = 0; i <= h.count; i++)
    {
        char buf[DC_LINE], canonical[DC_LINE], *v[11], *s;
        const char *end = memchr(data, '\n', size);
        size_t len = (size_t)(end - data) + 1, fields = 0, written;
        *error = (struct dc_error){"syntax", i+1};
        if(len >= DC_LINE)
            goto fail;
        memcpy(buf, data, len);
        buf[len-1] = 0;
        s = buf;
        for(;;)
        {
            if(fields == 11 || !*s || *s == ' ')
                goto fail;
            v[fields++] = s;
            s = strchr(s, ' ');
            if(!s)
                break;
            *s++ = 0;
        }
        if(!i)
        {
            error->kind = "header";
            if(!parse_header(v, fields, &h) || h.base_l + h.base_n > h.count)
                goto fail;
            written = dc_header(canonical, &h);
        }
        else
        {
            struct dc_record *r = h.records + i - 1;
            int64_t seq;
            error->kind = "record";
            if(!parse_entry(v, fields, r))
                goto fail;
            if(!dc_seconds(v[1], &seq) || seq != (int64_t)i)
            {
                error->kind = "sequence";
                goto fail;
            }
            if(i <= h.base_l + h.base_n)
            {
                if(r->stamp == DC_NONE)
                    l++;
                else
                    n++;
            }
            written = dc_entry(canonical, i, r);
        }
        /* Exact re-encoding verifies sequence, canonical fields, SHA and LF. */
        if(written != len || memcmp(canonical, data, len))
        {
            if(written && written == len && len >= 66 &&
                    !memcmp(canonical, data, len-65))
                error->kind = "checksum";
            goto fail;
        }
        data += len;
        size -= len;
    }
    *error = (struct dc_error){"counts", 1};
    if(l != h.base_l || n != h.base_n || !consistent(&h, error))
        goto fail;
    *error = (struct dc_error){0};
    *out = h;
    return true;
fail:
    dc_release(&h);
    return false;
}
