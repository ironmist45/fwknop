// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache_file.h"
#include "replay_cache_v2.h"
#include "replay_cache_io.h"
#include <stdio.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/file.h>

struct dc_store {
    int dir, lock, active;
    bool blocked;
    off_t bytes;
    char path[PATH_MAX], name[NAME_MAX+1], lockname[NAME_MAX+1];
    struct dc_history history;
};

/* Keep an open reference to the active inode across namespace checks. */
static bool
matches(struct dc_store *s, int fd, off_t bytes)
{
    char name[NAME_MAX+1];
    struct stat a, b;
    int dir = cache_dir(s->path, name);
    bool ok = dir >= 0 && !fstat(dir, &a) && !fstat(s->dir, &b) &&
        same_object(&a, &b) && checked_file(dir, s->lockname, s->lock, &a) &&
        !a.st_size && checked_file(dir, name, fd, &a) && a.st_size == bytes;
    if(dir >= 0 && close(dir))
        ok = false;
    return ok;
}

const struct dc_history *
dc_view(struct dc_store *s)
{
    if(!s || s->blocked)
        return NULL;
    if(!matches(s, s->active, s->bytes))
    {
        s->blocked = true;
        return NULL;
    }
    return &s->history;
}

int64_t
dc_size(const struct dc_store *s)
{
    return s && !s->blocked ? s->bytes : -1;
}

void
dc_close(struct dc_store *s)
{
    if(!s)
        return;
    dc_release(&s->history);
    if(s->active >= 0)
        close(s->active);
    if(s->lock >= 0)
        close(s->lock);
    if(s->dir >= 0)
        close(s->dir);
    free(s);
}

bool
dc_read_snapshot(int fd, int64_t size, struct dc_history *out)
{
    struct dc_error error;
    return dc_read_checked(fd, size, out, &error);
}

bool
dc_read_checked(int fd, int64_t size, struct dc_history *out, struct dc_error *error)
{
    char *buf;
    size_t used = 0;
    bool ok;
    *error = (struct dc_error){"size", 0};
    if(size <= 0 || size > DC_MAX_BYTES)
        return false;
    error->kind = "allocation";
    if(!(buf = malloc((size_t)size)))
        return false;
    while(used < (size_t)size)
    {
        ssize_t n = read(fd, buf+used, (size_t)size-used);
        if(n < 0 && errno == EINTR)
            continue;
        if(n <= 0)
            break;
        used += (size_t)n;
    }
    error->kind = "read";
    ok = used == (size_t)size && dc_decode_checked(buf, used, out, error);
    free(buf);
    return ok;
}

struct dc_store *
dc_open(const char *path)
{
    struct dc_error error;
    return dc_open_checked(path, &error);
}

struct dc_store *
dc_open_checked(const char *path, struct dc_error *error)
{
    struct stat st;
    struct dc_store *s = calloc(1, sizeof(*s));
    *error = (struct dc_error){"allocation", 0};
    if(!s)
        return NULL;
    error->kind = "path";
    s->lock = s->active = -1;
    s->dir = cache_dir(path, s->name);
    if(s->dir < 0 || strlen(s->name) + 5 > NAME_MAX)
        goto fail;
    strcpy(s->path, path);
    strcpy(s->lockname, s->name);
    strcat(s->lockname, ".lock");
    error->kind = "lock";
    s->lock = cache_open(s->dir, s->lockname, O_RDWR);
    if(s->lock < 0 && errno == ENOENT)
        s->lock = cache_open(s->dir, s->lockname, O_RDWR | O_CREAT | O_EXCL);
    if(!checked_file(s->dir, s->lockname, s->lock, &st) || st.st_size)
        goto fail;
    if(flock(s->lock, LOCK_EX | LOCK_NB))
    {
        error->kind = errno == EWOULDBLOCK ? "busy" : "lock";
        goto fail;
    }
    error->kind = "open";
    s->active = cache_open(s->dir, s->name, O_RDWR);
    if(s->active < 0)
        goto fail;
    error->kind = "identity";
    if(!checked_file(s->dir, s->name, s->active, &st))
        goto fail;
    if(flock(s->active, LOCK_EX | LOCK_NB))
    {
        error->kind = errno == EWOULDBLOCK ? "busy" : "lock";
        goto fail;
    }
    s->bytes = st.st_size;
    /* Confirm both barriers on restart, including a previous uncertain rename. */
    if(!dc_read_checked(s->active, s->bytes, &s->history, error))
        goto fail;
    if(fsync(s->active) || fsync(s->dir) || !dc_view(s))
    {
        error->kind = "barrier-or-identity";
        goto fail;
    }
    return s;
fail:
    dc_close(s);
    return NULL;
}

static bool
emit(int fd, const char *buf, size_t len, off_t *size)
{
    if(!len || len > DC_MAX_BYTES || *size > (off_t)(DC_MAX_BYTES - len))
        return false;
    while(len)
    {
        ssize_t n = write(fd, buf, len);
        if(n < 0 && errno == EINTR)
            continue;
        if(n <= 0)
            return false;
        buf += n;
        *size += n;
        len -= (size_t)n;
    }
    return true;
}

bool
dc_append(struct dc_store *s, const struct dc_record *record)
{
    struct dc_error error;
    return dc_append_checked(s, record, &error);
}

bool
dc_append_checked(struct dc_store *s, const struct dc_record *record, struct dc_error *error)
{
    char line[DC_LINE];
    struct dc_record *records, copy;
    struct dc_history *h;
    struct stat a, b;
    size_t i, len;
    off_t bytes;
    int fd;
    bool ok;
    *error = (struct dc_error){"identity", 0};
    if(!dc_view(s) || !record)
        return false;
    h = &s->history;
    error->kind = "limit";
    if(h->count >= DC_MAX_RECORDS)
        return false;
    len = dc_entry(line, h->count+1, record);
    if(!len)
    {
        error->kind = "encoding";
        return false;
    }
    if(s->bytes > (off_t)(DC_MAX_BYTES - len))
        return false;
    error->kind = "duplicate";
    for(i = 0; i < h->count; i++)
        if(!strcmp(h->records[i].digest, record->digest))
            return false;
    copy = *record;
    error->kind = "allocation";
    records = realloc(h->records, (h->count+1)*sizeof(*records));
    if(!records)
        return false;
    h->records = records;
    bytes = s->bytes;
    fd = cache_open(s->dir, s->name, O_WRONLY | O_APPEND);
    ok = checked_file(s->dir, s->name, fd, &a) && !fstat(s->active, &b) &&
        same_object(&a, &b) && matches(s, fd, bytes);
    error->kind = fd < 0 ? "open" : "identity";
    if(ok)
    {
        error->kind = "write";
        ok = emit(fd, line, len, &bytes);
    }
    if(ok)
    {
        error->kind = "fsync";
        ok = !fsync(fd);
    }
    if(fd >= 0 && close(fd) && ok)
    {
        error->kind = "close";
        ok = false;
    }
    if(ok)
    {
        error->kind = "identity";
        ok = matches(s, s->active, bytes);
    }
    if(!ok)
    {
        s->blocked = true;
        return false;
    }
    s->bytes = bytes;
    error->kind = NULL;
    records[h->count++] = copy;
    return true;
}

/* Serialize only retained records. The decoded candidate becomes the new RAM
 * owner, so a successful rename never needs another allocation. */
static bool
snapshot(int fd, const struct dc_history *h, const struct dc_plan *plan,
        const unsigned char *mask, off_t *bytes, struct dc_history *header)
{
    char line[DC_LINE];
    size_t i, seq = 0;
    memcpy(header->profile, h->profile, sizeof(header->profile));
    header->generation = h->generation + 1;
    header->floor = plan->floor;
    header->count = h->count - plan->removed;
    for(i = 0; i < h->count; i++)
        if(!mask[i] && h->records[i].stamp == DC_NONE)
            header->base_l++;
    header->base_n = header->count - header->base_l;
    if(!emit(fd, line, dc_header(line, header), bytes))
        return false;
    for(i = 0; i < h->count; i++)
        if(!mask[i] && !emit(fd, line, dc_entry(line, ++seq, h->records+i), bytes))
            return false;
    return seq == header->count && !fsync(fd);
}

static bool
verify(const struct dc_history *old, const unsigned char *mask,
        const struct dc_history *header, const struct dc_history *next)
{
    size_t i, j = 0;
    if(strcmp(header->profile, next->profile) || next->generation != header->generation || next->floor != header->floor ||
            next->count != header->count || next->base_l != header->base_l ||
            next->base_n != header->base_n)
        return false;
    for(i = 0; i < old->count; i++)
    {
        char a[DC_LINE], b[DC_LINE];
        size_t n;
        if(mask[i])
            continue;
        if(j >= next->count)
            return false;
        n = dc_entry(a, j+1, old->records+i);
        if(!n || n != dc_entry(b, j+1, next->records+j) || memcmp(a, b, n))
            return false;
        j++;
    }
    return j == next->count;
}

enum dc_status
dc_compact(struct dc_store *s, const struct dc_policy *p,
        const struct dc_observation *o, bool (*confirm)(void *), void *arg)
{
    const struct dc_history *h = dc_view(s);
    struct dc_history header = {0}, next = {0};
    struct dc_plan plan;
    struct stat created, st;
    unsigned char *mask = NULL;
    char tmp[64];
    off_t bytes = 0;
    int fd = -1, reader = -1, attempt;
    bool owned = false, ok;
    enum dc_status result = DC_RETRY;
    enum dc_result selection;

    if(!h)
        return DC_BLOCKED;
    if(h->count && !(mask = malloc(h->count)))
        return DC_RETRY;
    selection = dc_select(p, o, h, &plan, mask, h->count);
    if(selection != DC_COMPACT)
    {
        free(mask);
        if(selection == DC_INVALID)
        {
            s->blocked = true;
            return DC_BLOCKED;
        }
        return selection == DC_KEEP ? DC_UNCHANGED : DC_DELAYED;
    }
    for(attempt = 0; attempt < 64; attempt++)
    {
        snprintf(tmp, sizeof(tmp), ".dc2-%ld-%d", (long)getpid(), attempt);
        fd = cache_open(s->dir, tmp, O_WRONLY | O_CREAT | O_EXCL);
        if(fd >= 0 || errno != EEXIST)
            break;
    }
    if(fd < 0 || fstat(fd, &created))
        goto done;
    owned = true;
    ok = checked_file(s->dir, tmp, fd, &st) &&
        snapshot(fd, h, &plan, mask, &bytes, &header);
    if(close(fd))
        ok = false;
    fd = -1;
    if(!ok)
        goto done;
    reader = cache_open(s->dir, tmp, O_RDONLY);
    if(!checked_file(s->dir, tmp, reader, &st) || !same_object(&st, &created) ||
            flock(reader, LOCK_EX | LOCK_NB) || st.st_size != bytes ||
            !dc_read_snapshot(reader, bytes, &next) ||
            !verify(h, mask, &header, &next) || !dc_view(s) ||
            !checked_file(s->dir, tmp, reader, &st) ||
            !same_object(&st, &created) || st.st_size != bytes)
        goto done;
    if(!confirm || !confirm(arg))
    {
        result = DC_DELAYED;
        goto done;
    }
    if(renameat(s->dir, tmp, s->dir, s->name))
        goto done;
    owned = false;
    if(fsync(s->dir) || !matches(s, reader, bytes))
    {
        s->blocked = true;
        goto done;
    }
    /* No allocation or namespace operation between barrier and handover. */
    fd = s->active;
    s->active = reader;
    reader = -1;
    s->bytes = bytes;
    dc_release(&s->history);
    s->history = next;
    next.records = NULL;
    result = DC_PUBLISHED;
done:
    if(fd >= 0)
        close(fd);
    if(reader >= 0)
        close(reader);
    if(owned && !fstatat(s->dir, tmp, &st, AT_SYMLINK_NOFOLLOW) &&
            same_object(&created, &st))
        unlinkat(s->dir, tmp, 0);
    dc_release(&next);
    free(mask);
    if(result != DC_PUBLISHED && !dc_view(s))
        return DC_BLOCKED;
    return result;
}

/* Bionic4 reads creation times with %ld. Preserve all rows, including
 * duplicates and post-migration appends. Verify every byte before linking. */
static bool
legacy_snapshot(int fd, const struct dc_history *h, off_t *bytes)
{
    size_t i;
    char line[DC_LINE], check[DC_LINE];
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    int pass;
    if(h->floor != DC_NONE)
        return false;
    for(pass = 0; pass < 2; pass++)
    {
        off_t pos = 0;
        for(i = 0; i <= h->count; i++)
        {
            int n;
            if(!i)
                n = snprintf(line, sizeof(line),
                    "# <digest> <proto> <src_ip> <src_port> <dst_ip> <dst_port> <time>\n");
            else
            {
                const struct dc_record *r = &h->records[i-1];
                if(r->created < 0 || r->created > LONG_MAX ||
                        !inet_ntop(AF_INET, &r->src, src, sizeof(src)) ||
                        !inet_ntop(AF_INET, &r->dst, dst, sizeof(dst)))
                    return false;
                n = snprintf(line, sizeof(line), "%s %u %s %u %s %u %ld\n",
                        r->digest, (unsigned)r->proto, src, (unsigned)r->sport,
                        dst, (unsigned)r->dport, (long)r->created);
            }
            if(n <= 0 || (size_t)n >= sizeof(line))
                return false;
            if(!pass)
            {
                if(!emit(fd, line, (size_t)n, bytes))
                    return false;
            }
            else if(pread(fd, check, (size_t)n, pos) != n ||
                    memcmp(check, line, (size_t)n))
                return false;
            pos += n;
        }
        if(pos != *bytes || (!pass && fsync(fd)))
            return false;
    }
    return true;
}

/* The caller retains the source lock until publication completes. */
static bool
publish_export(const char *path, const struct dc_history *source,
        struct dc_store *legacy_source)
{
    char name[NAME_MAX+1], tmp[64];
    struct stat st, original;
    struct dc_history header = {0}, check = {0};
    unsigned char *mask = NULL;
    const struct dc_plan keep = {DC_NONE, 0};
    off_t bytes = 0;
    int dir = cache_dir(path, name), fd = -1;
    bool owned = false, ok = false;
    if(dir < 0)
        return false;
    snprintf(tmp, sizeof(tmp), ".dc2-import-%ld", (long)getpid());
    if(!strcmp(tmp, name) || strlen(name) > NAME_MAX-5 ||
            (!legacy_source && source->count && !(mask = calloc(source->count, 1))))
        goto done;
    fd = cache_open(dir, tmp, O_RDWR | O_CREAT | O_EXCL);
    if(!checked_file(dir, tmp, fd, &original))
        goto done;
    owned = true;
    if(legacy_source)
    {
        if(!legacy_snapshot(fd, source, &bytes))
            goto done;
    }
    else if(!snapshot(fd, source, &keep, mask, &bytes, &header) ||
            lseek(fd, 0, SEEK_SET) || !dc_read_snapshot(fd, bytes, &check) ||
            !verify(source, mask, &header, &check))
        goto done;
    if(!checked_file(dir, tmp, fd, &st) || !same_object(&original, &st) ||
            st.st_size != bytes || (legacy_source && dc_view(legacy_source) != source))
        goto done;
    if(close(fd))
    {
        fd = -1;
        goto done;
    }
    fd = -1;
    {
        char sidecar[NAME_MAX+1];
        strcpy(sidecar, name);
        strcat(sidecar, ".lock");
        if(!fstatat(dir, sidecar, &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
            goto done;
    }
    if(linkat(dir, tmp, dir, name, 0))
        goto done;
    if(unlinkat(dir, tmp, 0))
        goto done;
    owned = false;
    fd = cache_open(dir, name, O_RDONLY);
    ok = checked_file(dir, name, fd, &st) && same_object(&original, &st) &&
        st.st_size == bytes && !fsync(dir);
done:
    if(owned && !fstatat(dir, tmp, &st, AT_SYMLINK_NOFOLLOW) &&
            same_object(&original, &st))
        unlinkat(dir, tmp, 0);
    dc_release(&check);
    free(mask);
    if(fd >= 0 && close(fd))
        ok = false;
    return !close(dir) && ok;
}

bool
dc_export_new(const char *path, const struct dc_history *source)
{
    return publish_export(path, source, NULL);
}

bool
dc_export_legacy(const char *path, struct dc_store *s)
{
    const struct dc_history *h = dc_view(s);
    return h && h->floor == DC_NONE && publish_export(path, h, s);
}
