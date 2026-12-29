/**
 * \file server/replay_cache.c
 *
 * \brief Cache packets for replay attack detection
 *
 *          Provides the functions to check for possible replay attacks
 *          by using a cache of previously seen digests.  This cache is a
 *          simple file by default, but can be made to use a dbm solution
 *          (ndbm or gdbm in ndbm compatibility mode) file to store the digest
 *          of a previously received SPA packets.
 */

/*  Fwknop is developed primarily by the people listed in the file 'AUTHORS'.
 *  Copyright (C) 2009-2015 fwknop developers and contributors. For a full
 *  list of contributors, see the file 'CREDITS'.
 *
 *  License (GNU General Public License):
 *
 *  This program is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU General Public License
 *  as published by the Free Software Foundation; either version 2
 *  of the License, or (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
 *  USA
 *
 *****************************************************************************
*/
#include "replay_cache.h"
#include "log_msg.h"
#include "fwknopd_errors.h"
#include "utils.h"

#include <sys/stat.h>
#include <fcntl.h>
#include <time.h>

#ifndef NO_DIGEST_CACHE
#if HAVE_LIBGDBM
  #include <gdbm.h>

  #define MY_DBM_FETCH(d, k)        gdbm_fetch(d, k)
  #define MY_DBM_STORE(d, k, v, m)  gdbm_store(d, k, v, m)
  #define MY_DBM_STRERROR(x)        gdbm_strerror(x)
  #define MY_DBM_CLOSE(d)           gdbm_close(d)

  #define MY_DBM_REPLACE            GDBM_REPLACE
  #define MY_DBM_INSERT             GDBM_INSERT

#elif HAVE_LIBNDBM
  #include <ndbm.h>

  #define MY_DBM_FETCH(d, k)        dbm_fetch(d, k)
  #define MY_DBM_STORE(d, k, v, m)  dbm_store(d, k, v, m)
  #define MY_DBM_STRERROR(x)        strerror(x)
  #define MY_DBM_CLOSE(d)           dbm_close(d)

  #define MY_DBM_REPLACE            DBM_REPLACE
  #define MY_DBM_INSERT             DBM_INSERT

#else
  #if ! USE_FILE_CACHE
    #error "File cache method disabled, and No GDBM or NDBM header file found. WTF?"
  #endif
#endif

#if HAVE_SYS_SOCKET_H
  #include <sys/socket.h>
#endif
#include <arpa/inet.h>

#include <fcntl.h>

#define DATE_LEN 18

#if !USE_FILE_CACHE
/* Rotate the digest file by simply renaming it.
*/
static void
rotate_digest_cache_file(fko_srv_options_t *opts)
{
    int         res;
    char       *new_file = NULL;

    log_msg(LOG_INFO, "Rotating digest cache file.");

    new_file = calloc(1, strlen(opts->config[CONF_DIGEST_DB_FILE])+5);

    if(new_file == NULL)
    {
        log_msg(LOG_ERR, "rotate_digest_cache_file: Memory allocation error.");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* The new filename is just the original with a trailing '-old'.
    */
    strlcpy(new_file, opts->config[CONF_DIGEST_DB_FILE],
        strlen(opts->config[CONF_DIGEST_DB_FILE])+5);
    strlcat(new_file, "-old",
            strlen(opts->config[CONF_DIGEST_DB_FILE])+5);

    res = rename(opts->config[CONF_DIGEST_DB_FILE], new_file);

    if(res < 0)
        log_msg(LOG_ERR, "Unable to rename digest file: %s to %s: %s",
            opts->config[CONF_DIGEST_DB_FILE], new_file, strerror(errno)
        );

    free(new_file);
    return;
}

#endif

static void
replay_warning(fko_srv_options_t *opts, digest_cache_info_t *digest_info)
{
    char        src_ip[INET_ADDRSTRLEN+1] = {0};
    char        orig_src_ip[INET_ADDRSTRLEN+1] = {0};
    char        created[DATE_LEN] = {0};

#if ! USE_FILE_CACHE
    char        first[DATE_LEN] = {0}, last[DATE_LEN] = {0};
#endif

    /* Convert the IPs to a human readable form
    */
    inet_ntop(AF_INET, &(opts->spa_pkt.packet_src_ip),
        src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(digest_info->src_ip), orig_src_ip, INET_ADDRSTRLEN);

#if ! USE_FILE_CACHE
    /* Mark the last_replay time.
    */
    digest_info->last_replay = time(NULL);

    /* Increment the replay count and check to see if it is the first one.
    */
    if(++(digest_info->replay_count) == 1)
    {
        /* This is the first replay so make it the same as last_replay
        */
        digest_info->first_replay = digest_info->last_replay;
    }

    strftime(first, DATE_LEN, "%D %H:%M:%S", localtime(&(digest_info->first_replay)));
    strftime(last, DATE_LEN, "%D %H:%M:%S", localtime(&(digest_info->last_replay)));
#endif

    {
        struct tm tm;
        if(localtime_r(&digest_info->created, &tm))
            strftime(created, DATE_LEN, "%D %H:%M:%S", &tm);
    }

    log_msg(LOG_WARNING,
        "Replay detected from source IP: %s, "
        "Destination proto/port: %d/%d, "
        "Original source IP: %s, "
        "Original dst proto/port: %d/%d, "
#if USE_FILE_CACHE
        "Entry created: %s",
#else
        "Entry created: %s, "
        "First replay: %s, "
        "Last replay: %s, "
        "Replay count: %i",
#endif
        src_ip,
        opts->spa_pkt.packet_proto,
        opts->spa_pkt.packet_dst_port,
        orig_src_ip,
        digest_info->proto,
        digest_info->dst_port,
#if USE_FILE_CACHE
        created
#else
        created,
        first,
        last,
        digest_info->replay_count
#endif
    );

    return;
}

#if USE_FILE_CACHE
#include <inttypes.h>
#include <limits.h>
#include <sys/file.h>

/* File cache v1. A single event-loop owner survives option reloads. */
#include "replay_cache_io.h"
#include "replay_cache_clock.h"
#include "replay_cache_file.h"
#include "replay_cache_v2.h"
#include "sha2.h"
#define CACHE_LIMIT (64 * 1024 * 1024)
#define ENTRY_LIMIT 500000
#define DIGEST_CHARS 43
static const char header[] =
    "# <digest> <proto> <src_ip> <src_port> <dst_ip> <dst_port> <time>\n";

struct replay_store {
    struct dc_store *dc;
    struct dc_clock clock;
    uint64_t skipped, cycles, published, removed;
    int waiting;
    struct dc_policy policy;
    int dir, lock, count, blocked;
    struct stat file;
    char name[NAME_MAX+1], lockname[NAME_MAX+1];
    char *path;
    struct digest_cache_list *head;
};

static void
clear_nodes(struct replay_store *store)
{
    struct digest_cache_list *node;

    while((node = store->head) != NULL)
    {
        store->head = node->next;
        free(node->cache_info.digest);
        free(node);
    }
    store->count = 0;
}

static void
release_store(struct replay_store *store)
{
    if(!store)
        return;
    dc_close(store->dc);
    clear_nodes(store);
    if(store->lock >= 0)
        close(store->lock);
    if(store->dir >= 0)
        close(store->dir);
    free(store->path);
    free(store);
}

const char *
replay_store_path(const fko_srv_options_t *opts)
{
    return opts->digest_cache ? opts->digest_cache->path : NULL;
}

void
free_replay_list(fko_srv_options_t *opts)
{
    release_store(opts->digest_cache);
    opts->digest_cache = NULL;
}

static int
current_file(struct replay_store *s, int fd, off_t size)
{
    struct stat st, parent, pinned;
    char name[NAME_MAX+1];
    int dir = cache_dir(s->path, name);
    int ok = dir >= 0 && !fstat(dir, &parent) && !fstat(s->dir, &pinned) &&
        same_object(&parent, &pinned) &&
        checked_file(dir, s->lockname, s->lock, &st) &&
        checked_file(dir, name, fd, &st) && same_object(&st, &s->file) &&
        st.st_size == size;

    if(dir >= 0 && close(dir))
        ok = 0;
    return ok;
}

static int
write_record(int fd, const char *p, size_t left)
{
    while(left)
    {
        ssize_t n = write(fd, p, left);
        if(n < 0 && errno == EINTR)
            continue;
        if(n <= 0)
            return 0;
        p += n;
        left -= (size_t)n;
    }
    return fsync(fd) == 0;
}

static int
decimal_field(const char *text, uintmax_t limit, uintmax_t *out)
{
    char *end;

    if(!text || *text < '0' || *text > '9')
        return 0;
    errno = 0;
    *out = strtoumax(text, &end, 10);
    return !errno && !*end && *out <= limit;
}

static int
valid_digest(const char *d)
{
    return d && strlen(d) == DIGEST_CHARS &&
        strspn(d, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
            == DIGEST_CHARS;
}

static struct digest_cache_list *
make_node(const digest_cache_info_t *info)
{
    struct digest_cache_list *node = calloc(1, sizeof(*node));

    if(node)
    {
        node->cache_info = *info;
        node->cache_info.digest = strdup(info->digest);
        if(!node->cache_info.digest)
        {
            free(node);
            return NULL;
        }
    }
    return node;
}

static int
parse_record(char *line, digest_cache_info_t *info)
{
    char *field[7], *save = NULL;
    uintmax_t proto, src, dst, created;
    int i;

    for(i = 0; i < 7; i++)
        if(!(field[i] = strtok_r(i ? NULL : line, " \t", &save)))
            return 0;
    if(strtok_r(NULL, " \t", &save) || !valid_digest(field[0]) ||
            !decimal_field(field[1], UINT8_MAX, &proto) ||
            inet_pton(AF_INET, field[2], &info->src_ip) != 1 ||
            !decimal_field(field[3], UINT16_MAX, &src) ||
            inet_pton(AF_INET, field[4], &info->dst_ip) != 1 ||
            !decimal_field(field[5], UINT16_MAX, &dst) ||
            !decimal_field(field[6], INT64_MAX, &created))
        return 0;
    info->digest = field[0];
    info->proto = (unsigned char)proto;
    info->src_port = (unsigned short)src;
    info->dst_port = (unsigned short)dst;
    info->created = (time_t)created;
    return (uintmax_t)info->created == created;
}

static int
compare_nodes(const void *a, const void *b)
{
    const struct digest_cache_list *const *x = a, *const *y = b;
    return strcmp((*x)->cache_info.digest, (*y)->cache_info.digest);
}

/* Sort a temporary pointer array to avoid quadratic startup on large files. */
static int
consistent(struct replay_store *s)
{
    struct digest_cache_list **index, *p;
    int i = 0, duplicates = 0;

    if(s->count < 2)
        return 1;
    index = calloc(s->count, sizeof(*index));
    if(!index)
        return 0;
    for(p = s->head; p; p = p->next)
        index[i++] = p;
    qsort(index, s->count, sizeof(*index), compare_nodes);
    for(i = 1; i < s->count; i++)
    {
        digest_cache_info_t *a = &index[i-1]->cache_info;
        digest_cache_info_t *b = &index[i]->cache_info;
        if(strcmp(a->digest, b->digest))
            continue;
        if(a->src_ip != b->src_ip || a->dst_ip != b->dst_ip ||
                a->src_port != b->src_port || a->dst_port != b->dst_port ||
                a->proto != b->proto || a->created != b->created)
        {
            free(index);
            log_msg(LOG_ERR, "Conflicting digest cache entries");
            return 0;
        }
        duplicates++;
    }
    free(index);
    if(duplicates)
        log_msg(LOG_WARNING, "Duplicate digest entries retained: %d", duplicates);
    return 1;
}

static int
read_records(struct replay_store *s, FILE *fp)
{
    char buf[256];
    size_t used = 0;
    int c, line = 1, have_header = 0;
    off_t bytes = 0;

    while((c = fgetc(fp)) != EOF)
    {
        digest_cache_info_t info = {0};
        struct digest_cache_list *node;

        if(++bytes > s->file.st_size || !c || used >= sizeof(buf)-1)
            goto invalid;
        buf[used++] = (char)c;
        if(c != '\n')
            continue;
        buf[used] = '\0';
        if(!strcmp(buf, header))
            have_header = 1;
        else if(strspn(buf, " \t\r\n") != used)
        {
            buf[used-1] = '\0';
            if(s->count >= ENTRY_LIMIT || !parse_record(buf, &info))
                goto invalid;
            node = make_node(&info);
            if(!node)
            {
                log_msg(LOG_ERR, "Digest allocation failed at line %d", line);
                return 0;
            }
            node->next = s->head;
            s->head = node;
            s->count++;
        }
        used = 0;
        line++;
    }
    if(ferror(fp) || !feof(fp) || used || bytes != s->file.st_size ||
            (!have_header && !s->count))
        goto invalid;
    return consistent(s);

invalid:
    log_msg(LOG_ERR, "Incomplete or invalid digest file entry at line %d", line);
    return 0;
}

/* Rotation is an explicit v1 reset. Never overwrite an existing backup.
 * Link the old inode before replacing its name, leaving no missing-file gap.
 */
static int
rotate_file(struct replay_store *s, int original)
{
    char old[NAME_MAX+1], tmp[NAME_MAX+1];
    int fd, ok;
    struct stat staged;

    if(strlen(s->name) > NAME_MAX-5)
        return 0;
    strcpy(old, s->name);
    strcat(old, "-old");
    strcpy(tmp, s->name);
    strcat(tmp, ".new");
    fd = cache_open(s->dir, tmp, O_WRONLY | O_CREAT | O_EXCL);
    if(fd < 0)
        return 0;
    ok = checked_file(s->dir, tmp, fd, &staged) &&
        write_record(fd, header, sizeof(header)-1);
    if(close(fd) || !ok ||
            !current_file(s, original, s->file.st_size) ||
            linkat(s->dir, s->name, s->dir, old, 0))
    {
        unlinkat(s->dir, tmp, 0);
        return 0;
    }
    if(fsync(s->dir) || renameat(s->dir, tmp, s->dir, s->name))
    {
        if(unlinkat(s->dir, old, 0))
            log_msg(LOG_ERR, "Digest rotation requires manual recovery");
        unlinkat(s->dir, tmp, 0);
        return 0;
    }
    return !fsync(s->dir);
}

/* The binding is private cache metadata. Never log the keys or the tag.
 * Lengths are encoded explicitly so key boundaries are unambiguous. */
static bool
profile_tag(const fko_srv_options_t *opts, char tag[65])
{
    const acc_stanza_t *a = opts->acc_stanzas;
    SHA256_CTX ctx;
    uint8_t result[SHA256_DIGEST_LEN];
    uint32_t lengths[2];
    size_t i;
    static const char domain[] = "fwknop/DC2/CBC/HMAC-SHA256/1";
    if(!a || a->next || !a->use_rijndael || a->use_gpg || a->gpg_allow_no_pw ||
            a->enable_cmd_exec || a->cmd_cycle_open || a->cmd_cycle_close ||
            a->encryption_mode != FKO_ENC_MODE_CBC ||
            a->hmac_type != FKO_HMAC_SHA256 || !a->key || !a->hmac_key ||
            a->key_len <= 0 || a->hmac_key_len <= 0)
        return false;
    lengths[0] = htonl(a->key_len);
    lengths[1] = htonl(a->hmac_key_len);
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, (const uint8_t *)domain, sizeof(domain));
    SHA256_Update(&ctx, (const uint8_t *)lengths, sizeof(lengths));
    SHA256_Update(&ctx, (const uint8_t *)a->key, a->key_len);
    SHA256_Update(&ctx, (const uint8_t *)a->hmac_key, a->hmac_key_len);
    SHA256_Final(result, &ctx);
    for(i = 0; i < sizeof(result); i++)
        snprintf(tag+2*i, 3, "%02x", (unsigned)result[i]);
    return true;
}

static bool
settings(const fko_srv_options_t *opts, struct dc_policy *p)
{
    const char *format = opts->config[CONF_DIGEST_CACHE_FORMAT];
    const char *expire = opts->config[CONF_ENABLE_DIGEST_EXPIRATION];
    const char *r = opts->config[CONF_DIGEST_RETENTION_TIME];
    const char *interval = opts->config[CONF_DIGEST_CLEANUP_INTERVAL];
    memset(p, 0, sizeof(*p));
    p->file_v2 = format && !strcmp(format, "v2");
    p->expire = expire && !strcmp(expire, "Y");
    if((format && !p->file_v2 && strcmp(format, "v1")) ||
            (expire && !p->expire && strcmp(expire, "N")))
        return false;
    if(!p->file_v2)
        return !p->expire && !r && !interval;
    p->age = opts->max_spa_packet_age;
    p->persistent = opts->config[CONF_ENABLE_DIGEST_PERSISTENCE] &&
        !strcmp(opts->config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y");
    p->aging = opts->config[CONF_ENABLE_SPA_PACKET_AGING] &&
        !strcmp(opts->config[CONF_ENABLE_SPA_PACKET_AGING], "Y");
    p->offline = opts->config[CONF_PCAP_FILE] || opts->afl_fuzzing ||
        opts->enable_udp_server || opts->enable_nfq_capture ||
        (opts->config[CONF_ENABLE_UDP_SERVER] &&
         strcasecmp(opts->config[CONF_ENABLE_UDP_SERVER], "N"));
#if USE_LIBNETFILTER_QUEUE
    if(opts->config[CONF_ENABLE_NFQ_CAPTURE] &&
            strcasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE], "N"))
        p->offline = true;
#endif
    /* Profile verification follows access parsing, before activation. */
    p->stable_profile = true;
    return !opts->test && !opts->rotate_digest_cache && !p->offline && p->aging &&
        dc_seconds(r ? r : "86400", &p->retention) &&
        dc_seconds(interval ? interval : "3600", &p->interval) &&
        dc_options(p, DC_NONE, 0);
}

/* One system deployment. Remember the required path and binding independently
 * of command-line and configuration overrides. Never clear this on reload,
 * export or failure. A partial marker is reserved for manual recovery. */
int
replay_guard(const fko_srv_options_t *opts, const char *marker, int commit)
{
    struct dc_policy p;
    struct stat st;
    char tag[65], name[NAME_MAX+1], expected[PATH_MAX+80], actual[PATH_MAX+80];
    const char *path = opts->config[CONF_DIGEST_FILE];
    int dir, fd, n, ok = 0;

    if(!settings(opts, &p))
        return 0;
    if(!p.file_v2)
        return lstat(marker, &st) < 0 && errno == ENOENT;
    if(commit && (!opts->digest_cache || !opts->digest_cache->dc ||
            !dc_view(opts->digest_cache->dc)))
        return 0;
    if(!path || !profile_tag(opts, tag))
        return 0;
    n = snprintf(expected, sizeof(expected), "DC2 %s %s\n", tag, path);
    if(n <= 0 || (size_t)n >= sizeof(expected))
        return 0;
    dir = cache_dir(marker, name);
    if(dir < 0)
        return 0;
    fd = cache_open(dir, name, O_RDONLY);
    if(fd < 0 && errno == ENOENT)
    {
        if(!commit)
            return !close(dir);
        fd = cache_open(dir, name, O_RDWR | O_CREAT | O_EXCL);
        if(!checked_file(dir, name, fd, &st) || !write_record(fd, expected, (size_t)n))
            goto done;
    }
    ok = checked_file(dir, name, fd, &st) && st.st_size == n &&
        pread(fd, actual, sizeof(actual), 0) == n &&
        !memcmp(expected, actual, (size_t)n) &&
        (!commit || (!fsync(fd) && !fsync(dir)));
done:
    if(fd >= 0 && close(fd))
        ok = 0;
    return !close(dir) && ok;
}

static int
export_allowed(const fko_srv_options_t *opts, const char *marker)
{
    struct stat st;
    if(lstat(marker, &st) < 0)
        return errno == ENOENT;
    return replay_guard(opts, marker, 0);
}

int
replay_export_v1(const fko_srv_options_t *opts, const char *marker)
{
    struct dc_policy p;
    struct dc_store *store;
    const struct dc_history *h;
    char tag[65];
    int ok;
    if(!marker || !opts->export_v1 || opts->migrate_digest || opts->digest_cache ||
            !settings(opts, &p) || !p.file_v2 || !profile_tag(opts, tag))
        return 0;
    /* Offline snapshots are allowed before first deployment. A present
     * marker is mandatory evidence, even for an otherwise valid snapshot. */
    if(!export_allowed(opts, marker))
    {
        log_msg(LOG_ERR, "DC2 stage=export error=deployment line=0");
        return 0;
    }
    store = dc_open(opts->config[CONF_DIGEST_FILE]);
    if(!store)
        return 0;
    h = dc_view(store);
    ok = h && h->floor == DC_NONE && !strcmp(tag, h->profile) &&
        export_allowed(opts, marker) &&
        dc_export_legacy(opts->export_v1, store);
    dc_close(store);
    return ok;
}

int
replay_settings_ok(const fko_srv_options_t *opts)
{
    struct dc_policy p;
    return settings(opts, &p) && (!opts->digest_cache ||
            p.file_v2 == (opts->digest_cache->dc != NULL));
}

/* The source stays open and locked through verification and publication.
 * v1 has no authenticated timestamp. Never infer one from creation time. */
static bool
convert(const fko_srv_options_t *opts, struct replay_store *s, int fd)
{
    struct dc_history h = {.floor = DC_NONE};
    struct digest_cache_list *node;
    size_t n = s->count;
    bool ok;
    if(!profile_tag(opts, h.profile) ||
            (n && !(h.records = calloc(n, sizeof(*h.records)))))
        return false;
    h.count = n;
    for(node = s->head; node; node = node->next)
    {
        digest_cache_info_t *a = &node->cache_info;
        struct dc_record *r = &h.records[--n];
        memcpy(r->digest, a->digest, sizeof(r->digest));
        r->stamp = DC_NONE;
        r->created = a->created;
        r->src = a->src_ip;
        r->dst = a->dst_ip;
        r->sport = a->src_port;
        r->dport = a->dst_port;
        r->proto = a->proto;
    }
    ok = !n && current_file(s, fd, s->file.st_size) &&
        dc_export_new(opts->migrate_digest, &h);
    dc_release(&h);
    return ok;
}

int
replay_profile_ok(const fko_srv_options_t *opts)
{
    struct dc_policy p;
    char tag[65];
    return settings(opts, &p) && (!p.file_v2 || profile_tag(opts, tag));
}

static void
report_generation(struct replay_store *s, const struct dc_history *h)
{
    size_t i, pinned = 0;
    for(i = 0; i < h->count; i++)
        if(h->records[i].stamp == DC_NONE)
            pinned++;
    log_msg(LOG_INFO, "DC2 generation=%" PRIu64 " L=%zu N=%zu bytes=%" PRId64
            " expiration=%d skipped=%" PRIu64, h->generation, pinned,
            h->count-pinned, dc_size(s->dc), (int)s->policy.expire, s->skipped);
}

static void
dc_failure(const char *stage, const struct dc_error *error)
{
    log_msg(LOG_ERR, "DC2 stage=%s error=%s line=%zu", stage,
            error->kind ? error->kind : "unknown", error->line);
}

static double
elapsed_since(const struct timespec *start, int timed)
{
    struct timespec end;
    if(!timed || clock_gettime(CLOCK_MONOTONIC, &end) || end.tv_sec < start->tv_sec)
        return -1.0;
    return difftime(end.tv_sec, start->tv_sec) + (end.tv_nsec-start->tv_nsec)/1e9;
}

static int
activate(fko_srv_options_t *opts, struct dc_policy p)
{
    struct replay_store *s = opts->digest_cache;
    const char *path = opts->config[CONF_DIGEST_FILE];
    const struct dc_history *h;
    struct dc_observation o;
    char tag[65];
    struct dc_error error = {"allocation", 0};
    struct timespec start;
    int timed = !clock_gettime(CLOCK_MONOTONIC, &start);
    if(!path || !profile_tag(opts, tag) || (s && (!s->dc || strcmp(path, s->path))))
        return -1;
    if(!s)
    {
        s = calloc(1, sizeof(*s));
        if(!s)
        {
            dc_failure("activate", &error);
            return -1;
        }
        s->dir = s->lock = -1;
        if(!(s->path = strdup(path)) || !(s->dc = dc_open_checked(path, &error)))
            goto fail;
    }
    h = dc_view(s->dc);
    if(!h || strcmp(h->profile, tag) || !dc_options(&p, h->floor, time(NULL)))
    {
        error.kind = !h ? "identity" : strcmp(h->profile, tag) ? "profile" : "floor-or-time";
        error.line = h ? 1 : 0;
        goto fail;
    }
    memset(&s->clock, 0, sizeof(s->clock));
    dc_sample(&s->clock, &o, true);
    s->policy = p;
    opts->digest_cache = s;
    report_generation(s, h);
    log_msg(LOG_DEBUG, "DC2 stage=activate result=ready elapsed_s=%.6f",
            elapsed_since(&start, timed));
    return (int)h->count;
fail:
    dc_failure("activate", &error);
    if(!opts->digest_cache)
        release_store(s);
    return -1;
}

static bool
confirm_clock(void *arg)
{
    struct replay_store *s = arg;
    struct dc_observation o;
    return dc_sample(&s->clock, &o, false) && s->clock.ready;
}

void
replay_maintenance(fko_srv_options_t *opts)
{
    struct replay_store *s = opts->digest_cache;
    struct dc_observation o;
    enum dc_status result;
    int64_t last;
    struct timespec start, end;
    bool timed;
    const struct dc_history *view;
    size_t before, removed = 0;
    double elapsed = -1.0;
    if(!s || !s->dc || s->blocked || !s->policy.expire)
        return;
    last = s->clock.checked;
    if(!dc_due(&s->clock, s->policy.interval, &o))
    {
        if(last != s->clock.checked && !s->clock.ready)
        {
            int reason = s->clock.tracking ? 1 : 2;
            s->skipped++;
            if(reason != s->waiting)
                log_msg(LOG_INFO, "DC2 stage=gc wait=%s skipped=%" PRIu64,
                        reason == 1 ? "stabilizing" : "clock-untrusted", s->skipped);
            s->waiting = reason;
        }
        return;
    }
    s->waiting = 0;
    s->cycles++;
    view = dc_view(s->dc);
    before = view ? view->count : 0;
    timed = !clock_gettime(CLOCK_MONOTONIC, &start);
    o.fully_loaded = true;
    result = dc_compact(s->dc, &s->policy, &o, confirm_clock, s);
    if(timed && !clock_gettime(CLOCK_MONOTONIC, &end) && end.tv_sec >= start.tv_sec)
        elapsed = difftime(end.tv_sec, start.tv_sec) + (end.tv_nsec-start.tv_nsec)/1e9;
    if(result == DC_BLOCKED)
    {
        s->blocked = 1;
        log_msg(LOG_ERR, "DC2 publication uncertain or store invalid, admissions blocked");
    }
    else if(result == DC_RETRY || result == DC_DELAYED)
    {
        s->skipped++;
        log_msg(LOG_WARNING, "DC2 maintenance deferred before publication");
    }
    else if(result == DC_PUBLISHED)
    {
        const struct dc_history *h = dc_view(s->dc);
        if(h && h->count <= before)
        {
            removed = before - h->count;
            s->published++;
            s->removed += removed;
            report_generation(s, h);
        }
        else
        {
            s->blocked = 1;
            log_msg(LOG_ERR, "DC2 lost after publication, admissions blocked");
        }
    }
    log_msg(result == DC_UNCHANGED ? LOG_DEBUG : LOG_INFO,
            "DC2 stage=gc result=%s removed=%zu elapsed_s=%.6f cycles=%" PRIu64
            " published=%" PRIu64 " total_removed=%" PRIu64 " skipped=%" PRIu64,
            s->blocked ? "blocked" : result == DC_PUBLISHED ? "published" :
            result == DC_UNCHANGED ? "unchanged" : result == DC_RETRY ?
            "prepare-failed" : "deferred", removed, elapsed, s->cycles,
            s->published, s->removed, s->skipped);
}

static const struct dc_history *
admission_view(struct replay_store *s)
{
    const struct dc_history *h = dc_view(s->dc);
    if(!h && !s->blocked)
    {
        s->blocked = 1;
        log_msg(LOG_ERR, "DC2 stage=admission error=identity line=0 state=blocked");
    }
    return h;
}

int
replay_time_ok(const fko_srv_options_t *opts, time_t stamp)
{
    struct replay_store *s = opts->digest_cache;
    const struct dc_history *h;
    struct dc_observation o;
    if(!s || !s->dc)
        return 1;
    h = admission_view(s);
    return !s->blocked && h && dc_sample(&s->clock, &o, false) &&
        dc_admit_time(&s->policy, h->floor, o.wall, stamp, true);
}

int
replay_register(fko_srv_options_t *opts, char *digest, time_t stamp)
{
    struct replay_store *s = opts->digest_cache;
    const struct dc_history *h;
    struct dc_observation o;
    struct dc_record r = {0};
    struct timespec start;
    struct dc_error error;
    int timed;
    size_t previous;
    if(!s || !s->dc)
        return add_replay(opts, digest);
    h = admission_view(s);
    if(!h || s->blocked || opts->test || !valid_digest(digest) ||
            !dc_sample(&s->clock, &o, false) || stamp <= h->floor ||
            !dc_bind_stamp(&r, stamp, stamp, s->policy.stable_profile))
        return SPA_MSG_DIGEST_CACHE_ERROR;
    memcpy(r.digest, digest, sizeof(r.digest));
    r.created = o.wall;
    r.src = opts->spa_pkt.packet_src_ip;
    r.dst = opts->spa_pkt.packet_dst_ip;
    r.sport = opts->spa_pkt.packet_src_port;
    r.dport = opts->spa_pkt.packet_dst_port;
    r.proto = opts->spa_pkt.packet_proto;
    timed = !clock_gettime(CLOCK_MONOTONIC, &start);
    previous = h->count;
    if(!dc_append_checked(s->dc, &r, &error))
    {
        s->blocked = dc_size(s->dc) < 0;
        log_msg(LOG_ERR, "DC2 stage=append error=%s line=0 state=%s elapsed_s=%.6f",
                error.kind, s->blocked ? "blocked" : "unchanged", elapsed_since(&start, timed));
        return SPA_MSG_DIGEST_CACHE_ERROR;
    }
    log_msg(LOG_DEBUG, "DC2 stage=append result=committed records=%zu bytes=%" PRId64
            " elapsed_s=%.6f", previous+1, dc_size(s->dc), elapsed_since(&start, timed));
    return SPA_MSG_SUCCESS;
}

static int
replay_file_cache_init(fko_srv_options_t *opts)
{
    const char *path = opts->config[CONF_DIGEST_FILE];
    int diagnostic = opts->exit_parse_digest_cache || opts->test;
    int first_start = 0;
    struct replay_store *s = opts->digest_cache;
    int fd = -1, ok = 0, result = -1, created = 0;
    struct stat st;
    FILE *fp;

    struct dc_policy policy;
    const char *failure = "path";
    if(!settings(opts, &policy) || (s && (s->dc != NULL) != policy.file_v2) ||
            (opts->migrate_digest && (policy.file_v2 || diagnostic || s ||
             opts->rotate_digest_cache)))
        return -1;
    if(opts->migrate_digest)
    {
        char tag[65];
        if(!profile_tag(opts, tag))
            return -1;
    }
    if(policy.file_v2 && !diagnostic)
        return activate(opts, policy);
    if(s)
    {
        /* HUP retains the validated owner and never repeats rotation. */
        opts->rotate_digest_cache = 0;
        if(!path || strcmp(s->path, path) || s->blocked)
            return -1;
        if(diagnostic)
            return opts->test && !opts->exit_parse_digest_cache ? s->count : -1;
        fd = cache_open(s->dir, s->name, O_RDONLY);
        ok = current_file(s, fd, s->file.st_size);
        if(fd >= 0 && close(fd))
            ok = 0;
        return ok ? s->count : -1;
    }
    if(!path || (diagnostic && opts->rotate_digest_cache))
    {
        if(policy.file_v2)
            log_msg(LOG_ERR, "DC2 stage=validate error=options line=0");
        return -1;
    }
    s = calloc(1, sizeof(*s));
    if(!s)
    {
        if(policy.file_v2)
            log_msg(LOG_ERR, "DC2 stage=validate error=allocation line=0");
        return -1;
    }
    s->lock = -1;
    s->dir = cache_dir(path, s->name);
    s->path = strdup(path);
    if(!s->path)
        failure = "allocation";
    if(s->dir < 0 || !s->path || strlen(s->name) > NAME_MAX-5)
        goto done;
    strcpy(s->lockname, s->name);
    strcat(s->lockname, ".lock");
    if(opts->migrate_digest && fstatat(s->dir, s->name, &st, AT_SYMLINK_NOFOLLOW))
        goto done;
    failure = "lock";
    s->lock = cache_open(s->dir, s->lockname, O_RDONLY);
    if(s->lock < 0 && errno == ENOENT && !diagnostic)
    {
        s->lock = cache_open(s->dir, s->lockname,
            O_RDWR | O_CREAT | O_EXCL);
        first_start = 1;
    }
    if(s->lock < 0)
    {
        if(!diagnostic || errno != ENOENT)
            goto done;
    }
    else if(!checked_file(s->dir, s->lockname, s->lock, &st) ||
            st.st_size)
        goto done;
    else if(flock(s->lock, (diagnostic ? LOCK_SH : LOCK_EX) | LOCK_NB))
    {
        failure = errno == EWOULDBLOCK ? "busy" : "lock";
        goto done;
    }

again:
    fd = cache_open(s->dir, s->name, (diagnostic ? O_RDONLY : O_RDWR));
    /* A surviving lock marks an established cache. Never silently
     * recreate missing history, including after a failed rotation. */
    if(fd < 0 && errno == ENOENT && first_start && !opts->rotate_digest_cache &&
            !opts->migrate_digest)
    {
        fd = cache_open(s->dir, s->name, O_RDWR | O_CREAT | O_EXCL);
        created = 1;
    }
    if(fd < 0 && errno == ENOENT && opts->test &&
            !opts->offline_pcap && !opts->exit_parse_digest_cache && s->lock < 0)
    {
        /* Offline tests may start with no cache and never append. */
        opts->digest_cache = s;
        return 0;
    }
    failure = "open";
    if(fd < 0)
        goto done;
    if(flock(fd, (diagnostic ? LOCK_SH : LOCK_EX) | LOCK_NB))
    {
        failure = errno == EWOULDBLOCK ? "busy" : "lock";
        goto done;
    }
    failure = "identity";
    if(!checked_file(s->dir, s->name, fd, &s->file))
        goto done;
    /* When no sidecar existed, keep the data lock and check again.
     * The first DC2 writer must also lock this inode before publication. */
    if(diagnostic && s->lock < 0 &&
            (!fstatat(s->dir, s->lockname, &st, AT_SYMLINK_NOFOLLOW) ||
             errno != ENOENT))
        goto done;
    if(created && (!write_record(fd, header, sizeof(header)-1) ||
                fsync(s->dir) || lseek(fd, 0, SEEK_SET) < 0 ||
                fstat(fd, &s->file)))
        goto done;
    if(policy.file_v2)
    {
        struct dc_history h = {0};
        struct dc_error error;
        if(dc_read_checked(fd, s->file.st_size, &h, &error))
        {
            if(!*h.profile)
                error = (struct dc_error){"unbound", 1};
            else if(!checked_file(s->dir, s->name, fd, &st) || st.st_size != s->file.st_size)
                error = (struct dc_error){"identity", 0};
            else if(!dc_options(&policy, h.floor, time(NULL)))
                error = (struct dc_error){"floor-or-time", 1};
            else
                result = (int)h.count;
        }
        if(result < 0)
        {
            dc_failure("validate", &error);
            failure = NULL;
        }
        dc_release(&h);
        goto done;
    }
    if(s->file.st_size > CACHE_LIMIT || !(fp = fdopen(fd, "r")))
        goto done;
    ok = read_records(s, fp) &&
        checked_file(s->dir, s->name, fd, &st) &&
        same_object(&s->file, &st) && s->file.st_size == st.st_size;
    if(ok && !diagnostic)
        ok = current_file(s, fd, st.st_size) && !fsync(fd) && !fsync(s->dir);
    if(ok && opts->migrate_digest)
        ok = convert(opts, s, fd);
    if(ok && opts->rotate_digest_cache)
    {
        ok = rotate_file(s, fd);
        if(fclose(fp))
            ok = 0;
        fd = -1;
        if(!ok)
            goto done;
        opts->rotate_digest_cache = 0;
        clear_nodes(s);
        goto again;
    }
    if(fclose(fp) || !ok)
    {
        fd = -1;
        goto done;
    }
    fd = -1;
    result = s->count;
    if(!opts->exit_parse_digest_cache && !opts->migrate_digest)
    {
        opts->digest_cache = s;
        return result;
    }
done:
    if(fd >= 0 && close(fd))
    {
        failure = "close";
        result = -1;
    }
    if(policy.file_v2 && result < 0 && failure)
        log_msg(LOG_ERR, "DC2 stage=validate error=%s line=0", failure);
    release_store(s);
    return result;
}
#else /* USE_FILE_CACHE */

/* Check for the existence of the replay dbm file, and create it if it does
 * not exist.  Returns the number of db entries or -1 on error.
*/
static int
replay_db_cache_init(fko_srv_options_t *opts)
{
#ifdef HAVE_LIBGDBM
    GDBM_FILE   rpdb;
#elif HAVE_LIBNDBM
    DBM        *rpdb;
    datum       db_ent;
#endif

    datum       db_key, db_next_key;
    int         db_count = 0;

#ifdef HAVE_LIBGDBM
    rpdb = gdbm_open(
        opts->config[CONF_DIGEST_DB_FILE], 512, GDBM_WRCREAT, S_IRUSR|S_IWUSR, 0
    );
#elif HAVE_LIBNDBM
    rpdb = dbm_open(
        opts->config[CONF_DIGEST_DB_FILE], O_RDWR|O_CREAT, S_IRUSR|S_IWUSR
    );
#endif

    if(!rpdb)
    {
        log_msg(LOG_ERR,
            "Unable to open digest cache file: '%s': %s",
            opts->config[CONF_DIGEST_DB_FILE],
            MY_DBM_STRERROR(errno)
        );

        return(-1);
    }

#ifdef HAVE_LIBGDBM
    db_key = gdbm_firstkey(rpdb);

    while (db_key.dptr != NULL)
    {
        db_count++;
        db_next_key = gdbm_nextkey(rpdb, db_key);
        free(db_key.dptr);
        db_key = db_next_key;
    }
#elif HAVE_LIBNDBM
    for (db_key = dbm_firstkey(rpdb); db_ent.dptr != NULL; db_key = dbm_nextkey(rpdb))
        db_count++;
#endif

    MY_DBM_CLOSE(rpdb);

    return(db_count);
}
#endif /* USE_FILE_CACHE */

#if USE_FILE_CACHE
static int
is_replay_file_cache(fko_srv_options_t *opts, char *digest)
{
    struct replay_store *s = opts->digest_cache;
    struct digest_cache_list *p;

    if(!s || s->blocked || !valid_digest(digest))
        return SPA_MSG_DIGEST_CACHE_ERROR;
    if(s->dc)
    {
        const struct dc_history *h = admission_view(s);
        size_t i;
        if(!h)
            return SPA_MSG_DIGEST_CACHE_ERROR;
        for(i = 0; i < h->count; i++)
            if(!constant_runtime_cmp(h->records[i].digest, digest, DIGEST_CHARS))
            {
                log_msg(LOG_WARNING, "DC2 replay detected");
                return SPA_MSG_REPLAY;
            }
        return SPA_MSG_SUCCESS;
    }
    for(p = s->head; p; p = p->next)
    {
        if(!constant_runtime_cmp(p->cache_info.digest, digest, DIGEST_CHARS))
        {
            replay_warning(opts, &p->cache_info);
            return SPA_MSG_REPLAY;
        }
    }
    return SPA_MSG_SUCCESS;
}

static int
add_replay_file_cache(fko_srv_options_t *opts, char *digest)
{
    struct replay_store *s = opts->digest_cache;
    digest_cache_info_t info = {0};
    struct digest_cache_list *node;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN], line[256];
    int n, fd, ok;

    if(opts->test || opts->exit_parse_digest_cache || !s || s->dc || s->blocked ||
            !valid_digest(digest))
        return SPA_MSG_DIGEST_CACHE_ERROR;
    if(s->count >= ENTRY_LIMIT)
    {
        log_msg(LOG_ERR, "Digest cache entry limit reached");
        return SPA_MSG_DIGEST_CACHE_ERROR;
    }
    info.digest = digest;
    info.proto = opts->spa_pkt.packet_proto;
    info.src_ip = opts->spa_pkt.packet_src_ip;
    info.dst_ip = opts->spa_pkt.packet_dst_ip;
    info.src_port = opts->spa_pkt.packet_src_port;
    info.dst_port = opts->spa_pkt.packet_dst_port;
    info.created = time(NULL);
    if(info.created < 0 ||
            !inet_ntop(AF_INET, &info.src_ip, src, sizeof(src)) ||
            !inet_ntop(AF_INET, &info.dst_ip, dst, sizeof(dst)))
        return SPA_MSG_DIGEST_CACHE_ERROR;
    n = snprintf(line, sizeof(line), "%s %u %s %u %s %u %" PRId64 "\n",
        digest, (unsigned)info.proto, src, (unsigned)info.src_port,
        dst, (unsigned)info.dst_port, (int64_t)info.created);
    if(n <= 0 || (size_t)n >= sizeof(line) || s->file.st_size > CACHE_LIMIT-n)
    {
        log_msg(LOG_ERR, "Digest cache record or file exceeds the size limit");
        return SPA_MSG_DIGEST_CACHE_ERROR;
    }
    node = make_node(&info);
    if(!node)
        return SPA_MSG_DIGEST_CACHE_ERROR;

    fd = cache_open(s->dir, s->name, O_WRONLY | O_APPEND);
    ok = fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB) &&
        current_file(s, fd, s->file.st_size) &&
        write_record(fd, line, (size_t)n) &&
        current_file(s, fd, s->file.st_size+n);
    if(fd >= 0 && close(fd))
        ok = 0;
    if(!ok)
    {
        /* Do not retry an ambiguous write or grant more requests. Keep
         * servicing existing firewall timers until operator recovery. */
        s->blocked = 1;
        free(node->cache_info.digest);
        free(node);
        log_msg(LOG_ERR, "Digest commit failed. New access blocked until verified restart");
        return SPA_MSG_DIGEST_CACHE_ERROR;
    }
    s->file.st_size += n;
    node->next = s->head;
    s->head = node;
    s->count++;
    return SPA_MSG_SUCCESS;
}
#endif /* USE_FILE_CACHE */

#if !USE_FILE_CACHE
static int
is_replay_dbm_cache(fko_srv_options_t *opts, char *digest)
{
#ifdef HAVE_LIBGDBM
    GDBM_FILE   rpdb;
#elif HAVE_LIBNDBM
    DBM        *rpdb;
#endif
    datum       db_key, db_ent;

    int         digest_len, res = SPA_MSG_SUCCESS;

    digest_len = strlen(digest);

    db_key.dptr = digest;
    db_key.dsize = digest_len;

    /* Check the db for the key
    */
#ifdef HAVE_LIBGDBM
    rpdb = gdbm_open(
         opts->config[CONF_DIGEST_DB_FILE], 512, GDBM_WRCREAT, S_IRUSR|S_IWUSR, 0
    );
#elif HAVE_LIBNDBM
    rpdb = dbm_open(opts->config[CONF_DIGEST_DB_FILE], O_RDWR, 0);
#endif

    if(!rpdb)
    {
        log_msg(LOG_WARNING, "Error opening digest_cache: '%s': %s",
            opts->config[CONF_DIGEST_DB_FILE],
            MY_DBM_STRERROR(errno)
        );

        return(SPA_MSG_DIGEST_CACHE_ERROR);
    }

    db_ent = MY_DBM_FETCH(rpdb, db_key);

    /* If the datum is not null, we have a match.  Otherwise, we add
    * this entry to the cache.
    */
    if(db_ent.dptr != NULL)
    {
        replay_warning(opts, (digest_cache_info_t *)db_ent.dptr);

        /* Save it back to the digest cache
        */
        if(MY_DBM_STORE(rpdb, db_key, db_ent, MY_DBM_REPLACE) != 0)
            log_msg(LOG_WARNING, "Error updating entry in digest_cache: '%s': %s",
                opts->config[CONF_DIGEST_DB_FILE],
                MY_DBM_STRERROR(errno)
            );

#ifdef HAVE_LIBGDBM
        free(db_ent.dptr);
#endif
        res = SPA_MSG_REPLAY;
    }

    MY_DBM_CLOSE(rpdb);

    return(res);
}

static int
add_replay_dbm_cache(fko_srv_options_t *opts, char *digest)
{
#ifdef HAVE_LIBGDBM
    GDBM_FILE   rpdb;
#elif HAVE_LIBNDBM
    DBM        *rpdb;
#endif
    datum       db_key, db_ent;

    int         digest_len, res = SPA_MSG_SUCCESS;

    digest_cache_info_t dc_info;

    digest_len = strlen(digest);

    db_key.dptr = digest;
    db_key.dsize = digest_len;

    /* Check the db for the key
    */
#ifdef HAVE_LIBGDBM
    rpdb = gdbm_open(
         opts->config[CONF_DIGEST_DB_FILE], 512, GDBM_WRCREAT, S_IRUSR|S_IWUSR, 0
    );
#elif HAVE_LIBNDBM
    rpdb = dbm_open(opts->config[CONF_DIGEST_DB_FILE], O_RDWR, 0);
#endif

    if(!rpdb)
    {
        log_msg(LOG_WARNING, "Error opening digest_cache: '%s': %s",
            opts->config[CONF_DIGEST_DB_FILE],
            MY_DBM_STRERROR(errno)
        );

        return(SPA_MSG_DIGEST_CACHE_ERROR);
    }

    db_ent = MY_DBM_FETCH(rpdb, db_key);

    /* If the datum is null, we have a new entry.
    */
    if(db_ent.dptr == NULL)
    {
        /* This is a new SPA packet that needs to be added to the cache.
        */
        dc_info.src_ip   = opts->spa_pkt.packet_src_ip;
        dc_info.dst_ip   = opts->spa_pkt.packet_dst_ip;
        dc_info.src_port = opts->spa_pkt.packet_src_port;
        dc_info.dst_port = opts->spa_pkt.packet_dst_port;
        dc_info.proto    = opts->spa_pkt.packet_proto;
        dc_info.created  = time(NULL);
        dc_info.first_replay = dc_info.last_replay = dc_info.replay_count = 0;

        db_ent.dsize    = sizeof(digest_cache_info_t);
        db_ent.dptr     = (char*)&(dc_info);

        if(MY_DBM_STORE(rpdb, db_key, db_ent, MY_DBM_INSERT) != 0)
        {
            log_msg(LOG_WARNING, "Error adding entry digest_cache: %s",
                MY_DBM_STRERROR(errno)
            );

            res = SPA_MSG_DIGEST_CACHE_ERROR;
        }

        res = SPA_MSG_SUCCESS;
    }
    else
        res = SPA_MSG_DIGEST_CACHE_ERROR;

    MY_DBM_CLOSE(rpdb);

    return(res);
}
#endif /* USE_FILE_CACHE */
#endif /* !NO_DIGEST_CACHE */

int
replay_cache_init(fko_srv_options_t *opts)
{
    if(opts->offline_pcap && (!opts->test || opts->rotate_digest_cache ||
            opts->migrate_digest || opts->export_v1))
        return -1;
#if !USE_FILE_CACHE
    if(opts->offline_pcap)
        return -1;
#endif
#ifdef NO_DIGEST_CACHE
    (void)opts;
    return(-1);
#else

#if USE_FILE_CACHE
    return replay_file_cache_init(opts);
#else
    if(opts->rotate_digest_cache)
        rotate_digest_cache_file(opts);
    return replay_db_cache_init(opts);
#endif

#endif /* NO_DIGEST_CACHE */
}

int
add_replay(fko_srv_options_t *opts, char *digest)
{
#ifdef NO_DIGEST_CACHE
    (void)opts;
    (void)digest;
    return(-1);
#else

    if(digest == NULL)
    {
        log_msg(LOG_WARNING, "NULL digest passed into add_replay()");
        return(SPA_MSG_DIGEST_CACHE_ERROR);
    }

#if USE_FILE_CACHE
    return add_replay_file_cache(opts, digest);
#else
    return add_replay_dbm_cache(opts, digest);
#endif
#endif /* NO_DIGEST_CACHE */
}

/* Take an fko context, pull the digest and use it as the key to check the
 * replay db (digest cache).
*/
int
is_replay(fko_srv_options_t *opts, char *digest)
{
#ifdef NO_DIGEST_CACHE
    (void)opts;
    (void)digest;
    return(-1);
#else

#if USE_FILE_CACHE
    return is_replay_file_cache(opts, digest);
#else
    return is_replay_dbm_cache(opts, digest);
#endif
#endif /* NO_DIGEST_CACHE */
}

/***EOF***/
