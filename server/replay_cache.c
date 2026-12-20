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
#ifdef NO_DIGEST_CACHE
    log_msg(LOG_WARNING, "Digest cache not supported. Nothing to rotate.");
#else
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
#endif /* NO_DIGEST_CACHE */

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
#define CACHE_FLAGS (O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
#define CACHE_LIMIT (64 * 1024 * 1024)
#define ENTRY_LIMIT 500000
#define DIGEST_CHARS 43
static const char header[] =
    "# <digest> <proto> <src_ip> <src_port> <dst_ip> <dst_port> <time>\n";

struct replay_store {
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

/* A daemon can have closed stdio. Keep logging and command redirection
 * away from both the lock and the data stream. */
static int
cache_open(int dir, const char *name, int flags)
{
    int fd = openat(dir, name, flags | CACHE_FLAGS, 0600);
    if(fd >= 0 && fd <= STDERR_FILENO)
    {
        int high = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO+1);
        int saved = errno;
        if(close(fd) && high >= 0)
        {
            close(high);
            return -1;
        }
        errno = saved;
        return high;
    }
    return fd;
}

/* Do not follow symlinks. Linux /var/run is an alias for /run.
 * Permit a sticky root-owned ancestor such as /tmp, never as the parent.
 */
static int
cache_dir(const char *path, char *name)
{
    char buf[PATH_MAX], *part, *next;
    struct stat st;
    int fd, child;

    if(!path || *path != '/' || strlen(path) >= sizeof(buf))
        return -1;
    if(!strncmp(path, "/var/run/", 9))
        path += 4;
    strcpy(buf, path);
    fd = cache_open(AT_FDCWD, "/", O_RDONLY | O_DIRECTORY);
    for(part = buf + 1; fd >= 0; part = next + 1)
    {
        next = strchr(part, '/');
        if(next)
            *next = '\0';
        if(!*part || !strcmp(part, ".") || !strcmp(part, "..") ||
                strlen(part) > NAME_MAX || fstat(fd, &st) ||
                (st.st_uid != 0 && st.st_uid != geteuid()) ||
                ((st.st_mode & 0022) &&
                 !(next && st.st_uid == 0 && (st.st_mode & S_ISVTX))))
        {
            close(fd);
            return -1;
        }
        if(!next)
        {
            strcpy(name, part);
            return fd;
        }
        child = cache_open(fd, part, O_RDONLY | O_DIRECTORY);
        close(fd);
        fd = child;
    }
    return -1;
}

static int
same_object(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int
checked_file(int dir, const char *name, int fd, struct stat *st)
{
    struct stat named;

    return fd >= 0 && !fstat(fd, st) && S_ISREG(st->st_mode) &&
        st->st_nlink == 1 && (st->st_mode & 07777) == 0600 &&
        st->st_uid == geteuid() && st->st_gid == getegid() &&
        !fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) &&
        same_object(st, &named);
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
        return -1;
    s = calloc(1, sizeof(*s));
    if(!s)
        return -1;
    s->lock = -1;
    s->dir = cache_dir(path, s->name);
    s->path = strdup(path);
    if(s->dir < 0 || !s->path || strlen(s->name) > NAME_MAX-5)
        goto done;
    strcpy(s->lockname, s->name);
    strcat(s->lockname, ".lock");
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
            st.st_size || flock(s->lock, (diagnostic ? LOCK_SH : LOCK_EX) | LOCK_NB))
        goto done;

again:
    fd = cache_open(s->dir, s->name, (diagnostic ? O_RDONLY : O_RDWR));
    /* A surviving lock marks an established cache. Never silently
     * recreate missing history, including after a failed rotation. */
    if(fd < 0 && errno == ENOENT && first_start && !opts->rotate_digest_cache)
    {
        fd = cache_open(s->dir, s->name, O_RDWR | O_CREAT | O_EXCL);
        created = 1;
    }
    if(fd < 0 && errno == ENOENT && opts->test &&
            !opts->exit_parse_digest_cache && s->lock < 0)
    {
        /* Offline tests may start with no cache and never append. */
        opts->digest_cache = s;
        return 0;
    }
    if(fd < 0 || flock(fd, (diagnostic ? LOCK_SH : LOCK_EX) | LOCK_NB) ||
            !checked_file(s->dir, s->name, fd, &s->file))
        goto done;
    if(created && (!write_record(fd, header, sizeof(header)-1) ||
                fsync(s->dir) || lseek(fd, 0, SEEK_SET) < 0 ||
                fstat(fd, &s->file)))
        goto done;
    if(s->file.st_size > CACHE_LIMIT || !(fp = fdopen(fd, "r")))
        goto done;
    ok = read_records(s, fp) &&
        checked_file(s->dir, s->name, fd, &st) &&
        same_object(&s->file, &st) && s->file.st_size == st.st_size;
    if(ok && !diagnostic)
        ok = current_file(s, fd, st.st_size) && !fsync(fd) && !fsync(s->dir);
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
    if(!opts->exit_parse_digest_cache)
    {
        opts->digest_cache = s;
        return result;
    }
done:
    if(fd >= 0)
        close(fd);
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
#ifdef NO_DIGEST_CACHE
    return(-1);
#else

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
#endif /* NO_DIGEST_CACHE */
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

    if(opts->test || opts->exit_parse_digest_cache || !s || s->blocked ||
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
#ifdef NO_DIGEST_CACHE
    return 0;
#else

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
#endif /* NO_DIGEST_CACHE */
}

static int
add_replay_dbm_cache(fko_srv_options_t *opts, char *digest)
{
#ifdef NO_DIGEST_CACHE
    return 0;
#else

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
#endif /* NO_DIGEST_CACHE */
}
#endif /* USE_FILE_CACHE */

int
replay_cache_init(fko_srv_options_t *opts)
{
#ifdef NO_DIGEST_CACHE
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
