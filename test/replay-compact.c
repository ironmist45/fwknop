// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache_file.h"
#include "replay_cache_v2.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef NDEBUG
#error "Compaction tests require assertions"
#endif

static bool
confirm(void *arg)
{
    return !arg;
}

static const struct dc_policy policy = {120, 241, 60, true, true, true, true, false, true};
static const struct dc_observation now = {1000, 940, 200, 140, true, true, true};
static char path[PATH_MAX];
static unsigned alloc_fail, allocations;
static int writer = -1;
static enum fault {
    NORMAL, ZERO, FULL, FILE_SYNC, CLOSE, READ, BAD_DATA, RENAME,
    DIR_SYNC, SHORT_IO, INTERRUPT, LOST, AFTER_RENAME, STOP_FILE,
    STOP_RENAME, STOP_DIR, STOP_APPEND
} fault;

void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);
void *__real_realloc(void *, size_t);
ssize_t __real_write(int, const void *, size_t);
ssize_t __real_read(int, void *, size_t);
int __real_close(int);
int __real_fsync(int);
int __real_renameat(int, const char *, int, const char *);

void *
__wrap_malloc(size_t n)
{
    return ++allocations == alloc_fail ? NULL : __real_malloc(n);
}

void *
__wrap_calloc(size_t n, size_t len)
{
    return ++allocations == alloc_fail ? NULL : __real_calloc(n, len);
}

void *
__wrap_realloc(void *p, size_t n)
{
    return ++allocations == alloc_fail ? NULL : __real_realloc(p, n);
}

ssize_t
__wrap_write(int fd, const void *b, size_t n)
{
    writer = fd;
    if(fault == ZERO)
        return 0;
    if(fault == FULL && (((const char *)b)[0] == 'L' || ((const char *)b)[0] == 'N'))
    {
        errno = ENOSPC;
        return -1;
    }
    if(fault == INTERRUPT)
    {
        fault = SHORT_IO;
        errno = EINTR;
        return -1;
    }
    return __real_write(fd, b, fault == SHORT_IO && n > 3 ? 3 : n);
}

ssize_t
__wrap_read(int fd, void *b, size_t n)
{
    ssize_t rc;
    if(fault == READ)
    {
        errno = EIO;
        return -1;
    }
    rc = __real_read(fd, b, fault == SHORT_IO && n > 5 ? 5 : n);
    if(rc > 0 && fault == BAD_DATA)
        ((char *)b)[0] ^= 1;
    return rc;
}

int
__wrap_close(int fd)
{
    int rc = __real_close(fd);
    if(fd == writer)
    {
        writer = -1;
        if(fault == CLOSE)
        {
            errno = EIO;
            return -1;
        }
    }
    return rc;
}

int
__wrap_fsync(int fd)
{
    struct stat st;
    int rc;
    assert(!fstat(fd, &st));
    if(fault == (S_ISDIR(st.st_mode) ? DIR_SYNC : FILE_SYNC))
    {
        errno = EIO;
        return -1;
    }
    rc = __real_fsync(fd);
    if(!rc && ((S_ISDIR(st.st_mode) && fault == STOP_DIR) ||
                (S_ISREG(st.st_mode) && (fault == STOP_FILE || fault == STOP_APPEND))))
        _exit(77);
    if(fault == LOST && S_ISREG(st.st_mode))
        assert(!rename("cache", "displaced"));
    return rc;
}

int
__wrap_renameat(int a, const char *b, int c, const char *d)
{
    int rc;
    if(fault == RENAME)
    {
        errno = EIO;
        return -1;
    }
    rc = __real_renameat(a, b, c, d);
    if(!rc && fault == STOP_RENAME)
        _exit(77);
    if(!rc && fault == AFTER_RENAME)
    {
        errno = EIO;
        return -1;
    }
    return rc;
}

static struct dc_record
row(char ch, int64_t stamp)
{
    struct dc_record r = { .created = 700, .stamp = stamp, .proto = 17 };
    memset(r.digest, ch, 42);
    r.digest[42] = 'A';
    return r;
}

static void
seed(void)
{
    struct dc_history h = { .generation = 7, .floor = 100, .base_l = 1, .base_n = 2 };
    struct dc_record rows[] = {row('A',879), row('B',DC_NONE), row('C',880),
        row('D',1030), row('E',400)};
    char line[DC_LINE];
    size_t i, n;
    FILE *fp;
    assert(!unlink(path) || errno == ENOENT);
    fp = fopen(path, "wx");
    assert(fp);
    n = dc_header(line, &h);
    assert(n && fwrite(line, 1, n, fp) == n);
    for(i = 0; i < 5; i++)
    {
        n = dc_entry(line, i+1, rows+i);
        assert(n && fwrite(line, 1, n, fp) == n);
    }
    assert(!fclose(fp));
}

static void
check(struct dc_store *s, int generation, int appended)
{
    const struct dc_history *h = dc_view(s);
    const char *ids = generation == 7 ? "ABCDEF" : "BCDF";
    size_t i;
    assert(h && h->generation == (uint64_t)generation);
    assert(h->floor == (generation == 7 ? 100 : 879));
    assert(h->count == (generation == 7 ? 5u : 3u) + appended);
    assert(h->base_l == 1 && h->base_n == 2);
    for(i = 0; i < h->count; i++)
        assert(h->records[i].digest[0] == ids[i]);
}

static void
same_file(const struct stat *before)
{
    struct stat after;
    assert(!stat(path, &after));
    assert(after.st_ino == before->st_ino && after.st_size == before->st_size);
    assert(after.st_mtim.tv_sec == before->st_mtim.tv_sec);
    assert(after.st_mtim.tv_nsec == before->st_mtim.tv_nsec);
}

static void
import_append_faults(void)
{
    struct dc_store *s;
    struct dc_error error;
    struct dc_record extra = row('F', 990);
    struct stat before;
    unsigned i, total;
    const enum fault errors[] = {ZERO, FULL, FILE_SYNC, CLOSE};
    seed();
    assert(!stat(path, &before));
    allocations = 0;
    s = dc_open(path);
    total = allocations;
    assert(s && total >= 4);
    dc_close(s);
    for(i = 1; i <= total; i++)
    {
        allocations = 0;
        alloc_fail = i;
        assert(!dc_open_checked(path, &error));
        alloc_fail = 0;
        assert(error.kind && !strcmp(error.kind, "allocation"));
        same_file(&before);
    }
    fault = READ;
    assert(!dc_open_checked(path, &error) && !strcmp(error.kind, "read"));
    fault = NORMAL;
    s = dc_open(path);
    assert(s);
    allocations = 0;
    alloc_fail = 1;
    assert(!dc_append_checked(s, &extra, &error));
    assert(!strcmp(error.kind, "allocation") && dc_size(s) >= 0);
    alloc_fail = 0;
    same_file(&before);
    check(s, 7, 0);
    fault = INTERRUPT;
    assert(dc_append(s, &extra));
    fault = NORMAL;
    dc_close(s);
    s = dc_open(path);
    check(s, 7, 1);
    dc_close(s);
    for(i = 0; i < sizeof(errors)/sizeof(errors[0]); i++)
    {
        seed();
        s = dc_open(path);
        assert(s);
        fault = errors[i];
        assert(!dc_append_checked(s, &extra, &error));
        assert(!strcmp(error.kind, errors[i] == FILE_SYNC ? "fsync" :
                    errors[i] == CLOSE ? "close" : "write"));
        assert(dc_size(s) < 0);
        fault = NORMAL;
        assert(!dc_view(s) && !dc_append(s, &extra));
        dc_close(s);
        s = dc_open(path);
        check(s, 7, errors[i] == FILE_SYNC || errors[i] == CLOSE);
        dc_close(s);
    }
    puts("[PASS] F04 append failure classes and blocked state");
    puts("[PASS] T21 DC2 import allocation, read and append failure recovery");
}

static void
publication(void)
{
    struct dc_store *s;
    struct dc_record extra = row('F', 990);
    struct dc_observation t = now;
    struct stat a, b;
    unsigned total, i;
    seed();
    s = dc_open(path);
    check(s, 7, 0);
    assert(!dc_open(path) && !stat(path, &a));
    t.synchronized = false;
    assert(dc_compact(s, &policy, &t, confirm, NULL) == DC_DELAYED);
    same_file(&a);
    assert(dc_compact(s, &policy, &now, confirm, s) == DC_DELAYED);
    same_file(&a);
    fault = INTERRUPT;
    allocations = 0;
    assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_PUBLISHED);
    total = allocations;
    assert(total >= 4 && fault == SHORT_IO);
    fault = NORMAL;
    check(s, 8, 0);
    assert(!stat(path, &b) && a.st_ino != b.st_ino && (b.st_mode & 07777) == 0600);
    assert(!dc_open(path));
    assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_UNCHANGED);
    same_file(&b);
    assert(dc_append(s, &extra) && !dc_append(s, &extra));
    dc_close(s);
    s = dc_open(path);
    check(s, 8, 1);
    dc_close(s);
    for(i = 1; i <= total; i++)
    {
        seed();
        s = dc_open(path);
        assert(s && !stat(path, &a));
        allocations = 0;
        alloc_fail = i;
        assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_RETRY);
        alloc_fail = 0;
        same_file(&a);
        check(s, 7, 0);
        dc_close(s);
    }
    puts("[PASS] DC2 exact selection, no-op, append, restart and allocation failures");
}

static void
empty_generation(void)
{
    char line[DC_LINE], collision[64];
    struct dc_history h = { .generation = 1, .floor = DC_NONE };
    struct dc_record old = row('G', 870), fresh = row('H', 995);
    const struct dc_history *view;
    struct dc_store *s;
    struct stat st;
    size_t n = dc_header(line, &h);
    FILE *fp = fopen(path, "w");
    assert(fp && n && fwrite(line, 1, n, fp) == n && !fclose(fp));
    snprintf(collision, sizeof(collision), ".dc2-%ld-0", (long)getpid());
    fp = fopen(collision, "wx");
    assert(fp && fputs("untouched", fp) >= 0 && !fclose(fp));
    s = dc_open(path);
    assert(s && dc_append(s, &old));
    assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_PUBLISHED);
    dc_close(s);
    assert(!stat(collision, &st) && st.st_size == 9 && !unlink(collision));
    s = dc_open(path);
    view = dc_view(s);
    assert(view && !view->count && view->floor == 870 && view->generation == 2);
    assert(!dc_admit_time(&policy, view->floor, 870, 870, true));
    assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_UNCHANGED);
    assert(dc_append(s, &fresh));
    dc_close(s);
    s = dc_open(path);
    view = dc_view(s);
    assert(view && view->count == 1 && view->floor == 870);
    assert(!strcmp(view->records[0].digest, fresh.digest));
    dc_close(s);
    puts("[PASS] Empty generation, preserved floor and temporary name collision");
}

static void
failures(void)
{
    enum fault f;
    struct dc_store *s;
    struct stat before;
    struct dc_record extra = row('F', 990);
    for(f = ZERO; f <= RENAME; f++)
    {
        seed();
        s = dc_open(path);
        assert(s && !stat(path, &before));
        fault = f;
        assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_RETRY);
        fault = NORMAL;
        same_file(&before);
        check(s, 7, 0);
        assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_PUBLISHED);
        dc_close(s);
    }
    for(f = DIR_SYNC; f <= AFTER_RENAME; f++)
    {
        if(f == SHORT_IO || f == INTERRUPT)
            continue;
        seed();
        s = dc_open(path);
        assert(s);
        fault = f;
        assert(dc_compact(s, &policy, &now, confirm, NULL) == DC_BLOCKED);
        fault = NORMAL;
        assert(!dc_view(s) && !dc_append(s, &extra));
        dc_close(s);
        if(f == LOST)
        {
            assert(!dc_open(path));
            assert(!rename("displaced", "cache"));
        }
        s = dc_open(path);
        check(s, f == LOST ? 7 : 8, 0);
        dc_close(s);
    }
    seed();
    s = dc_open(path);
    fault = FILE_SYNC;
    assert(!dc_append(s, &extra));
    fault = NORMAL;
    assert(s && !dc_view(s));
    dc_close(s);
    puts("[PASS] DC2 I/O failures, candidate corruption, uncertain publication and recovery");
}

static void
interruptions(void)
{
    enum fault f;
    for(f = STOP_FILE; f <= STOP_APPEND; f++)
    {
        struct dc_store *s;
        int status;
        pid_t pid;
        seed();
        pid = fork();
        assert(pid >= 0);
        if(!pid)
        {
            struct dc_record extra = row('F', 990);
            s = dc_open(path);
            assert(s);
            fault = f;
            if(f == STOP_APPEND)
                dc_append(s, &extra);
            else
                dc_compact(s, &policy, &now, confirm, NULL);
            _exit(1);
        }
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 77);
        s = dc_open(path);
        check(s, f == STOP_FILE || f == STOP_APPEND ? 7 : 8, f == STOP_APPEND);
        dc_close(s);
    }
    puts("[PASS] DC2 writer exit after file sync, rename, directory sync and append sync");
}

int
main(int argc, char **argv)
{
    struct dc_store *s;
    assert(argc == 2 && !chdir(argv[1]));
    umask(077);
    assert(getcwd(path, sizeof(path)) && strlen(path)+7 < sizeof(path));
    strcat(path, "/cache");
    assert(!dc_open(path));
    seed();
    assert(!link("cache", "other") && !dc_open(path) && !unlink("other"));
    assert(!rename("cache", "other") && !symlink("other", "cache"));
    assert(!dc_open(path) && !unlink("cache") && !rename("other", "cache"));
    assert(!chmod(path, 0644) && !dc_open(path) && !chmod(path, 0600));
    s = dc_open(path);
    assert(s && !unlink("cache.lock") && !dc_view(s));
    dc_close(s);
    import_append_faults();
    publication();
    empty_generation();
    failures();
    interruptions();
    puts("PASS B5-04.2 atomic DC2 compaction");
    return 0;
}
