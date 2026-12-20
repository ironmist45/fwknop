/* Linux file-cache regression harness. Run only in a fresh private directory.
 * No packet capture, firewall calls or access to the system configuration.
 */
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "../server/incoming_spa.c"

#ifdef NDEBUG
#error "Assertions are required"
#endif

#define D "ybbYzHw4QMLd3rAlifxSAIedifnchUyuU0NW02hC6Zs"
#define E "YuoJRQDtKF7EdnA8JGCsVa5YsLu1az/oPeBTJ7J6Qws"
#define ROW D " 17 127.0.0.1 37246 127.0.0.1 62201 2147483648\n"

static int sync_fail, close_fail, write_fault, read_fault, alloc_fault;
static time_t now = 2147483649LL;
static char path[4096];

void log_msg(int level, char *format, ...)
{
    (void)level;
    (void)format;
}

time_t __wrap_time(time_t *t)
{
    if(t)
        *t = now;
    return now;
}

int __real_fsync(int);
int __wrap_fsync(int fd)
{
    struct stat st;
    assert(fstat(fd, &st) == 0);
    if(sync_fail == (S_ISDIR(st.st_mode) ? 2 : 1))
    {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

int __real_close(int);
int __wrap_close(int fd)
{
    int append = fcntl(fd, F_GETFL) & O_APPEND;
    int rc = __real_close(fd);
    if(close_fail && append)
    {
        errno = EIO;
        return -1;
    }
    return rc;
}

ssize_t __real_write(int, const void *, size_t);
ssize_t __wrap_write(int fd, const void *buf, size_t n)
{
    switch(write_fault)
    {
        case 1: write_fault = 2; errno = EINTR; return -1;
        case 2: write_fault = 0; return __real_write(fd, buf, n/2);
        case 3: return 0;
        case 4: write_fault = 5; return __real_write(fd, buf, n/2);
        case 5: errno = ENOSPC; return -1;
    }
    return __real_write(fd, buf, n);
}

int __real_fgetc(FILE *);
int __wrap_fgetc(FILE *fp)
{
    if(read_fault && --read_fault == 0)
        return EOF;
    return __real_fgetc(fp);
}

void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t n, size_t size)
{
    if(alloc_fault && --alloc_fault == 0)
        return NULL;
    return __real_calloc(n, size);
}

static int
fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int count = 0;
    assert(d);
    while(readdir(d))
        count++;
    assert(!closedir(d));
    return count;
}

static void
save(const char *data, size_t size)
{
    FILE *fp = fopen(path, "wb");
    assert(fp && fwrite(data, 1, size, fp) == size && !fclose(fp));
}

#define SAVE(data) save(data, sizeof(data)-1)

int
main(int argc, char **argv)
{
    fko_srv_options_t o = {0}, other = {0};
    spa_data_t spa = {0};
    int i, initial = fds(), registered = 0, result = 0;
    struct stat st;
    const char *bad[] = {
        "", "  \n", "invalid\n", ROW "incomplete", ROW "bad\n", "# unknown\n",
        D " 256 127.0.0.1 0 127.0.0.1 1 10\n",
        D " 17 127.0.0.1 65536 127.0.0.1 1 10\n",
        D " 17 invalid 0 127.0.0.1 1 10\n",
        D " 17 127.0.0.1 0 127.0.0.1 1 9223372036854775808\n",
        D " 17 127.0.0.1 0 127.0.0.1 1 1 extra\n",
        ROW D " 17 127.0.0.1 0 127.0.0.1 1 10\n", NULL
    };

    assert(argc == 2 && argv[1][0] == '/');
    umask(0077);
    assert(!mkdir(argv[1], 0700) && !chdir(argv[1]));
    assert(strlen(argv[1])+7 < sizeof(path));
    strcpy(path, argv[1]);
    strcat(path, "/cache");
    o.config[CONF_DIGEST_FILE] = other.config[CONF_DIGEST_FILE] = path;
    o.config[CONF_ENABLE_DIGEST_PERSISTENCE] = "Y";
    o.config[CONF_ENABLE_SPA_PACKET_AGING] = "Y";
    o.exit_parse_digest_cache = 1;
    assert(replay_cache_init(&o) < 0 && !o.digest_cache);
    assert(access(path, F_OK) && access("cache.lock", F_OK));
    SAVE(ROW ROW);
    assert(replay_cache_init(&o) == 2 && !o.digest_cache);
    o.rotate_digest_cache = 1;
    assert(replay_cache_init(&o) < 0 && access("cache-old", F_OK));
    o.rotate_digest_cache = 0;
    for(i = 1; i <= 4; i++)
    {
        alloc_fault = i;
        assert(replay_cache_init(&o) < 0 && !o.digest_cache);
        alloc_fault = 0;
    }
    read_fault = sizeof(ROW)+1;
    assert(replay_cache_init(&o) < 0 && !read_fault);
    for(i = 0; bad[i]; i++)
    {
        save(bad[i], strlen(bad[i]));
        assert(replay_cache_init(&o) < 0 && !o.digest_cache);
    }
    SAVE(ROW "\0" ROW);
    assert(replay_cache_init(&o) < 0);
    SAVE(ROW);
    assert(!chmod(path, 0644) && replay_cache_init(&o) < 0);
    assert(!chmod(path, 0600) && !link(path, "other"));
    assert(replay_cache_init(&o) < 0);
    assert(!unlink(path) && !symlink("other", path));
    assert(replay_cache_init(&o) < 0 && !unlink(path) && !unlink("other"));
    assert(fds() == initial);
    puts("[PASS] read-only validation, malformed input, allocation, read and path failures");

    o.exit_parse_digest_cache = 0;
    o.test = 1;
    assert(!replay_cache_init(&o) && access(path, F_OK));
    free_replay_list(&o);
    o.test = 0;
    write_fault = 1;
    assert(!replay_cache_init(&o) && !write_fault);
    alloc_fault = 1;
    assert(add_replay(&o, D) != SPA_MSG_SUCCESS && !alloc_fault);
    assert(is_replay(&o, D) == SPA_MSG_SUCCESS);
    assert(!stat(path, &st) && (st.st_mode & 0777) == 0600);
    assert(replay_cache_init(&other) < 0);
    other.exit_parse_digest_cache = 1;
    assert(replay_cache_init(&other) < 0);
    other.exit_parse_digest_cache = 0;
    write_fault = 1;
    assert(add_replay_cache(&o, &spa, D, &registered, 1, &result));
    assert(registered && !write_fault);
    assert(add_replay_cache(&o, &spa, D, &registered, 2, &result));
    assert(is_replay(&o, D) == SPA_MSG_REPLAY);
    assert(is_replay(&o, E) == SPA_MSG_SUCCESS);
    for(i = 0; i < 100; i++)
    {
        o.rotate_digest_cache = 1;
        assert(replay_cache_init(&o) == 1 && !o.rotate_digest_cache);
        assert(is_replay(&o, D) == SPA_MSG_REPLAY);
    }
    free_replay_list(&o);
    free_replay_list(&o);
    assert(!o.digest_cache && fds() == initial);
    assert(replay_cache_init(&o) == 1 && is_replay(&o, D) == SPA_MSG_REPLAY);
    free_replay_list(&o);
    o.rotate_digest_cache = 1;
    assert(!replay_cache_init(&o) && !access("cache-old", F_OK));
    free_replay_list(&o);
    o.rotate_digest_cache = 1;
    assert(replay_cache_init(&o) < 0);
    o.rotate_digest_cache = 0;
    puts("[PASS] creation, lock, append, restart, 100 owner reuses, rotation, double free guard");

    o.max_spa_packet_age = 120;
    for(i = -121; i <= 121; i++)
    {
        spa.timestamp = now+i;
        assert(check_pkt_age(&o, &spa, 1) == (abs(i) <= 120));
    }
    spa.timestamp = now + 4294967296LL;
    assert(!check_pkt_age(&o, &spa, 1));
    now = -1;
    assert(!check_pkt_age(&o, &spa, 1));
    now = 2147483649LL;
    for(i = 0; i < 6; i++)
    {
        SAVE(ROW);
        assert(replay_cache_init(&o) == 1);
        if(i == 0) write_fault = 3;
        if(i == 1) write_fault = 4;
        if(i == 2) sync_fail = 1;
        if(i == 3) close_fail = 1;
        if(i == 4) assert(!rename("cache", "moved"));
        if(i == 5) SAVE(ROW ROW);
        registered = 0;
        assert(!add_replay_cache(&o, &spa, E, &registered, 1, &result));
        assert(!registered);
        write_fault = sync_fail = close_fail = 0;
        assert(is_replay(&o, E) == SPA_MSG_DIGEST_CACHE_ERROR);
        assert(add_replay(&o, E) != SPA_MSG_SUCCESS);
        free_replay_list(&o);
        if(i == 1 || i == 4)
            assert(replay_cache_init(&o) < 0);
    }
    sync_fail = 2;
    assert(replay_cache_init(&o) < 0);
    sync_fail = 0;
    assert(fds() == initial);
    puts("[PASS] age boundaries, zero/short write, ENOSPC, fsync, close, lost or changed file");
    return 0;
}
