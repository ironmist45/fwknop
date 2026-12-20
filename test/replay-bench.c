// SPDX-License-Identifier: GPL-2.0-or-later
/* Isolate the real file backend. Use only synthetic rows and a private
 * directory. Timers exclude fixture creation and log output. */
#include "../server/replay_cache.c"
#include <assert.h>
#include <dirent.h>
#include <sys/resource.h>

void log_msg(int level, char *format, ...)
{
    (void)level;
    (void)format;
}

static bool confirm(void *arg)
{
    (void)arg;
    return true;
}

static int64_t nanos(void)
{
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return t.tv_sec * INT64_C(1000000000) + t.tv_nsec;
}

static int fds(void)
{
    int count = 0;
    DIR *d = opendir("/proc/self/fd");
    assert(d);
    while(readdir(d))
        count++;
    assert(!closedir(d));
    return count-3; /* exclude dot entries and the enumerator itself */
}

static void row(struct dc_record *r, size_t number)
{
    *r = (struct dc_record){.created = number%2 ? 100 : 9900, .proto = 6, .dport = 443};
    r->stamp = r->created;
    assert(snprintf(r->digest, sizeof(r->digest), "%043zu", number) == 43);
}

static int cmp(const void *x, const void *y)
{
    int64_t a = *(const int64_t *)x, b = *(const int64_t *)y;
    return (a > b) - (a < b);
}

int main(int argc, char **argv)
{
    const struct dc_policy p = { .age=120, .interval=60, .retention=241,
        .aging=true, .persistent=true, .file_v2=true, .expire=true, .stable_profile=true };
    const struct dc_observation o = { .wall=10000, .previous_wall=9700,
        .mono=400, .previous_mono=100, .same_epoch=true, .synchronized=true, .fully_loaded=true };
    struct dc_history h = {.generation=1, .floor=DC_NONE};
    struct replay_store owner = {0};
    fko_srv_options_t opts = {0};
    struct dc_record r, last;
    struct rusage ru;
    char *data;
    const char *labels[] = {"open", "miss", "last_hit", "append", "gc"};
    int64_t timings[5][101], then;
    size_t count, rounds, i, j, len;
    int baseline, active = 0;
    assert(argc == 4 && argv[1][0] == '/');
    count = strtoul(argv[2], NULL, 10);
    rounds = strtoul(argv[3], NULL, 10);
    assert(count <= 100000 && rounds && rounds <= 101);
    umask(0077);
    baseline = fds();
    opts.digest_cache = &owner;
    h.base_n = count;
    memset(h.profile, 'a', 64);
    data = malloc((count+1)*DC_LINE);
    assert(data);
    len = dc_header(data, &h);
    assert(len);
    for(i=1; i<=count; i++)
    {
        size_t bytes;
        row(&last, i);
        bytes = dc_entry(data+len, i, &last);
        assert(bytes);
        len += bytes;
    }
    row(&r, count+2);
    for(i=0; i<rounds; i++)
    {
        FILE *fp = fopen(argv[1], "wx");
        assert(fp && fwrite(data, 1, len, fp) == len && !fflush(fp));
        assert(!fsync(fileno(fp)) && !fclose(fp));
        then = nanos();
        owner.dc = dc_open(argv[1]);
        timings[0][i] = nanos()-then;
        assert(owner.dc && dc_view(owner.dc)->count == count);
        active = fds();
        then = nanos();
        assert(is_replay_file_cache(&opts, r.digest) == SPA_MSG_SUCCESS);
        timings[1][i] = nanos()-then;
        if(count)
        {
            then = nanos();
            assert(is_replay_file_cache(&opts, last.digest) == SPA_MSG_REPLAY);
            timings[2][i] = nanos()-then;
        }
        then = nanos();
        assert(dc_append(owner.dc, &r));
        timings[3][i] = nanos()-then;
        then = nanos();
        assert(dc_compact(owner.dc, &p, &o, confirm, NULL) ==
                (count ? DC_PUBLISHED : DC_UNCHANGED));
        timings[4][i] = nanos()-then;
        assert(dc_view(owner.dc)->count == count/2+1 && fds() == active);
        dc_close(owner.dc);
        assert(!unlink(argv[1]) && fds() == baseline);
    }
    assert(!getrusage(RUSAGE_SELF, &ru));
    for(j=0; j<5; j++)
    {
        int64_t *v = timings[j];
        if(!count && j==2)
            continue;
        qsort(v, rounds, sizeof(*v), cmp);
        printf("%zu\t%s\t%zu\t%.3f\t%.3f\t%.3f\t%.3f\t%ld\t%d\t%d\n",
                count, labels[j], rounds, v[(50*rounds-1)/100]/1e3,
                v[(95*rounds-1)/100]/1e3, v[(99*rounds-1)/100]/1e3,
                v[rounds-1]/1e3, ru.ru_maxrss, active-baseline, fds()-baseline);
    }
    free(data);
    return 0;
}
