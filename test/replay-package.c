// SPDX-License-Identifier: GPL-2.0-or-later
/* T22 fixture driver. Use the real append/compaction functions with a
 * deterministic observation. Never open an operator-supplied cache. */
#include "replay_cache_file.h"
#include <assert.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#ifdef NDEBUG
#error T22 requires assertions
#endif

static bool
confirm(void *arg)
{
    return arg != NULL;
}

int
main(int argc, char **argv)
{
    char path[PATH_MAX];
    struct dc_store *s;
    const struct dc_history *h;
    struct dc_policy p = {
        .age = 120, .retention = 241, .interval = 60,
        .file_v2 = true, .persistent = true, .aging = true,
        .expire = true, .stable_profile = true
    };
    struct dc_observation obs = {
        .previous_wall = 1000, .wall = 1300, .previous_mono = 100, .mono = 400,
        .synchronized = true, .same_epoch = true, .fully_loaded = true
    };

    umask(0077);
    assert(argc == 2 && getcwd(path, sizeof(path)));
    assert(!strncmp(path, "/tmp/fwknop-t22.", 16));
    assert(strlen(path) + sizeof("/fixture.dc2") <= sizeof(path));
    strcat(path, "/fixture.dc2");
    s = dc_open(path);
    h = dc_view(s);
    assert(h && h->floor == DC_NONE && h->generation == 1);
    assert(h->base_l == 1 && !h->base_n && h->records[0].stamp == DC_NONE);
    if(!strcmp(argv[1], "append"))
    {
        struct dc_record r = h->records[0];
        assert(h->count == 1);
        memcpy(r.digest, "YuoJRQDtKF7EdnA8JGCsVa5YsLu1az/oPeBTJ7J6Qws", sizeof(r.digest));
        r.created = r.stamp = 1000;
        assert(dc_append(s, &r));
        dc_close(s);
        s = dc_open(path);
        h = dc_view(s);
        assert(h && h->count == 2 && h->floor == DC_NONE);
        assert(h->records[1].stamp == 1000 && !strcmp(h->records[1].digest, r.digest));
    }
    else
    {
        assert(!strcmp(argv[1], "compact") && h->count == 2);
        assert(dc_compact(s, &p, &obs, confirm, &obs) == DC_PUBLISHED);
        dc_close(s);
        s = dc_open(path);
        h = dc_view(s);
        assert(h && h->count == 1 && h->base_l == 1 && h->floor == 1000);
        assert(h->generation == 2 && h->records[0].stamp == DC_NONE);
    }
    dc_close(s);
    return 0;
}
