// SPDX-License-Identifier: GPL-2.0-or-later
#include "replay_cache.h"
#include "replay_cache_file.h"
#include <sys/file.h>
#include <fcntl.h>
#include "replay_cache_clock.h"
#include "fwknopd_errors.h"
#include <assert.h>
#include <stdarg.h>
#include <sys/timex.h>
#include <sys/stat.h>

#define OLD "ybbYzHw4QMLd3rAlifxSAIedifnchUyuU0NW02hC6Zs"
#define NEW "YuoJRQDtKF7EdnA8JGCsVa5YsLu1az/oPeBTJ7J6Qws"
static long bound = 2500000;
static int state = TIME_OK, flags, reads, fail_at;
static time_t now = 10000, mono = 100;

static int published, delayed, waiting;
void log_msg(int level, char *format, ...)
{
    char text[512];
    va_list args;
    (void)level;
    va_start(args, format);
    assert(vsnprintf(text, sizeof(text), format, args) > 0);
    va_end(args);
    assert(!strstr(text, OLD) && !strstr(text, NEW) && !strstr(text, "synthetic"));
    if(strstr(text, "stage=gc result=published removed=1 elapsed_s=") &&
            strstr(text, "published=1 total_removed=1 skipped="))
        published++;
    if(strstr(text, "stage=gc result=deferred"))
        delayed++;
    if(strstr(text, "stage=gc wait="))
        waiting++;
}

int __wrap_adjtimex(struct timex *tx)
{
    assert(!tx->modes);
    tx->status = flags;
    tx->maxerror = ++reads == fail_at ? 2500001 : bound;
    return state;
}

int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    assert(id == CLOCK_MONOTONIC || id == CLOCK_REALTIME);
    ts->tv_sec = id == CLOCK_MONOTONIC ? mono : now;
    ts->tv_nsec = 0;
    return 0;
}

time_t __wrap_time(time_t *t)
{
    if(t)
        *t = now;
    return now;
}

static void
step(int seconds)
{
    now += seconds;
    mono += seconds;
}

static void
clock_checks(void)
{
    struct dc_clock c = {0};
    struct dc_observation o;
    int i;
    for(i = 0; i <= 5; i++)
    {
        assert(dc_sample(&c, &o, true) && c.ready == (i == 5));
        step(60);
    }
    bound++;
    assert(dc_sample(&c, &o, false) && !c.ready && !c.tracking);
    bound = -1;
    assert(!dc_sample(&c, &o, false));
    bound = 0;
    flags = STA_UNSYNC;
    assert(!dc_sample(&c, &o, false));
    flags = STA_CLOCKERR;
    assert(!dc_sample(&c, &o, false));
    flags = 0;
    state = TIME_ERROR;
    assert(!dc_sample(&c, &o, false));
    state = -1;
    assert(!dc_sample(&c, &o, false));
    state = TIME_OK;
    assert(dc_sample(&c, &o, true));
    step(60);
    now += 5;
    assert(dc_sample(&c, &o, true));
    step(60);
    now++;
    assert(!dc_sample(&c, &o, true) && !c.tracking);
    assert(dc_sample(&c, &o, true));
    step(60);
    now -= 6;
    assert(!dc_sample(&c, &o, true));
    assert(dc_sample(&c, &o, true));
    step(301);
    assert(dc_sample(&c, &o, true) && !c.ready);
    puts("[PASS] maxerror boundaries, flags, syscall failure, gaps and cumulative drift");
}

int
main(int argc, char **argv)
{
    acc_stanza_t a = {0};
    fko_srv_options_t o = {0};
    struct stat before, after;
    FILE *fp;
    int i;
    time_t stamp;
    char marker[4096], rollback[4096];
    int fd;
    assert(argc == 3);
    assert(strlen(argv[2]) < sizeof(marker)-16);
    sprintf(marker, "%s.required", argv[2]);
    sprintf(rollback, "%s.rollback", argv[2]);
    clock_checks();
    umask(0077);
    a.key = "synthetic";
    a.key_len = 9;
    a.hmac_key = "other-fake";
    a.hmac_key_len = 10;
    a.encryption_mode = FKO_ENC_MODE_CBC;
    a.hmac_type = FKO_HMAC_SHA256;
    a.use_rijndael = 1;
    o.acc_stanzas = &a;
    o.max_spa_packet_age = 120;
    o.config[CONF_ENABLE_SPA_PACKET_AGING] = "Y";
    o.config[CONF_ENABLE_DIGEST_PERSISTENCE] = "Y";
    o.config[CONF_DIGEST_FILE] = argv[1];
    fp = fopen(argv[1], "wx");
    assert(fp && fprintf(fp, OLD " 17 127.0.0.1 1 127.0.0.1 2 300\n") > 0);
    assert(!fclose(fp));
    o.migrate_digest = argv[2];
    assert(replay_cache_init(&o) == 1 && !o.digest_cache);
    assert(replay_cache_init(&o) < 0);
    o.migrate_digest = NULL;
    o.config[CONF_DIGEST_FILE] = argv[2];
    o.config[CONF_DIGEST_CACHE_FORMAT] = "v2";
    o.config[CONF_ENABLE_DIGEST_EXPIRATION] = "Y";
    o.config[CONF_DIGEST_CLEANUP_INTERVAL] = "60";
    o.config[CONF_DIGEST_RETENTION_TIME] = "240";
    assert(!replay_settings_ok(&o));
    o.config[CONF_DIGEST_RETENTION_TIME] = "241";
    a.next = &a;
    assert(replay_cache_init(&o) < 0);
    a.next = NULL;
    fd = open(argv[2], O_RDONLY);
    assert(fd >= 0 && !flock(fd, LOCK_SH | LOCK_NB));
    assert(!dc_open(argv[2]));
    assert(!close(fd));
    assert(replay_guard(&o, marker, 0) && access(marker, F_OK));
    assert(replay_cache_init(&o) == 1);
    assert(replay_guard(&o, marker, 1));
    {
        fko_srv_options_t cold = o;
        cold.digest_cache = NULL;
        assert(replay_guard(&cold, marker, 0));
        a.key = "different";
        assert(!replay_guard(&cold, marker, 0));
        a.key = "synthetic";
        cold.config[CONF_DIGEST_FILE] = argv[1];
        assert(!replay_guard(&cold, marker, 0));
        cold.config[CONF_DIGEST_CACHE_FORMAT] = NULL;
        cold.config[CONF_ENABLE_DIGEST_EXPIRATION] = NULL;
        cold.config[CONF_DIGEST_CLEANUP_INTERVAL] = NULL;
        cold.config[CONF_DIGEST_RETENTION_TIME] = NULL;
        assert(replay_settings_ok(&cold) && !replay_guard(&cold, marker, 0));
        cold.config[CONF_ENABLE_DIGEST_PERSISTENCE] = "N";
        assert(replay_settings_ok(&cold) && !replay_guard(&cold, marker, 0));
    }
    puts("[PASS] Cold-start deployment guard and first writer exclusion");
    assert(is_replay(&o, OLD) == SPA_MSG_REPLAY);
    stamp = now;
    assert(replay_register(&o, NEW, stamp) == SPA_MSG_SUCCESS);
    assert(replay_time_ok(&o, stamp));
    {
        fko_srv_options_t offline = o;
        char line[256];
        offline.digest_cache = NULL;
        offline.export_v1 = rollback;
        assert(!replay_export_v1(&offline));
        free_replay_list(&o);
        assert(replay_export_v1(&offline) && !replay_export_v1(&offline));
        fp = fopen(rollback, "r");
        assert(fp && fgets(line, sizeof(line), fp) && line[0] == '#');
        assert(fgets(line, sizeof(line), fp) && !strncmp(line, OLD, 43));
        assert(fgets(line, sizeof(line), fp) && !strncmp(line, NEW, 43));
        assert(fgetc(fp) == EOF && !ferror(fp) && !fclose(fp));
        assert(!unlink(rollback));
        assert(replay_cache_init(&o) == 2);
    }
    assert(!replay_time_ok(&o, stamp+121));
    assert(!stat(argv[2], &before));
    for(i = 0; i < 4; i++)
    {
        step(60);
        replay_maintenance(&o);
    }
    step(60);
    fail_at = reads+2;
    replay_maintenance(&o);
    assert(reads == fail_at && is_replay(&o, NEW) == SPA_MSG_REPLAY);
    assert(!stat(argv[2], &after) && before.st_ino == after.st_ino);
    for(i = 0; i < 6; i++)
    {
        step(60);
        replay_maintenance(&o);
    }
    assert(!stat(argv[2], &after) && before.st_ino != after.st_ino);
    assert(is_replay(&o, NEW) == SPA_MSG_SUCCESS);
    assert(is_replay(&o, OLD) == SPA_MSG_REPLAY);
    assert(published == 1 && delayed && waiting);
    puts("[PASS] DC2 maintenance counters, deferrals and redacted output");
    puts("[PASS] Idle GC, pre-rename trust loss, stabilization and pinned legacy history");
    assert(replay_cache_init(&o) == 1);
    o.config[CONF_PCAP_FILE] = "offline";
    assert(!replay_settings_ok(&o));
    o.config[CONF_PCAP_FILE] = NULL;
    o.config[CONF_ENABLE_SPA_PACKET_AGING] = "N";
    assert(!replay_settings_ok(&o));
    o.config[CONF_ENABLE_SPA_PACKET_AGING] = "Y";
    o.config[CONF_ENABLE_DIGEST_PERSISTENCE] = "N";
    assert(!replay_settings_ok(&o));
    o.config[CONF_ENABLE_DIGEST_PERSISTENCE] = "Y";
    a.hmac_key = "other-test";
    assert(replay_cache_init(&o) < 0);
    a.hmac_key = "other-fake";
    a.key = "different";
    assert(replay_cache_init(&o) < 0);
    free_replay_list(&o);
    assert(replay_cache_init(&o) < 0);
    a.key = "synthetic";
    o.config[CONF_ENABLE_DIGEST_EXPIRATION] = "N";
    assert(replay_cache_init(&o) == 1);
    now = stamp;
    assert(!replay_time_ok(&o, stamp));
    assert(replay_register(&o, NEW, stamp) != SPA_MSG_SUCCESS);
    free_replay_list(&o);
    assert(replay_cache_init(&o) < 0);
    now += 121;
    assert(replay_cache_init(&o) == 1);
    assert(replay_time_ok(&o, stamp+1));
    free_replay_list(&o);
    assert(!truncate(marker, 0));
    assert(!replay_guard(&o, marker, 0));
    o.export_v1 = rollback;
    assert(!replay_export_v1(&o) && access(rollback, F_OK));
    puts("[PASS] Complete v1 export before pruning and refusal after floor");
    puts("[PASS] Profile binding, reload, restart, disabled GC and persistent floor");
    return 0;
}
