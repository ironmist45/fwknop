/* Exercise the daemon PID owner and configuration reset without capture. */
#define main unused_daemon_main
#include "../server/fwknopd.c"
#undef main
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include "fwknopd.h"
#include "config_init.h"
#include "replay_cache.h"
#include <assert.h>

/* No real firewall calls. Exercise the production cold/HUP dispatch. */
static unsigned starts;
int __wrap_fw_initialize(const fko_srv_options_t *opts)
{
    assert(opts->enable_fw && opts->fw_config);
    starts++;
    return 1;
}

int __wrap_usleep(useconds_t delay)
{
    assert(delay == 1000000);
    return 0;
}

int
main(int argc, char **argv)
{
    fko_srv_options_t opts = {0};
    struct replay_store *owner = NULL;
    struct backend_reload backend = {0};
    struct fw_config *original = NULL;
    int n, owner_fd = -1, probe[2], result[2], status, sig;
    sigset_t signals;
    pid_t child, parent = getpid();
    char token = 'x';

    char *args[] = {argv[0], "-c", "reload.conf", NULL};
    FILE *initial;

    assert(argc == 2 && argv[1][0] == '/');
    umask(0077);
    initial = fopen("reload.conf", "wx");
    assert(initial && fprintf(initial, "DIGEST_FILE %s;\n", argv[1]) > 0);
    assert(!fclose(initial));
    assert(!sigemptyset(&signals) && !sigaddset(&signals, SIGHUP));
    assert(!sigprocmask(SIG_BLOCK, &signals, NULL));
    assert(!pipe(probe) && !pipe(result));
    child = fork();
    assert(child >= 0);
    if(child == 0)
    {
        close(probe[1]);
        close(result[0]);
        for(n = 0; n <= 100; n++)
        {
            int fd;
            assert(read(probe[0], &token, 1) == 1);
            fd = open("owner.pid", O_RDWR);
            assert(fd >= 0 && lockf(fd, F_TLOCK, 0) == -1);
            assert(errno == EAGAIN || errno == EACCES);
            assert(!close(fd));
            if(n < 100)
                assert(!kill(parent, SIGHUP));
            assert(write(result[1], &token, 1) == 1);
        }
        _exit(0);
    }
    close(probe[0]);
    close(result[1]);
    for(n = 0; n <= 100; n++)
    {
        if(n)
            assert(!sigwait(&signals, &sig) && sig == SIGHUP);
        config_init(&opts, 3, args);
        assert(opts.check_rules_ctr == 0);
        opts.foreground = 1;
        assert(prepare_backend(&opts, &backend));
        opts.enable_fw = 1;
        assert(start_backend(&opts, &backend) && starts == 1);
        if(!n)
        {
            original = opts.fw_config;
            original->chain[IPT_INPUT_ACCESS].active_rules = 2;
            original->chain[IPT_INPUT_ACCESS].next_expire = 12345;
        }
        else
        {
            opts.enable_fw = 0;
            assert(!start_backend(&opts, &backend) && starts == 1);
            opts.enable_fw = 1;
            assert(opts.fw_config == original);
            assert(original->chain[IPT_INPUT_ACCESS].active_rules == 2);
            assert(original->chain[IPT_INPUT_ACCESS].next_expire == 12345);
        }
        free(opts.config[CONF_FWKNOP_PID_FILE]);
        opts.config[CONF_FWKNOP_PID_FILE] = strdup("owner.pid");
        assert(opts.config[CONF_FWKNOP_PID_FILE]);
        owner_fd = retain_pid(&opts, owner_fd);
        assert(owner_fd >= 0 && opts.lock_fd == owner_fd);
        assert(write(probe[1], &token, 1) == 1);
        assert(read(result[0], &token, 1) == 1);
        assert(!strcmp(opts.config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y"));
        assert(replay_cache_init(&opts) == 1);
        assert(opts.digest_cache);
        if(!n)
        {
            FILE *fp;
            owner = opts.digest_cache;
            /* Use only the new, private test fixture created by the runner. */
            fp = fopen("reload.conf", "w");
            assert(fp);
            assert(fputs("ENABLE_DIGEST_PERSISTENCE N;\n"
                         "DIGEST_FILE /nonexistent/unused;\n", fp) >= 0);
            assert(!fclose(fp));
        }
        assert(opts.digest_cache == owner);
        if(n < 100)
        {
            sig_handler(SIGHUP);
            assert(handle_signals(&opts) == 0 && !got_sighup && !got_signal);
        }
        save_backend(&opts, &backend);
        opts.check_rules_ctr = 7;
        free_configs(&opts);
    }
    config_init(&opts, 3, args);
    free(opts.config[CONF_IPT_INPUT_ACCESS]);
    opts.config[CONF_IPT_INPUT_ACCESS] = strdup("changed");
    assert(opts.config[CONF_IPT_INPUT_ACCESS] && !prepare_backend(&opts, &backend));
    assert(!opts.fw_config && original->chain[IPT_INPUT_ACCESS].active_rules == 2);
    free_configs(&opts);
    puts("[PASS] F01 retained iptables counters and deadlines, rejected changed chain");
    assert(waitpid(child, &status, 0) == child && status == 0);
    assert(!close(owner_fd) && !close(probe[1]) && !close(result[0]));
    free_replay_list(&opts);
    puts("[PASS] PID lock retained across 100 signal-driven config resets");
    puts("[PASS] 100 config reloads with attempted path and policy changes");
    puts("PASS MAINT-T27");
    return 0;
}
