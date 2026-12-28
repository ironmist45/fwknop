/* Isolated stop contract tests. All process-control and clock calls are
 * replaced by deterministic test doubles; no daemon or child is started.
 */
#define main unused_daemon_main
#include "../server/fwknopd.c"
#undef main
#include <assert.h>
#include <setjmp.h>
#include <sys/wait.h>

static fko_srv_options_t options;
static const pid_t registered = 123;
static uint64_t fake_ns;
static int waits, terms, forces, sleeps, clock_calls, signal_error, force_error;
static int observation_error, exit_initially, exit_on_term, exit_on_force;
static int interrupted, clock_error, shutdown_during_wait, cleaned, exit_code;
static int allow_registration;
static jmp_buf exit_target;

pid_t __wrap_waitpid(pid_t pid, int *status, int flags)
{
    assert(pid == registered && flags == WNOHANG);
    ++waits;
    if(observation_error)
    {
        errno = observation_error;
        return -1;
    }
    if(exit_initially || (exit_on_term && terms) || (exit_on_force && forces))
    {
        *status = exit_initially ? 0 : (forces ? SIGKILL : SIGTERM);
        return pid;
    }
    return 0;
}

int __wrap_kill(pid_t pid, int sig)
{
    assert(pid == registered && (sig == SIGTERM || sig == SIGKILL));
    if(sig == SIGTERM)
    {
        ++terms;
        if(signal_error)
        {
            errno = signal_error;
            return -1;
        }
    }
    else
    {
        ++forces;
        if(force_error)
        {
            errno = force_error;
            return -1;
        }
    }
    return 0;
}

int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
    assert(clock == CLOCK_MONOTONIC);
    ++clock_calls;
    if(clock_error)
    {
        errno = EIO;
        return -1;
    }
    ts->tv_sec = (time_t)(fake_ns / UINT64_C(1000000000));
    ts->tv_nsec = (long)(fake_ns % UINT64_C(1000000000));
    return 0;
}

int __wrap_nanosleep(const struct timespec *ts, struct timespec *unused)
{
    (void)unused;
    assert(ts->tv_sec == 0 && ts->tv_nsec > 0 && ts->tv_nsec <= 20000000);
    ++sleeps;
    fake_ns += (uint64_t)ts->tv_nsec;
    if(shutdown_during_wait)
        sig_handler(SIGTERM);
    if(interrupted)
    {
        interrupted = 0;
        errno = EINTR;
        return -1;
    }
    return 0;
}

pid_t __wrap_fork(void)
{
    assert(allow_registration);
    allow_registration = 0;
    return registered;
}
int __wrap_socket(int domain, int type, int protocol)
{
    (void)domain; (void)type; (void)protocol;
    assert(0);
    return -1;
}
int __wrap_usleep(useconds_t duration)
{
    (void)duration;
    assert(0);
    return -1;
}
void log_msg(int level, char *message, ...)
{ (void)level; (void)message; }
void free_logging(void) { ++cleaned; }
void free_configs(fko_srv_options_t *opts) { assert(opts == &options); ++cleaned; }
void free_cmd_cycle_list(fko_srv_options_t *opts) { assert(opts == &options); ++cleaned; }
void free_replay_list(fko_srv_options_t *opts) { assert(opts == &options); ++cleaned; }
int fw_cleanup(const fko_srv_options_t * const opts)
{ assert(opts == &options); ++cleaned; return 0; }
void __wrap_exit(int code)
{
    exit_code = code;
    longjmp(exit_target, 1);
}

static void reset(int have_child)
{
    memset(&options, 0, sizeof(options));
    if(have_child)
    {
        options.tcp_server_pid = registered;
        options.tcp_server_owner = getpid();
    }
    fake_ns = 0;
    waits = terms = forces = sleeps = clock_calls = 0;
    signal_error = force_error = observation_error = 0;
    exit_initially = exit_on_term = exit_on_force = allow_registration = 0;
    interrupted = clock_error = shutdown_during_wait = cleaned = 0;
    got_signal = got_sighup = got_sigint = got_sigterm = got_sigusr1 = got_sigusr2 = 0;
    errno = 0;
}

static void passed(unsigned n)
{ printf("PASS TCP-ST-T%02u\n", n); }

static void cleanup(int initial)
{
    if(setjmp(exit_target) == 0)
    {
        clean_exit(&options, FW_CLEANUP, initial);
        assert(0);
    }
}

int main(void)
{
    struct tcp_stop_status r;
    int before, last_error = 0;
    reset(0); assert(tcp_child_stop(&options).result == STOP_NOT_TRACKED && !waits && !terms); passed(1);
    reset(0); allow_registration=1; assert(run_tcp_server(&options)==registered && !allow_registration && options.tcp_server_owner==getpid()); exit_on_term=1; assert(tcp_child_stop(&options).result == STOP_CONFIRMED && !options.tcp_server_pid); passed(2);
    reset(1); exit_initially=1; assert(tcp_child_stop(&options).result == STOP_CONFIRMED && !terms && !forces); passed(3);
    reset(1); options.tcp_server_owner=0; assert(tcp_child_stop(&options).result == STOP_UNAVAILABLE && !waits && !terms); passed(4);
    reset(1); observation_error=EIO; r=tcp_child_stop(&options); assert(r.result==STOP_ERROR && r.detail==EIO && !terms); passed(5);
    reset(1); observation_error=ECHILD; assert(tcp_child_observe(&options).result==CHLD_UNAVAILABLE && !options.tcp_server_pid); assert(tcp_child_stop(&options).result==STOP_UNAVAILABLE && !terms); passed(6);
    reset(1); exit_on_term=1; assert(tcp_child_stop(&options).result==STOP_CONFIRMED && terms==1 && forces==0); passed(7);
    reset(1); exit_on_term=1; r=tcp_child_stop(&options); assert(r.result==STOP_CONFIRMED && r.detail==SIGTERM && waits>=2); passed(8);
    reset(1); signal_error=EPERM; assert(tcp_child_stop(&options).result==STOP_ERROR && terms==1 && !forces); passed(9);
    reset(1); signal_error=EPERM; errno=ENOSPC; r=tcp_child_stop(&options); assert(r.detail==EPERM && errno==ENOSPC); passed(10);
    reset(1); r=tcp_child_stop(&options); assert(r.result==STOP_TIMEOUT && fake_ns==UINT64_C(2000000000) && terms==1 && forces==1); passed(11);
    reset(1); interrupted=1; exit_on_force=1; assert(tcp_child_stop(&options).result==STOP_CONFIRMED && !interrupted && forces==1); passed(12);
    reset(1); exit_on_force=1; r=tcp_child_stop(&options); assert(r.result==STOP_CONFIRMED && r.detail==SIGKILL && terms==1 && forces==1 && fake_ns==UINT64_C(1000000000)); passed(13);
    reset(1); force_error=EPERM; r=tcp_child_stop(&options); assert(r.result==STOP_ERROR && r.detail==EPERM && terms==1 && forces==1);
    reset(1); clock_error=1; assert(tcp_child_stop(&options).result==STOP_ERROR && !terms && !forces); passed(14);
    reset(1); exit_on_term=1; assert(tcp_child_stop(&options).result==STOP_CONFIRMED); before=waits; assert(tcp_child_stop(&options).result==STOP_CONFIRMED && waits==before && terms==1); passed(15);
    reset(1); signal_error=EPERM; assert(tcp_child_stop(&options).result==STOP_ERROR); before=waits; assert(tcp_child_stop(&options).result==STOP_ERROR && waits==before && terms==1); passed(16);
    reset(0); sig_handler(SIGHUP); assert(handle_signals(&options)==0 && !terms && !got_sighup); passed(17);
    reset(1); exit_on_force=1; sig_handler(SIGHUP); assert(handle_signals(&options)==0 && !options.tcp_server_pid && forces==1); passed(18);
    reset(1); observation_error=ECHILD; sig_handler(SIGHUP); assert(handle_signals(&options)<0 && !terms && !forces); passed(19);
    reset(1); exit_on_term=1; cleanup(EXIT_SUCCESS); assert(exit_code==EXIT_SUCCESS && terms==1 && cleaned>=3); passed(20);
    reset(1); signal_error=EPERM; cleanup(EXIT_SUCCESS); assert(exit_code==EXIT_FAILURE && terms==1 && cleaned>=3); passed(21);
    reset(1); options.enable_fw=1; signal_error=EPERM; sig_handler(SIGHUP); assert(handle_signals(&options)<0); before=waits; cleanup(EXIT_FAILURE); assert(exit_code==EXIT_FAILURE && waits==before && terms==1 && cleaned>=4); passed(22);
    reset(1); shutdown_during_wait=1; exit_on_force=1; sig_handler(SIGHUP); assert(handle_signals(&options)==1 && got_sigterm && forces==1); passed(23);
    reset(1); tcp_child_service(&options,&last_error,NULL,0); assert(waits==1 && !terms && !forces && options.tcp_server_pid==registered); passed(24);
    puts("[PASS] 24 isolated TCP child stop contract cases");
    return 0;
}
