/* B4-BE-001. Run from a configured Bionic source tree:
 * cc -O2 -DHAVE_CONFIG_H -I. -Iserver -Icommon -Ilib -ffunction-sections \
 *    -Wl,--gc-sections,--wrap=fork,--wrap=waitpid ci/check-extcmd-sigchld.c \
 *    server/extcmd.c server/sig_handler.c common/fko_util.c common/strlcpy.c \
 *    common/strlcat.c -o check-extcmd && ./check-extcmd
 */
#include "fwknopd_common.h"
#include "extcmd.h"
#include "sig_handler.h"
#include "log_msg.h"
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>

static int fail_fork, interrupt_wait, lose_status, unsafe_wait, waits;

void log_msg(int level, char *fmt, ...)
{
    (void)level;
    (void)fmt;
}

static int blocked(int sig)
{
    sigset_t mask;
    if(sigprocmask(SIG_BLOCK, NULL, &mask) != 0) return -1;
    return sigismember(&mask, sig);
}

pid_t __real_fork(void);
pid_t __wrap_fork(void)
{
    if(!fail_fork) return __real_fork();
    errno = EAGAIN;
    return -1;
}

pid_t __real_waitpid(pid_t, int *, int);
pid_t __wrap_waitpid(pid_t pid, int *status, int flags)
{
    if(pid > 0)
    {
        if(interrupt_wait)
        {
            interrupt_wait = 0;
            errno = EINTR;
            return -1;
        }
        waits++;
        if(blocked(SIGCHLD) != 1) unsafe_wait++;
        if(lose_status && __real_waitpid(pid, NULL, flags) == pid)
        {
            errno = ECHILD;
            return -1;
        }
    }
    return __real_waitpid(pid, status, flags);
}

#define CHECK(x) do { if(!(x)) { fprintf(stderr, "FAIL line %d: %s\n", \
    __LINE__, #x); return 1; } } while(0)

int main(int argc, char **argv)
{
    sigset_t mask;
    char out[64], cmd[128];
    int i, status, mode;
    if(argc == 2)
    {
        if(blocked(SIGCHLD) != argv[1][0] - '0' || blocked(SIGUSR1) != 1)
            return 2;
        puts("ready");
        return 0;
    }
    CHECK(set_sig_handlers() == 0);
    CHECK(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGUSR1) == 0);
    for(mode = 0; mode <= 1; mode++)
    {
        if(mode) CHECK(sigaddset(&mask, SIGCHLD) == 0);
        CHECK(sigprocmask(SIG_SETMASK, &mask, NULL) == 0);
        snprintf(cmd, sizeof(cmd), "/proc/self/exe %d", mode);
        for(i = 0; i < 100; i++)
        {
            CHECK(run_extcmd(cmd, out, sizeof(out), 0, 0, &status, NULL) == 0);
            CHECK(status == 0 && strcmp(out, "ready\n") == 0);
            CHECK(unsafe_wait == 0 && blocked(SIGCHLD) == mode);
        }
        CHECK(search_extcmd(cmd, 0, 0, "ready", &status, NULL) == 1 && status == 0);
        CHECK(run_extcmd("/bin/false", NULL, 0, 0, 0, &status, NULL) != 0);
        CHECK(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 1);
        CHECK(run_extcmd_write("/bin/grep -q ready", "ready\n", &status, NULL) == 0);
        CHECK(status == 0 && blocked(SIGCHLD) == mode);
        interrupt_wait = 1;
        CHECK(run_extcmd(cmd, out, sizeof(out), 0, 0, &status, NULL) == 0);
        CHECK(!interrupt_wait && status == 0 && blocked(SIGCHLD) == mode);
        lose_status = 1;
        CHECK(search_extcmd(cmd, 0, 0, "ready", &status, NULL) == EXTCMD_SEARCH_ERROR);
        CHECK(status == -1 && blocked(SIGCHLD) == mode);
        lose_status = 0;
        fail_fork = 1;
        CHECK(run_extcmd(cmd, out, sizeof(out), 0, 0, &status, NULL) == EXTCMD_FORK_ERROR);
        CHECK(status == -1 && blocked(SIGCHLD) == mode);
        CHECK(run_extcmd_write(cmd, "x", &status, NULL) == EXTCMD_FORK_ERROR);
        CHECK(status == -1 && blocked(SIGCHLD) == mode && blocked(SIGUSR1) == 1);
        fail_fork = 0;
    }
    CHECK(unsafe_wait == 0 && waits == 210);
    puts("PASS B4-BE-001");
    return 0;
}
