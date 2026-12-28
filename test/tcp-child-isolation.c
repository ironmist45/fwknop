/* Isolated TCP worker ownership tests. Every process, signal, network and
 * descriptor operation is replaced by a deterministic test double.
 */
#include "../server/tcp_server.c"
#include <assert.h>
#include <stdarg.h>
#include <setjmp.h>

static fko_srv_options_t options;
static const pid_t parent_pid = 400, child_pid = 401;
static jmp_buf terminal;
static pid_t fork_result, observed_parent;
static int stopped_code, fork_calls, masks, installs, close_count, closed[16];
static int replay_releases, logging_detaches, sockets, accepts, shutdowns, opens;
static int socket_error, close_error, select_mode, wait_result, last_error;
static int missing_stdio, action_error, fail_block, fail_restore;
static void (*actions[NSIG])(int);
static sigset_t initial_mask, current_mask;
static int replay_token;

void log_msg(int level, char *message, ...) { (void)level; (void)message; }
void free_replay_list(fko_srv_options_t *opts)
{
    assert(opts == &options);
    ++replay_releases;
    opts->digest_cache = NULL;
}
void __wrap_closelog(void) { ++logging_detaches; }
pid_t __wrap_getpid(void) { return parent_pid; }
pid_t __wrap_getppid(void) { return observed_parent; }
pid_t __wrap_fork(void)
{
    ++fork_calls;
    assert(sigismember(&current_mask, SIGTERM) == 1);
    if(fork_result < 0) errno = EAGAIN;
    return fork_result;
}
int __wrap_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{
    int i;
    ++masks;
    if(old) *old = current_mask;
    if(how == SIG_BLOCK)
    {
        if(fail_block) { errno = EINVAL; return -1; }
        for(i = 1; i < NSIG; i++)
            if(sigismember(set, i) == 1) sigaddset(&current_mask, i);
    }
    else
    {
        assert(how == SIG_SETMASK);
        if(fail_restore) { errno = EINVAL; return -1; }
        current_mask = *set;
    }
    return 0;
}
int __wrap_sigaction(int sig, const struct sigaction *action, struct sigaction *old)
{
    assert(old == NULL && sigismember(&current_mask, SIGTERM) == 1);
    ++installs;
    if(action_error) { errno = EINVAL; return -1; }
    actions[sig] = action->sa_handler;
    return 0;
}
int __wrap_close(int fd)
{
    assert(fd >= 0 && close_count < (int)(sizeof(closed) / sizeof(closed[0])));
    closed[close_count++] = fd;
    if(fd == close_error) { errno = EIO; return -1; }
    if(fd < 3) missing_stdio = fd;
    return 0;
}
int __wrap_open(const char *path, int flags, ...)
{
    int fd = missing_stdio;
    assert(!strcmp(path, "/dev/null") && flags == O_RDWR && fd >= 0);
    ++opens;
    missing_stdio = -1;
    return fd;
}
int __wrap_fcntl(int fd, int cmd, ...)
{
    if(cmd == F_GETFD)
    {
        assert(fd >= 0 && fd < 3);
        if(fd == missing_stdio) { errno = EBADF; return -1; }
        return 0;
    }
    assert(fd == 70 && (cmd == F_GETFL || cmd == F_SETFL));
    return 0;
}
int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == PF_INET && type == SOCK_STREAM && protocol == IPPROTO_TCP);
    ++sockets;
    assert(options.lock_fd == -1 && options.tcp_server_pid == 0 && options.digest_cache == NULL);
    if(socket_error) { errno = EIO; return -1; }
    return 70;
}
int __wrap_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
    (void)value; (void)len; assert(fd == 70 && level == SOL_SOCKET && name == SO_REUSEADDR); return 0;
}
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    (void)addr; (void)len; assert(fd == 70); return 0;
}
int __wrap_listen(int fd, int backlog) { assert(fd == 70 && backlog == 1); return 0; }
int __wrap_select(int nfds, fd_set *r, fd_set *w, fd_set *e, struct timeval *tv)
{
    assert(nfds == 71 && FD_ISSET(70,r) && !w && !e && tv);
    if(select_mode == 1) return 1;
    if(select_mode == 2) { actions[SIGINT](SIGINT); errno = EINTR; return -1; }
    actions[SIGTERM](SIGTERM);
    return 0;
}
int __wrap_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    (void)addr; assert(fd == 70 && *len == sizeof(struct sockaddr_in)); ++accepts; return 71;
}
int __wrap_shutdown(int fd, int how) { assert(fd == 71 && how == SHUT_RDWR); ++shutdowns; return 0; }
int __wrap_usleep(useconds_t duration)
{
    assert(duration == 1000000);
    if(actions[SIGTERM] == tcp_worker_signal) actions[SIGTERM](SIGTERM);
    return 0;
}
pid_t __wrap_waitpid(pid_t pid, int *status, int flags)
{
    assert(pid == child_pid && flags == WNOHANG);
    if(wait_result) { *status = 0; return pid; }
    return 0;
}
void __wrap__exit(int code) { stopped_code = code; longjmp(terminal, 1); }

static void reset(void)
{
    memset(&options, 0, sizeof(options));
    memset(actions, 0, sizeof(actions));
    options.lock_fd = 20;
    options.digest_cache = (struct replay_store *)(void *)&replay_token;
    options.tcp_server_pid = child_pid;
    options.tcp_server_owner = parent_pid;
    options.tcp_stop_result = STOP_NOT_ATTEMPTED;
    options.tcpserv_port = 12345;
    fork_result = 0; observed_parent = parent_pid;
    stopped_code = -1; close_error = -1; missing_stdio = -1;
    fork_calls = masks = installs = close_count = replay_releases = logging_detaches = 0;
    sockets = accepts = shutdowns = opens = 0;
    socket_error = select_mode = wait_result = last_error = 0;
    action_error = fail_block = fail_restore = 0;
    got_signal = got_sighup = got_sigint = got_sigterm = got_sigusr1 = got_sigusr2 = 0;
    sigemptyset(&initial_mask); sigaddset(&initial_mask, SIGUSR1);
    current_mask = initial_mask;
    tcp_worker_stop = 0;
}
static int count_closed(int fd)
{
    int i, n = 0;
    for(i = 0; i < close_count; i++) if(closed[i] == fd) ++n;
    return n;
}
static void child(const int *fds, size_t count)
{
    if(setjmp(terminal) == 0) { (void)tcp_spawn(&options, fds, count); assert(0); }
}
static void child_restart(const int *fds, size_t count)
{
    wait_result = 1;
    if(setjmp(terminal) == 0) { tcp_child_service(&options, &last_error, fds, count); assert(0); }
}
static void pass(int n) { printf("PASS TCP-ISO-T%02d\n", n); }
int main(void)
{
    const int pcap[] = {30, 30, -1, 31};
    const int nfq[] = {32};
    const int std_capture[] = {0};
    const int unidentified[] = {-1, -1};
    reset(); fork_result = child_pid; assert(run_tcp_server(&options) == child_pid && options.tcp_server_owner == parent_pid && fork_calls == 1); pass(1);
    reset(); fork_result = -1; assert(run_tcp_server(&options) == -1 && errno == EAGAIN && options.tcp_server_pid == -1 && masks == 2); pass(2);
    reset(); child(NULL,0); assert(options.tcp_server_pid == 0 && options.tcp_server_owner == 0 && options.tcp_stop_result == STOP_NOT_ATTEMPTED); pass(3);
    assert(stopped_code == EXIT_SUCCESS); pass(4);
    reset(); fork_result = child_pid; assert(run_tcp_server(&options) == child_pid && close_count == 0 && options.lock_fd == 20); pass(5);
    reset(); child(NULL,0); assert(options.lock_fd == -1 && count_closed(20)==1); pass(6);
    reset(); options.lock_fd=-1; child(NULL,0); assert(close_count==1 && count_closed(70)==1); pass(7);
    reset(); child(NULL,0); assert(replay_releases == 1 && options.digest_cache == NULL); pass(8);
    reset(); fork_result=child_pid; assert(run_tcp_server(&options)==child_pid && replay_releases==0 && options.digest_cache != NULL); pass(9);
    reset(); child(pcap,4); assert(count_closed(30)==1 && count_closed(31)==1); pass(10);
    reset(); child(NULL,0); assert(installs==6 && got_signal==0 && sigismember(&current_mask,SIGTERM)==0); pass(11);
    assert(tcp_worker_stop==1 && stopped_code==EXIT_SUCCESS); pass(12);
    reset(); select_mode=2; child(NULL,0); assert(tcp_worker_stop==1 && stopped_code==EXIT_SUCCESS); pass(13);
    assert(actions[SIGHUP]==SIG_IGN && actions[SIGUSR1]==SIG_IGN && actions[SIGUSR2]==SIG_IGN); pass(14);
    assert(actions[SIGCHLD]==SIG_DFL); reset(); tcp_child_service(&options,&last_error,nfq,1); assert(fork_calls==0 && close_count==0 && options.tcp_server_pid==child_pid); pass(15);
    reset(); observed_parent=1; child(NULL,0); assert(sockets==0 && stopped_code==EXIT_SUCCESS); pass(16);
    reset(); select_mode=1; child(NULL,0); assert(accepts==1 && shutdowns==1 && count_closed(71)==1 && count_closed(70)==1); pass(17);
    assert(replay_releases==1 && logging_detaches==1 && options.tcp_server_owner==0); pass(18);
    assert(stopped_code==EXIT_SUCCESS); pass(19);
    reset(); socket_error=1; child(NULL,0); assert(stopped_code==EXIT_FAILURE && sockets==1 && count_closed(20)==1);
    reset(); close_error=20; child(NULL,0); assert(stopped_code==EXIT_FAILURE && sockets==0 && count_closed(20)==1);
    reset(); action_error=1; child(NULL,0); assert(stopped_code==EXIT_FAILURE && sockets==0); pass(20);
    reset(); fork_result=child_pid; assert(run_tcp_server(&options)==child_pid && masks==2 && installs==0 && sigismember(&current_mask,SIGUSR1)==1 && sigismember(&current_mask,SIGTERM)==0);
    reset(); fail_block=1; assert(run_tcp_server(&options)<0 && fork_calls==0);
    reset(); fork_result=child_pid; fail_restore=1; assert(run_tcp_server(&options)<0 && options.tcp_server_pid==child_pid); pass(21);
    reset(); wait_result=1; fork_result=child_pid; tcp_child_service(&options,&last_error,nfq,1); assert(fork_calls==1 && close_count==0 && options.tcp_server_pid==child_pid); pass(22);
    reset(); child(NULL,0); assert(count_closed(20)==1 && close_count==2 && sockets==1); pass(25);
    reset(); child_restart(pcap,4); assert(count_closed(30)==1 && count_closed(31)==1 && replay_releases==1 && stopped_code==EXIT_SUCCESS);
    reset(); assert(tcp_spawn(&options,unidentified,2)<0 && fork_calls==0 && close_count==0 && errno==EINVAL); pass(26);
    reset(); child_restart(nfq,1); assert(count_closed(32)==1 && close_count==3); pass(27);
    reset(); child(std_capture,1); assert(count_closed(0)==1 && opens==1 && stopped_code==EXIT_SUCCESS);
    reset(); fork_result=child_pid; assert(tcp_spawn(&options,pcap,4)==child_pid && close_count==0 && logging_detaches==0 && options.lock_fd==20 && options.digest_cache!=NULL); pass(28);
    {
        struct readiness startup = READINESS_INIT;
        reset();
        startup.state = RDY_READY;
        startup.legacy_fd = 41;
        options.readiness = &startup;
        child(NULL,0);
        assert(options.readiness == NULL && startup.legacy_fd == -1 &&
            startup.state == RDY_DISABLED && count_closed(41) == 1);
    }
    return 0;
}
