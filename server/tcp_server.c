/**
 * \file server/tcp_server.c
 *
 * \brief Spawns off a dummy tcp server for fwknopd.  Its purpose is
 *          to accept a tcp connection, then drop it after the first packet.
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
#include "fwknopd_common.h"
#include "readiness.h"
#include "tcp_server.h"
#include "log_msg.h"
#include "utils.h"
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include "replay_cache.h"
#include "sig_handler.h"

#if HAVE_SYS_WAIT_H
  #include <sys/wait.h>
#endif

#if HAVE_SYS_SOCKET_H
  #include <sys/socket.h>
#endif
#if HAVE_ARPA_INET_H
  #include <arpa/inet.h>
#endif
#if HAVE_NETDB
  #include <netdb.h>
#endif

#include <fcntl.h>
#include <sys/select.h>
#include <syslog.h>

/* Observe only the registered child, in normal execution context.
 * A notification is not a prerequisite for polling a waitable child.
*/
struct tcp_child_status
tcp_child_observe(fko_srv_options_t *opts)
{
    const int original_errno = errno;
    struct tcp_child_status observation = {CHLD_NOT_TRACKED, 0, 0};
    int status, attempt;
    pid_t waited = 0;

    if(opts->tcp_server_pid <= 0)
        return observation;

    observation.pid = opts->tcp_server_pid;
    for(attempt = 0; attempt < 3; attempt++)
    {
        waited = waitpid(observation.pid, &status, WNOHANG);
        if(waited != -1 || errno != EINTR)
            break;
    }

    if(waited == 0)
        observation.result = CHLD_PENDING;
    else if(waited == observation.pid)
    {
        if(WIFEXITED(status))
        {
            observation.result = CHLD_EXITED;
            observation.detail = WEXITSTATUS(status);
            opts->tcp_server_pid = 0;
        }
        else if(WIFSIGNALED(status))
        {
            observation.result = CHLD_SIGNALED;
            observation.detail = WTERMSIG(status);
            opts->tcp_server_pid = 0;
        }
        else
            observation.result = CHLD_PENDING;
    }
    else if(waited == -1 && errno == ECHILD)
    {
        /* No waitable child: discard the stale ownership record, not a
         * fabricated termination result. Do not request a restart.
        */
        observation.result = CHLD_UNAVAILABLE;
        observation.detail = ECHILD;
        opts->tcp_child_unavailable = 1;
        opts->tcp_server_pid = 0;
    }
    else
    {
        observation.result = CHLD_ERROR;
        observation.detail = waited == -1 ? errno : EIO;
    }
    errno = original_errno;
    return observation;
}

/* A stop result is cached for the current registration. A failed reload
 * must not start another sequence of stop requests from clean_exit().
 */
static struct tcp_stop_status
tcp_stop_finish(fko_srv_options_t *opts, enum tcp_stop_result result, int detail)
{
    const struct tcp_stop_status stopped = {result, detail};
    opts->tcp_stop_result = result;
    opts->tcp_stop_detail = detail;
    return stopped;
}

static int
tcp_stop_now(uint64_t *ns)
{
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    if(ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
            (uint64_t)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000))
    {
        errno = EOVERFLOW;
        return -1;
    }
    *ns = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    return 0;
}

static struct tcp_stop_status
tcp_stop_observed(fko_srv_options_t *opts, struct tcp_child_status observed)
{
    if(observed.result == CHLD_EXITED || observed.result == CHLD_SIGNALED)
        return tcp_stop_finish(opts, STOP_CONFIRMED, observed.detail);
    if(observed.result == CHLD_UNAVAILABLE || observed.result == CHLD_NOT_TRACKED)
        return tcp_stop_finish(opts, STOP_UNAVAILABLE, ECHILD);
    return tcp_stop_finish(opts, STOP_ERROR, observed.detail);
}

/* Only the registering parent may control its still-waitable child. The
 * observer remains the sole consumer of the child's wait status.
 */
struct tcp_stop_status
tcp_child_stop(fko_srv_options_t *opts)
{
    const uint64_t budget = UINT64_C(1000000000);
    const uint64_t interval = UINT64_C(20000000);
    struct tcp_child_status observed;
    struct tcp_stop_status stopped;
    uint64_t start, now, previous, remaining;
    pid_t child;
    int phase, saved_errno;
    const int original_errno = errno;

    if(opts->tcp_stop_result != STOP_NOT_ATTEMPTED)
    {
        stopped = (struct tcp_stop_status){opts->tcp_stop_result, opts->tcp_stop_detail};
        return stopped;
    }
    if(opts->tcp_child_unavailable)
        return tcp_stop_finish(opts, STOP_UNAVAILABLE, ECHILD);
    if(opts->tcp_server_pid <= 0)
        return tcp_stop_finish(opts, STOP_NOT_TRACKED, 0);
    if(opts->tcp_server_owner != getpid())
        return tcp_stop_finish(opts, STOP_UNAVAILABLE, ECHILD);

    child = opts->tcp_server_pid;
    for(phase = 0; phase < 2; phase++)
    {
        observed = tcp_child_observe(opts);
        if(observed.result != CHLD_PENDING)
        {
            stopped = tcp_stop_observed(opts, observed);
            goto done;
        }
        if(opts->tcp_server_owner != getpid() || opts->tcp_server_pid != child)
        {
            stopped = tcp_stop_finish(opts, STOP_UNAVAILABLE, ECHILD);
            goto done;
        }
        if(tcp_stop_now(&start) < 0)
        {
            stopped = tcp_stop_finish(opts, STOP_ERROR, errno);
            goto done;
        }
        if(kill(child, phase == 0 ? SIGTERM : SIGKILL) < 0)
        {
            saved_errno = errno;
            observed = tcp_child_observe(opts);
            if(observed.result == CHLD_PENDING)
                stopped = tcp_stop_finish(opts, STOP_ERROR, saved_errno);
            else
                stopped = tcp_stop_observed(opts, observed);
            goto done;
        }
        previous = start;
        for(;;)
        {
            struct timespec delay;
            observed = tcp_child_observe(opts);
            if(observed.result != CHLD_PENDING)
            {
                stopped = tcp_stop_observed(opts, observed);
                goto done;
            }
            if(tcp_stop_now(&now) < 0)
            {
                stopped = tcp_stop_finish(opts, STOP_ERROR, errno);
                goto done;
            }
            if(now < previous)
            {
                stopped = tcp_stop_finish(opts, STOP_ERROR, EIO);
                goto done;
            }
            previous = now;
            if(now - start >= budget)
                break;
            remaining = budget - (now - start);
            delay.tv_sec = 0;
            delay.tv_nsec = (long)(remaining < interval ? remaining : interval);
            if(nanosleep(&delay, NULL) < 0 && errno != EINTR)
            {
                stopped = tcp_stop_finish(opts, STOP_ERROR, errno);
                goto done;
            }
        }
    }
    stopped = tcp_stop_finish(opts, STOP_TIMEOUT, ETIMEDOUT);
done:
    errno = original_errno;
    return stopped;
}

static int tcp_spawn(fko_srv_options_t *opts, const int *capture_fds,
        size_t capture_count);

/* Common periodic service for capture backends. Preserve the existing
 * single restart attempt and delay, but only for a confirmed termination.
*/
void
tcp_child_service(fko_srv_options_t *opts, int *last_error,
        const int *capture_fds, size_t capture_count)
{
    const struct tcp_child_status observed = tcp_child_observe(opts);

    if(observed.result == CHLD_ERROR)
    {
        if(*last_error != observed.detail)
            log_msg(LOG_WARNING, "Cannot observe TCP server child: %s",
                strerror(observed.detail));
        *last_error = observed.detail;
        return;
    }
    *last_error = 0;

    if(observed.result == CHLD_UNAVAILABLE)
    {
        log_msg(LOG_WARNING, "TCP server child status unavailable; no restart attempted.");
        return;
    }
    if(observed.result != CHLD_EXITED && observed.result != CHLD_SIGNALED)
        return;

    if(observed.result == CHLD_EXITED)
        log_msg(LOG_WARNING, "TCP server exited with status %i.", observed.detail);
    else
        log_msg(LOG_WARNING, "TCP server terminated by signal %i.", observed.detail);

    if(got_sighup || got_sigint || got_sigterm)
        return;

    usleep(1000000);
    if(got_sighup || got_sigint || got_sigterm)
        return;

    log_msg(LOG_WARNING, "Attempting TCP server restart.");
    if(tcp_spawn(opts, capture_fds, capture_count) <= 0)
    {
        if(opts->tcp_server_pid < 0)
            opts->tcp_server_pid = 0;
        log_msg(LOG_ERR, "TCP server restart failed.");
    }
}

#if !CODE_COVERAGE
static volatile sig_atomic_t tcp_worker_stop;

static void
tcp_worker_signal(int sig)
{
    (void)sig;
    tcp_worker_stop = 1;
}

/* Establish the child's policy while the relevant signals remain blocked. */
static int
tcp_worker_signals(const sigset_t *inherited)
{
    struct sigaction action;
    sigset_t mask = *inherited;
    const int signals[] = {SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2, SIGCHLD};
    size_t i;

    tcp_worker_stop = 0;
    memset(&action, 0, sizeof(action));
    if(sigemptyset(&action.sa_mask) < 0)
        return -1;
    for(i = 0; i < sizeof(signals) / sizeof(signals[0]); i++)
    {
        action.sa_handler = i < 2 ? tcp_worker_signal :
            (signals[i] == SIGCHLD ? SIG_DFL : SIG_IGN);
        if(sigaction(signals[i], &action, NULL) < 0 ||
            sigdelset(&mask, signals[i]) < 0)
            return -1;
    }
    return sigprocmask(SIG_SETMASK, &mask, NULL);
}

/* Drop only explicitly identified copies. Never invoke a parent backend's
 * cleanup API from this process. Do not retry close() on an uncertain fd.
 */
static int
tcp_worker_detach(fko_srv_options_t *opts, const int *capture_fds,
        size_t capture_count)
{
    const int pid_fd = opts->lock_fd;
    size_t i, j;
    int fd, replacement;

    if(readiness_detach(opts->readiness) < 0)
        return -1;
    opts->readiness = NULL;
    opts->lock_fd = -1;
    opts->tcp_server_pid = 0;
    opts->tcp_server_owner = 0;
    opts->tcp_child_unavailable = 0;
    opts->tcp_stop_result = STOP_NOT_ATTEMPTED;
    opts->tcp_stop_detail = 0;
    if(pid_fd >= 0 && close(pid_fd) < 0)
        return -1;
#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
    free_replay_list(opts);
#endif
    for(i = 0; i < capture_count; i++)
    {
        fd = capture_fds[i];
        if(fd < 0 || fd == pid_fd)
            continue;
        for(j = 0; j < i; j++)
            if(capture_fds[j] == fd)
                break;
        if(j == i && close(fd) < 0)
            return -1;
    }
    /* The logger opens its own syslog connection on its next use. Keep
     * missing standard streams reserved, rather than reusing them as sockets.
     */
    closelog();
    for(fd = 0; fd < 3; fd++)
    {
        if(fcntl(fd, F_GETFD) >= 0)
            continue;
        if(errno != EBADF)
            return -1;
        replacement = open("/dev/null", O_RDWR);
        if(replacement < 0)
            return -1;
        if(replacement != fd)
        {
            close(replacement);
            return -1;
        }
    }
    return 0;
}

static int
tcp_worker_done(pid_t parent)
{
    return tcp_worker_stop || getppid() != parent;
}
#endif

/* The worker owns only its listening and connected sockets. */
static int
tcp_worker(fko_srv_options_t *opts, pid_t parent, int *ready_fd, uint64_t deadline)
{
    int                 s_sock, c_sock, sfd_flags, selval;
    socklen_t           clen;
    int                 reuse_addr = 1, rv=1;
    fd_set              sfd_set;
    struct sockaddr_in  saddr, caddr;
    struct timeval      tv;
    char                sipbuf[MAX_IPV4_STR_LEN] = {0};

#if CODE_COVERAGE
    (void)parent;
#else
    if(tcp_worker_done(parent))
        return 1;
#endif

    /* Now, let's make a TCP server
    */
    if ((s_sock = socket(PF_INET, SOCK_STREAM, IPPROTO_TCP)) < 0)
    {
        log_msg(LOG_ERR, "run_tcp_server: socket() failed: %s",
            strerror(errno));
        return -1;
    }

    /* select() accepts descriptors within fd_set only. */
    if(s_sock >= FD_SETSIZE)
    {
        close(s_sock);
        return -1;
    }

    /* So that we can re-bind to it without TIME_WAIT problems
    */
    if(setsockopt(s_sock, SOL_SOCKET, SO_REUSEADDR, &reuse_addr, sizeof(reuse_addr)) == -1)
    {
        log_msg(LOG_ERR, "run_tcp_server: setsockopt error: %s",
            strerror(errno));
        close(s_sock);
        return -1;
    }

    /* Make our main socket non-blocking so we don't have to be stuck on
     * listening for incoming connections.
    */
    if((sfd_flags = fcntl(s_sock, F_GETFL, 0)) < 0)
    {
        log_msg(LOG_ERR, "run_tcp_server: fcntl F_GETFL error: %s",
            strerror(errno));
        close(s_sock);
        return -1;
    }

#if !CODE_COVERAGE
    sfd_flags |= O_NONBLOCK;

    if(fcntl(s_sock, F_SETFL, sfd_flags) < 0)
    {
        log_msg(LOG_ERR, "run_tcp_server: fcntl F_SETFL error setting O_NONBLOCK: %s",
            strerror(errno));
        close(s_sock);
        return -1;
    }
#endif

    /* Construct local address structure */
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family      = AF_INET;           /* Internet address family */
    saddr.sin_addr.s_addr = htonl(INADDR_ANY); /* Any incoming interface */
    saddr.sin_port        = htons(opts->tcpserv_port);  /* Local port */

    /* Bind to the local address */
    if (bind(s_sock, (struct sockaddr *) &saddr, sizeof(saddr)) < 0)
    {
        log_msg(LOG_ERR, "run_tcp_server: bind() failed: %s",
            strerror(errno));
        close(s_sock);

    /* In the case of code coverage, don't die on bind() fail, as netcat may be running  */
#if CODE_COVERAGE
        return 0;
#endif
        return -1;
    }

    /* Mark the socket so it will listen for incoming connections
     * (but only one at a time)
    */
    if (listen(s_sock, 1) < 0)
    {
        log_msg(LOG_ERR, "run_tcp_server: listen() failed: %s",
            strerror(errno));
        close(s_sock);
        return -1;
    }

    /* Confirm only initial listener setup to the owning daemon process. */
    if(*ready_fd >= 0)
    {
#if !CODE_COVERAGE
        if(tcp_worker_done(parent))
        {
            close(s_sock);
            return -1;
        }
#endif
        if(readiness_ack(ready_fd, deadline) < 0)
        {
            close(s_sock);
            return -1;
        }
    }

    /* Now loop and accept and drop connections after the first packet or a
     * short timeout.
    */
    while(1)
    {
#if !CODE_COVERAGE
        if(tcp_worker_done(parent))
            break;
#endif
        clen = sizeof(caddr);
        FD_ZERO(&sfd_set);

        /* Initialize and setup the socket for select.
        */
        FD_SET(s_sock, &sfd_set);

        /* Set our select timeout to 200 ms.
        */
        tv.tv_sec = 0;
        tv.tv_usec = 200000;

        selval = select(s_sock+1, &sfd_set, NULL, NULL, &tv);

        if(selval == -1)
        {
#if !CODE_COVERAGE
            if(errno == EINTR)
                continue;
#endif
            /* A worker error is local to this process. */
            log_msg(LOG_ERR, "run_tcp_server: select error socket: %s",
                strerror(errno));
            rv = -1;
            break;
        }

        if(selval == 0)
            continue;
#if !CODE_COVERAGE
        if(tcp_worker_done(parent))
            break;
#endif

        if(! FD_ISSET(s_sock, &sfd_set))
            continue;

        /* Wait for a client to connect
        */
        if((c_sock = accept(s_sock, (struct sockaddr *) &caddr, &clen)) < 0)
        {
#if !CODE_COVERAGE
            if(errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
#endif
            log_msg(LOG_ERR, "run_tcp_server: accept() failed: %s",
                strerror(errno));
            rv = -1;
            break;
        }

        if(opts->verbose)
        {
            memset(sipbuf, 0x0, MAX_IPV4_STR_LEN);
            inet_ntop(AF_INET, &(caddr.sin_addr.s_addr), sipbuf, MAX_IPV4_STR_LEN);
            log_msg(LOG_INFO, "tcp_server: Got TCP connection from %s.", sipbuf);
        }

        /* Though hacky and clunky, we just sleep for a second then
         * close the socket.  No need to read or write anything.  This
         * just gives the client a sufficient window to send their
         * request on this socket. In any case the socket is closed
         * after that time.
        */
#if !CODE_COVERAGE
        if(!tcp_worker_done(parent))
#endif
            usleep(1000000);
        shutdown(c_sock, SHUT_RDWR);
        close(c_sock);

#if CODE_COVERAGE
        break;
#endif
    } /* infinite while loop */

    close(s_sock);
    return rv;
}

/* Only the creating process returns from the production spawn path. */
static int
tcp_spawn(fko_srv_options_t *opts, const int *capture_fds,
        size_t capture_count)
{
    log_msg(LOG_INFO, "Kicking off TCP server to listen on port %i.",
            opts->tcpserv_port);
#if CODE_COVERAGE
    (void)capture_fds;
    (void)capture_count;
    int ready_fd = -1;
    return tcp_worker(opts, 0, &ready_fd, 0);
#else
    const int signals[] = {SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2, SIGCHLD};
    sigset_t block, previous;
    pid_t pid, parent = getpid();
    size_t i;
    int fork_error, result;
    int channel[2] = {-1, -1};
    const int confirm = capture_count == 0 && readiness_requires_tcp(opts->readiness);
    const uint64_t deadline = confirm ? opts->readiness->deadline : 0;

    if(capture_count != 0)
    {
        if(capture_fds == NULL)
        {
            errno = EINVAL;
            return -1;
        }
        /* An active backend with no identifiable descriptor has not supplied
         * a usable isolation context. Leave its parent resources alone.
         */
        for(i = 0; i < capture_count && capture_fds[i] < 0; i++)
            ;
        if(i == capture_count)
        {
            errno = EINVAL;
            return -1;
        }
    }
    if(sigemptyset(&block) < 0)
        return -1;
    for(i = 0; i < sizeof(signals) / sizeof(signals[0]); i++)
        if(sigaddset(&block, signals[i]) < 0)
            return -1;
    if(confirm && readiness_channel(channel) < 0)
        return -1;
    if(sigprocmask(SIG_BLOCK, &block, &previous) < 0)
    {
        const int saved = errno;
        readiness_close(&channel[0]);
        readiness_close(&channel[1]);
        errno = saved;
        return -1;
    }
    pid = fork();
    fork_error = errno;
    if(pid != 0)
    {
        const int writer_closed = readiness_close(&channel[1]);
        opts->tcp_server_pid = pid;
        if(pid > 0)
        {
            opts->tcp_server_owner = parent;
            opts->tcp_child_unavailable = 0;
            opts->tcp_stop_result = STOP_NOT_ATTEMPTED;
            opts->tcp_stop_detail = 0;
        }
        if(sigprocmask(SIG_SETMASK, &previous, NULL) < 0)
        {
            log_msg(LOG_ERR, "Cannot restore parent signal mask: %s", strerror(errno));
            /* Preserve a successful registration for parent-side supervision. */
            readiness_close(&channel[0]);
            return -1;
        }
        if(pid < 0 || writer_closed < 0)
        {
            readiness_close(&channel[0]);
            if(pid < 0)
                errno = fork_error;
            return -1;
        }
        if(confirm)
        {
            if(readiness_wait(&channel[0], deadline, sig_do_stop) < 0 ||
                    tcp_child_observe(opts).result != CHLD_PENDING)
            {
                log_msg(LOG_ERR, "Initial TCP listener was not confirmed.");
                return -1;
            }
            readiness_mark(opts->readiness, RDY_TCP);
        }
        errno = fork_error;
        return pid;
    }
    if(readiness_close(&channel[0]) < 0 ||
        tcp_worker_detach(opts, capture_fds, capture_count) < 0 ||
        tcp_worker_signals(&previous) < 0)
        _exit(EXIT_FAILURE);
    result = tcp_worker(opts, parent, &channel[1], deadline);
    readiness_close(&channel[1]);
    _exit(result < 0 ? EXIT_FAILURE : EXIT_SUCCESS);
#endif
}

int
run_tcp_server(fko_srv_options_t *opts)
{
    return tcp_spawn(opts, NULL, 0);
}

/***EOF***/
