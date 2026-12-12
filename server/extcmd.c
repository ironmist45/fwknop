/**
 * \file server/extcmd.c
 *
 * \brief Routines for executing and processing external commands.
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
#include "extcmd.h"
#include "log_msg.h"
#include "utils.h"

#include <errno.h>
#include <signal.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <time.h>

#if HAVE_SYS_WAIT_H
  #include <sys/wait.h>
#endif

/*
static sig_atomic_t got_sigalrm; 
*/

/* Takes a file descriptor and makes it non-blocking.
static int
set_nonblock(int fd)
{
    int val;

    if((val = fcntl(fd, F_GETFL, 0)) < 0)
    {
        perror("fcntl F_GETFL error:");
        return(-1);
    }

    val |= O_NONBLOCK;

    if(fcntl(fd, F_SETFL, val) < 0)
    {
        perror("fcntl F_SETFL error setting O_NONBLOCK");
        return(-1);
    }

    return(0);
}

static void 
alarm_handler(int sig)
{
    got_sigalrm = 1;
}
*/

/* Keep pipe descriptors away from standard streams, even if the caller
 * inherited a closed stdin/stdout/stderr. */
static int
make_pipe(int fd[2])
{
    int i, replacement;
    if(pipe(fd) < 0)
        return -1;
    for(i = 0; i < 2; i++)
    {
        if(fd[i] <= STDERR_FILENO)
        {
            replacement = fcntl(fd[i], F_DUPFD, STDERR_FILENO + 1);
            if(replacement < 0)
            {
                close(fd[0]);
                close(fd[1]);
                return -1;
            }
            close(fd[i]);
            fd[i] = replacement;
        }
    }
    return 0;
}

#if FIREWALL_IPTABLES
#include <poll.h>
#include <stdint.h>

static int64_t
expiry_clock_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Return success only for a complete stream and a confirmed zero exit.
 * Block the daemon's SIGCHLD reaper while this call owns the child. */
int
run_expiry_command(char *const argv[], char *output, size_t capacity, int timeout_ms)
{
    int fd[2], status, ok = 0, eof = 0;
    pid_t pid, waited;
    size_t used = 0;
    int64_t start = expiry_clock_ms();
    sigset_t blocked, previous;
    if (capacity == 0 || start < 0 || timeout_ms <= 0) return 0;
    output[0] = '\0';
#if AFL_FUZZING
    return 0;
#endif
    if (make_pipe(fd) < 0) return 0;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &blocked, &previous) != 0) goto close_pipe;
    pid = fork();
    if (pid == 0) {
        close(fd[0]);
        if (dup2(fd[1], STDOUT_FILENO) < 0 || dup2(fd[1], STDERR_FILENO) < 0)
            _exit(126);
        close(fd[1]);
        if (sigprocmask(SIG_SETMASK, &previous, NULL) != 0 || chdir("/") != 0)
            _exit(126);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(fd[1]);
    if (pid < 0) goto restore;
    for (;;) {
        struct pollfd read_fd = {fd[0], POLLIN, 0};
        int64_t now = expiry_clock_ms();
        if (now < start || now - start >= timeout_ms) break;
        int remaining = timeout_ms - (int)(now - start);
        if (eof) {
            waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid) {
                ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
                goto restore;
            }
            if (waited < 0 && errno != EINTR) goto restore;
            poll(NULL, 0, remaining < 10 ? remaining : 10);
            continue;
        }
        int ready = poll(&read_fd, 1, remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(read_fd.revents & (POLLIN | POLLHUP))) break;
        char chunk[4096];
        ssize_t n = read(fd[0], chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || (size_t)n >= capacity - used ||
                memchr(chunk, '\0', (size_t)n) != NULL) break;
        if (n == 0) { eof = 1; continue; }
        memcpy(output + used, chunk, (size_t)n);
        used += (size_t)n;
        output[used] = '\0';
    }
    kill(pid, SIGKILL);
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
restore:
    close(fd[0]);
    if (sigprocmask(SIG_SETMASK, &previous, NULL) != 0) ok = 0;
    if (!ok) output[0] = '\0';
    return ok;
close_pipe:
    close(fd[0]);
    close(fd[1]);
    return 0;
}
#endif

/* The existing strtoargv() has a fixed argument scratch buffer. Check
 * token lengths first, and reject empty commands before fork. */
static int
valid_command(const char *cmd)
{
    size_t len = 0;
    int have_arg = 0;
    const unsigned char *p = (const unsigned char *)cmd;
    if(p == NULL || strlen(cmd) > INT_MAX)
        return 0;
    for(; *p != '\0'; p++)
    {
        if(isspace(*p))
            len = 0;
        else
        {
            have_arg = 1;
            if(++len >= MAX_ARGS_LINE_LEN)
                return 0;
        }
    }
    return have_arg;
}

/* The single-threaded daemon's SIGCHLD handler calls waitpid(-1).
 * Keep synchronous children private until their status has been collected.
 * Restore the caller's exact mask in the child before running any command. */
static pid_t
fork_command(sigset_t *previous)
{
    sigset_t blocked;
    pid_t pid;

    if(sigemptyset(&blocked) != 0 || sigaddset(&blocked, SIGCHLD) != 0 ||
            sigprocmask(SIG_BLOCK, &blocked, previous) != 0)
        return -1;

    pid = fork();
    if(pid == 0)
    {
        if(sigprocmask(SIG_SETMASK, previous, NULL) != 0)
            _exit(126);
    }
    else if(pid < 0)
    {
        int saved_errno = errno;
        if(sigprocmask(SIG_SETMASK, previous, NULL) == 0)
            errno = saved_errno;
    }
    return pid;
}

static int
wait_command(pid_t pid, int *status, const sigset_t *previous)
{
    pid_t waited;
    int raw;
    do {
        waited = waitpid(pid, &raw, 0);
    } while(waited < 0 && errno == EINTR);
    if(waited == pid)
        *status = raw;
    if(sigprocmask(SIG_SETMASK, previous, NULL) != 0 || waited != pid)
        return EXTCMD_EXECUTION_ERROR;
    if(!WIFEXITED(raw) || WEXITSTATUS(raw) != 0)
        return EXTCMD_EXECUTION_ERROR;
    return EXTCMD_SUCCESS_ALL_OUTPUT;
}

static void
exec_command(uid_t uid, gid_t gid, const char *cmd, char **argv_new)
{
    if(chdir("/") != 0)
        _exit((unsigned char)EXTCMD_CHDIR_ERROR);
    if(gid > 0 && setgid(gid) < 0)
        _exit((unsigned char)EXTCMD_SETGID_ERROR);
    if(uid > 0 && setuid(uid) < 0)
        _exit((unsigned char)EXTCMD_SETUID_ERROR);
#if HAVE_EXECVP
    (void)cmd;
    execvp(argv_new[0], argv_new);
#else
    (void)argv_new;
    execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
#endif
    _exit(127);
}

/* Read to EOF even after a match or after the destination is full. A
 * search is only authoritative if the complete stream was examined.
 * Bound the search line scratch space; oversized lines are errors,
 * never false absence. A final unterminated line at EOF is complete. */
static int
capture_output(int fd, char *out, size_t cap, int cflag,
        const char *needle, int *match)
{
    char chunk[IO_READ_BUF_LEN], line[MAX_ARGS_LINE_LEN];
    size_t used = 0, last_nl = 0, line_len = 0, i;
    int status = 0, line_no = 1, line_over = 0;
    ssize_t n;
    for(;;)
    {
        n = read(fd, chunk, sizeof(chunk));
        if(n < 0 && errno == EINTR)
            continue;
        if(n < 0)
        {
            status |= EXTCMD_STDOUT_READ_ERROR;
            break;
        }
        if(n == 0)
            break;
        for(i = 0; i < (size_t)n; i++)
        {
            char ch = chunk[i];
            if(ch == '\0')
            {
                status |= EXTCMD_STDOUT_READ_ERROR;
                continue;
            }
            if(needle == NULL)
            {
                if(out != NULL && used < cap - 1)
                {
                    out[used++] = ch;
                    if(ch == '\n') last_nl = used;
                }
                else if(out != NULL)
                    status |= EXTCMD_SUCCESS_PARTIAL_STDOUT;
            }
            else
            {
                if(line_len < sizeof(line) - 1)
                    line[line_len++] = ch;
                else
                    line_over = 1;
                if(ch == '\n')
                {
                    if(line_over)
                        status |= EXTCMD_STDOUT_READ_ERROR;
                    else
                    {
                        line[line_len] = '\0';
                        if(*match == 0 && !IS_EMPTY_LINE(line[0]) &&
                                strstr(line, needle) != NULL)
                        {
                            *match = line_no;
                            if(out != NULL)
                            {
                                if(line_len >= cap)
                                    status |= EXTCMD_SUCCESS_PARTIAL_STDOUT;
                                else
                                    memcpy(out, line, line_len + 1);
                            }
                        }
                    }
                    line_len = 0;
                    line_over = 0;
                    if(line_no == INT_MAX)
                        status |= EXTCMD_STDOUT_READ_ERROR;
                    else
                        line_no++;
                }
            }
        }
    }
    if(needle != NULL)
    {
        if(line_over)
            status |= EXTCMD_STDOUT_READ_ERROR;
        else if(line_len != 0 && *match == 0)
        {
            line[line_len] = '\0';
            if(!IS_EMPTY_LINE(line[0]) && strstr(line, needle) != NULL)
            {
                *match = line_no;
                if(out != NULL)
                {
                    if(line_len >= cap)
                        status |= EXTCMD_SUCCESS_PARTIAL_STDOUT;
                    else
                        memcpy(out, line, line_len + 1);
                }
            }
        }
    }
    else if(out != NULL)
    {
        if((status & EXTCMD_SUCCESS_PARTIAL_STDOUT) &&
                !(cflag & ALLOW_PARTIAL_LINES))
            used = last_nl;
        out[used] = '\0';
    }
    return status;
}

/* timeout remains an unused compatibility parameter. pid_status holds
 * raw wait status, or -1 when no child status could be obtained. */
static int
_run_extcmd(uid_t uid, gid_t gid, const char *cmd, char *so_buf,
        const size_t so_buf_sz, const int cflag, const int timeout,
        const char *substr_search, int *pid_status,
        const fko_srv_options_t * const opts)
{
    char *argv_new[MAX_CMDLINE_ARGS] = {0};
    int argc_new = 0, fd[2], capture, retval = 0, match = 0;
    pid_t pid;
    sigset_t previous;
    (void)timeout;
    if(pid_status == NULL)
        return EXTCMD_ARGV_ERROR;
    *pid_status = -1;
    if(so_buf != NULL && so_buf_sz == 0)
        return EXTCMD_ARGV_ERROR;
    if(so_buf != NULL) so_buf[0] = '\0';
#if AFL_FUZZING
    /* Preserve the fuzzing profile's deliberate no-execution contract. */
    *pid_status = 0;
    return 0;
#endif
    if(!valid_command(cmd) || !strtoargv(cmd, argv_new, &argc_new))
        return EXTCMD_ARGV_ERROR;
    capture = (so_buf != NULL || substr_search != NULL);
    if(capture && make_pipe(fd) < 0)
    {
        free_argv(argv_new, &argc_new);
        return EXTCMD_PIPE_ERROR;
    }
    pid = fork_command(&previous);
    if(pid == 0)
    {
        if(capture)
        {
            close(fd[0]);
            if(dup2(fd[1], STDOUT_FILENO) < 0 ||
                    ((cflag & WANT_STDERR) && dup2(fd[1], STDERR_FILENO) < 0))
                _exit(126);
            if(!(cflag & WANT_STDERR)) close(STDERR_FILENO);
            close(fd[1]);
        }
        exec_command(uid, gid, cmd, argv_new);
        _exit(127);
    }
    free_argv(argv_new, &argc_new);
    if(pid < 0)
    {
        if(capture) { close(fd[0]); close(fd[1]); }
        return EXTCMD_FORK_ERROR;
    }
    if(capture)
    {
        close(fd[1]);
        retval = capture_output(fd[0], so_buf, so_buf_sz, cflag,
                substr_search, &match);
        close(fd[0]);
    }
    retval |= wait_command(pid, pid_status, &previous);
    if(opts != NULL && opts->verbose > 1)
        log_msg(LOG_INFO, "run_extcmd(): returning %d, raw pid_status: %d",
                retval, *pid_status);
    if(substr_search != NULL)
    {
        if(retval != 0)
        {
            if(so_buf != NULL) so_buf[0] = '\0';
            return EXTCMD_SEARCH_ERROR;
        }
        return match;
    }
    return retval;
}


#if 0 /* --DSS the original method that did not work on some systems */

    /* Create the pipes we will use for getting stdout and stderr
     * from the child process.
    */
    if(pipe(so) != 0)
        return(EXTCMD_PIPE_ERROR);

    if(pipe(se) != 0)
        return(EXTCMD_PIPE_ERROR);

    /* Fork off a child process to run the command and provide its outputs.
    */
    pid = fork();
    if(pid == -1)
    {
        return(EXTCMD_FORK_ERROR);
    }
    else if (pid == 0)
    {
        /* We are the child, so we dup stdout and stderr to our respective
         * write-end of the pipes, close stdin and the read-end of the pipes
         * (since we don't need them here).  Then use system() to run the
         * command and exit with the exit status of that command so we can
         * grab it from the waitpid call in the parent.
        */
        close(fileno(stdin));
        dup2(so[1], fileno(stdout));
        dup2(se[1], fileno(stderr));
        close(so[0]);
        close(se[0]);

        /* If user is not null, then we setuid to that user before running the
         * command.
        */
        if(uid > 0)
        {
            if(setuid(uid) < 0)
            {
                exit(EXTCMD_SETUID_ERROR);
            }
        }

        /* --DSS XXX: Would it be more efficient to use one of the exec()
         *            calls (i.e. 'return(execvp(ext_cmd, &argv[1]));')?
         *            For now, we use system() and exit with the external
         *            command exit status.
        */
        exit(WEXITSTATUS(system(cmd)));
    }

    /* Parent from here */

    /* Give the exit status an initial value of -1.
    */
    *status = -1;

    /* Close the write-end of the pipes (we are only reading).
    */
    close(so[1]);
    close(se[1]);

    /* Set our pipes to non-blocking
    */
    set_nonblock(so[0]);
    set_nonblock(se[0]);

    tv.tv_sec = EXTCMD_DEF_TIMEOUT;
    tv.tv_usec = 0;

    /* Initialize and setup our file descriptor sets for select.
    */
    FD_ZERO(&rfds);
    FD_ZERO(&efds);
    FD_SET(so[0], &rfds);
    FD_SET(se[0], &rfds);
    FD_SET(so[0], &efds);
    FD_SET(se[0], &efds);

    /* Start with fully clear buffers.
    */
    memset(so_buf, 0x0, so_buf_sz);
    memset(se_buf, 0x0, se_buf_sz);

    /* Read both stdout and stderr piped from the child until we get eof,
     * fill the buffers, or error out.
    */
    while(so_buf_remaining > 0 || se_buf_remaining > 0)
    {
        selval = select(8, &rfds, NULL, &efds, &tv);

        if(selval == -1)
        {
            /* Select error - so kill the child and bail.
            */
            kill(pid, SIGTERM);
            retval |= EXTCMD_SELECT_ERROR;
            break;
        }

        if(selval == 0)
        {
            /* Timeout - so kill the child and bail
            */
            kill(pid, SIGTERM);
            retval |= EXTCMD_EXECUTION_TIMEOUT;
            break;
        }

        /* The stdout pipe...
        */
        bytes_read = read(so[0], so_read_buf, IO_READ_BUF_LEN);
        if(so_buf_remaining > 0)
        {
            if(bytes_read > 0)
            {
                /* We have data, so process it...
                */
                if(bytes_read > so_buf_remaining)
                {
                    bytes_read = so_buf_remaining;
                    retval |= EXTCMD_SUCCESS_PARTIAL_STDOUT;
                }

                memcpy(so_buf, so_read_buf, bytes_read);
                so_buf += bytes_read;
                so_buf_remaining -= bytes_read;
            }
            else if(bytes_read < 0)
            {
                /* Anything other than EAGAIN or EWOULDBLOCK is conisdered
                 * error enough to bail.  We are done here so we force the
                 * buf_remaining value to 0.
                */
                if(errno != EAGAIN && errno != EWOULDBLOCK)
                {
                    retval |= EXTCMD_STDOUT_READ_ERROR;
                    so_buf_remaining = 0;
                }
            }
            else
            {
                /* Bytes read was 0 which indicate end of file. So we are
                 * done.
                */
                so_buf_remaining = 0;
            }
        }
        else
            break;

        /* The stderr pipe...
        */
        bytes_read = read(se[0], se_read_buf, IO_READ_BUF_LEN);
        if(se_buf_remaining > 0)
        {
            if(bytes_read > 0)
            {
                /* We have data, so process it...
                */
                if(bytes_read > se_buf_remaining)
                {
                    bytes_read = se_buf_remaining;
                    retval |= EXTCMD_SUCCESS_PARTIAL_STDERR;
                }

                memcpy(se_buf, se_read_buf, bytes_read);
                se_buf += bytes_read;
                se_buf_remaining -= bytes_read;
            }
            else if(bytes_read < 0)
            {
                /* Anything other than EAGAIN or EWOULDBLOCK is conisdered
                 * error enough to bail.  We are done here so we force the
                 * buf_remaining value to 0.
                */
                if(errno != EAGAIN && errno != EWOULDBLOCK)
                {
                    retval |= EXTCMD_STDERR_READ_ERROR;
                    se_buf_remaining = 0;
                }
            }
            else
            {
                /* Bytes read was 0 which indicate end of file. So we are
                 * done.
                */
                se_buf_remaining = 0;
            }
        }
        else
            break;
    }

    close(so[0]);
    close(se[0]);

    /* Wait for the external command to finish and capture its exit status.
    */
    waitpid(pid, status, 0);

    if(*status != 0)
        retval != EXTCMD_EXECUTION_ERROR;

    /* Return the our status of this operation command.
    */
    return(retval);
}
#endif

/* Block SIGPIPE only around the parent's writes. Consume a newly generated
 * pending SIGPIPE before restoring the mask; do not consume a pre-existing
 * pending signal. The daemon is single-threaded in this execution path. */
static int
write_complete(int fd, const char *text)
{
    sigset_t blocked, old, pending;
    struct timespec zero = {0, 0};
    size_t remaining = strlen(text);
    ssize_t n;
    int status = 0, had_pending;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    if(sigprocmask(SIG_BLOCK, &blocked, &old) < 0)
        return EXTCMD_WRITE_ERROR;
    if(sigpending(&pending) < 0)
    {
        sigprocmask(SIG_SETMASK, &old, NULL);
        return EXTCMD_WRITE_ERROR;
    }
    had_pending = sigismember(&pending, SIGPIPE);
    while(remaining > 0)
    {
        n = write(fd, text, remaining > 16384 ? 16384 : remaining);
        if(n < 0 && errno == EINTR) continue;
        if(n <= 0)
        {
            if(n < 0 && errno == EPIPE && had_pending == 0)
                while(sigtimedwait(&blocked, NULL, &zero) < 0 && errno == EINTR) {}
            status = EXTCMD_WRITE_ERROR;
            break;
        }
        text += n;
        remaining -= (size_t)n;
    }
    if(sigprocmask(SIG_SETMASK, &old, NULL) < 0)
        status = EXTCMD_WRITE_ERROR;
    return status;
}

int _run_extcmd_write(const char *cmd, const char *cmd_write, int *pid_status,
        const fko_srv_options_t * const opts)
{
    char *argv_new[MAX_CMDLINE_ARGS] = {0};
    int argc_new = 0, fd[2], retval, wait_result;
    pid_t pid;
    sigset_t previous;
    if(pid_status == NULL) return EXTCMD_ARGV_ERROR;
    *pid_status = -1;
#if AFL_FUZZING
    *pid_status = 0;
    return 0;
#endif
    if(cmd_write == NULL || !valid_command(cmd) ||
            !strtoargv(cmd, argv_new, &argc_new))
        return EXTCMD_ARGV_ERROR;
    if(make_pipe(fd) < 0)
    {
        free_argv(argv_new, &argc_new);
        return EXTCMD_PIPE_ERROR;
    }
    pid = fork_command(&previous);
    if(pid == 0)
    {
        close(fd[1]);
        if(dup2(fd[0], STDIN_FILENO) < 0) _exit(126);
        close(fd[0]);
        exec_command(ROOT_UID, ROOT_GID, cmd, argv_new);
        _exit(127);
    }
    free_argv(argv_new, &argc_new);
    if(pid < 0)
    {
        close(fd[0]); close(fd[1]);
        return EXTCMD_FORK_ERROR;
    }
    close(fd[0]);
    retval = write_complete(fd[1], cmd_write);
    close(fd[1]);
    wait_result = wait_command(pid, pid_status, &previous);
    if(retval == 0) retval = wait_result;
    if(opts != NULL && opts->verbose > 1)
        log_msg(LOG_INFO, "run_extcmd_write(): returning %d, raw pid_status: %d",
                retval, *pid_status);
    return retval;
}

/* _run_extcmd() wrapper, run an external command.
*/
int
run_extcmd(const char *cmd, char *so_buf, const size_t so_buf_sz,
        const int want_stderr, const int timeout, int *pid_status,
        const fko_srv_options_t * const opts)
{
    return _run_extcmd(ROOT_UID, ROOT_GID, cmd, so_buf, so_buf_sz,
            want_stderr, timeout, NULL, pid_status, opts);
}

/* _run_extcmd() wrapper, run an external command as the specified user.
*/
int
run_extcmd_as(uid_t uid, gid_t gid, const char *cmd,char *so_buf,
        const size_t so_buf_sz, const int want_stderr, const int timeout,
        int *pid_status, const fko_srv_options_t * const opts)
{
    return _run_extcmd(uid, gid, cmd, so_buf, so_buf_sz,
            want_stderr, timeout, NULL, pid_status, opts);
}

/* _run_extcmd() wrapper, search command output for a substring.
*/
int
search_extcmd(const char *cmd, const int want_stderr, const int timeout,
        const char *substr_search, int *pid_status,
        const fko_srv_options_t * const opts)
{
    int result;
    if(substr_search == NULL || *substr_search == '\0')
    {
        if(pid_status != NULL) *pid_status = -1;
        return EXTCMD_SEARCH_ERROR;
    }
    result = _run_extcmd(ROOT_UID, ROOT_GID, cmd, NULL, 0, want_stderr,
            timeout, substr_search, pid_status, opts);
    return result < 0 ? EXTCMD_SEARCH_ERROR : result;
}

/* _run_extcmd() wrapper, search command output for a substring and return
 * the matching line.
*/
int
search_extcmd_getline(const char *cmd, char *so_buf, const size_t so_buf_sz,
        const int timeout, const char *substr_search, int *pid_status,
        const fko_srv_options_t * const opts)
{
    int result;
    if(substr_search == NULL || *substr_search == '\0' ||
            so_buf == NULL || so_buf_sz == 0)
    {
        if(pid_status != NULL) *pid_status = -1;
        if(so_buf != NULL && so_buf_sz != 0) so_buf[0] = '\0';
        return EXTCMD_SEARCH_ERROR;
    }
    so_buf[0] = '\0';
    result = _run_extcmd(ROOT_UID, ROOT_GID, cmd, so_buf, so_buf_sz,
            WANT_STDERR | WANT_STDOUT_GETLINE, timeout, substr_search,
            pid_status, opts);
    return result < 0 ? EXTCMD_SEARCH_ERROR : result;
}

/* _run_extcmd_write() wrapper, run a command which is expecting input via stdin
*/
int run_extcmd_write(const char *cmd, const char *cmd_write, int *pid_status,
        const fko_srv_options_t * const opts)
{
    return _run_extcmd_write(cmd, cmd_write, pid_status, opts);
}
