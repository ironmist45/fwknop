/* Descriptor ownership regression. All descriptor operations in the
 * production helpers are replaced by test doubles. No daemon is started,
 * and no real standard stream or PID file is opened, closed or changed.
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../server/fwknopd.h"

static int fake_open(const char *, int, ...);
static int fake_fcntl(int, int, ...);
static int fake_close(int);
static int fake_dup2(int, int);

#define main unused_daemon_main
#define open fake_open
#define fcntl fake_fcntl
#define close fake_close
#define dup2 fake_dup2
#include "../server/fwknopd.c"
#undef dup2
#undef close
#undef fcntl
#undef open
#undef main

static int original, moved, open_error, move_error, close_error_fd;
static int redirect_error_target, cleanup_error;
static int opens, moves, redirects, closes;
static int close_sequence[2], target_sequence[3];

static void reset(int fd)
{
    original = fd;
    moved = 9;
    open_error = move_error = cleanup_error = 0;
    close_error_fd = redirect_error_target = -1;
    opens = moves = redirects = closes = 0;
    memset(close_sequence, 0, sizeof(close_sequence));
    memset(target_sequence, 0, sizeof(target_sequence));
    errno = 0;
}

static int fake_open(const char *path, int flags, ...)
{
    assert(!strcmp(path, "/dev/null"));
    assert(flags == (O_RDWR|O_CLOEXEC));
    assert(++opens == 1 && !moves && !redirects && !closes);
    if(open_error)
    {
        errno = open_error;
        return -1;
    }
    return original;
}

static int fake_fcntl(int fd, int command, ...)
{
    va_list ap;
    int lower;
    va_start(ap, command);
    lower = va_arg(ap, int);
    va_end(ap);
    assert(fd == original && fd >= 0 && fd <= STDERR_FILENO);
    assert(command == F_DUPFD_CLOEXEC && lower == STDERR_FILENO + 1);
    assert(++moves == 1 && !redirects && !closes);
    if(move_error)
    {
        errno = move_error;
        return -1;
    }
    return moved;
}

static int fake_close(int fd)
{
    assert(closes < 2);
    close_sequence[closes++] = fd;
    if(fd == close_error_fd || cleanup_error)
    {
        errno = EIO;
        return -1;
    }
    errno = EBADF; /* Successful cleanup can leave errno unrelated. */
    return 0;
}

static int fake_dup2(int from, int to)
{
    assert(opens == 1 && from > STDERR_FILENO);
    assert(from == (original <= STDERR_FILENO ? moved : original));
    assert(redirects < 3 && to == redirects);
    if(original <= STDERR_FILENO)
        assert(closes == 1 && close_sequence[0] == original);
    else
        assert(!closes);
    target_sequence[redirects++] = to;
    if(to == redirect_error_target)
    {
        errno = EINTR;
        return -1;
    }
    return to;
}

static void pass(int n)
{
    printf("PASS PID-FD-LOCAL-%02d\n", n);
}

int main(void)
{
    int fd, t;
    for(fd = 3; fd <= 4; fd++)
    {
        reset(fd);
        assert(normalize_owned_fd(fd) == fd);
        assert(!opens && !moves && !closes && !redirects);
        pass(fd - 2);
    }
    for(fd = 0; fd <= 2; fd++)
    {
        reset(fd);
        assert(normalize_owned_fd(fd) == moved);
        assert(moves == 1 && closes == 1 && close_sequence[0] == fd);
        pass(3 + fd);
    }
    for(fd = 0; fd <= 2; fd++)
    {
        reset(fd);
        move_error = EMFILE;
        cleanup_error = 1;
        assert(normalize_owned_fd(fd) == -1 && errno == EMFILE);
        assert(moves == 1 && closes == 1 && close_sequence[0] == fd);
        pass(6 + fd);
    }
    for(fd = 0; fd <= 2; fd++)
    {
        reset(fd);
        close_error_fd = fd;
        assert(normalize_owned_fd(fd) == -1 && errno == EIO);
        assert(moves == 1 && closes == 2);
        assert(close_sequence[0] == fd && close_sequence[1] == moved);
        pass(9 + fd);
    }
    reset(-1);
    errno = ENOENT;
    assert(normalize_owned_fd(-1) == -1 && errno == ENOENT);
    assert(!moves && !closes);
    pass(12);
    for(fd = 0; fd <= 3; fd++)
    {
        reset(fd);
        assert(prepare_daemon_stdio() == 0);
        assert(opens == 1 && redirects == 3);
        assert(target_sequence[0] == 0 && target_sequence[1] == 1 &&
                target_sequence[2] == 2);
        assert(moves == (fd <= 2));
        assert(closes == (fd <= 2 ? 2 : 1));
        assert(close_sequence[closes-1] == (fd <= 2 ? moved : fd));
        pass(13 + fd);
    }
    reset(7);
    open_error = EACCES;
    assert(prepare_daemon_stdio() == -1 && errno == EACCES);
    assert(opens == 1 && !moves && !redirects && !closes);
    pass(17);
    reset(0);
    move_error = EMFILE;
    assert(prepare_daemon_stdio() == -1 && errno == EMFILE);
    assert(moves == 1 && !redirects && closes == 1);
    pass(18);
    reset(1);
    close_error_fd = original;
    assert(prepare_daemon_stdio() == -1 && errno == EIO);
    assert(moves == 1 && !redirects && closes == 2);
    pass(19);
    for(t = 0; t <= 2; t++)
    {
        reset(7);
        redirect_error_target = t;
        assert(prepare_daemon_stdio() == -1 && errno == EINTR);
        assert(redirects == t+1 && closes == 1 && close_sequence[0] == 7);
        pass(20 + t);
    }
    reset(7);
    close_error_fd = original;
    assert(prepare_daemon_stdio() == -1 && errno == EIO);
    assert(redirects == 3 && closes == 1);
    pass(23);
    reset(7);
    redirect_error_target = 2;
    cleanup_error = 1;
    assert(prepare_daemon_stdio() == -1 && errno == EINTR);
    assert(redirects == 3 && closes == 1);
    pass(24);
    return 0;
}
