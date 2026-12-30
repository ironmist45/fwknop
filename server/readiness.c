/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Process-owned initialization confirmation.
 * Local IPC only; a notification is not a health or SPA acceptance check.
 */

#include "readiness.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define RDY_BUDGET_NS UINT64_C(30000000000)
#define RDY_NS_MS UINT64_C(1000000)

static int now_ns(uint64_t *value)
{
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    if(ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
            (uint64_t)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec)/UINT64_C(1000000000))
    {
        errno = EOVERFLOW;
        return -1;
    }
    *value = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    return 0;
}

static int budget_ms(uint64_t deadline)
{
    uint64_t now, left;
    if(now_ns(&now) < 0)
        return -1;
    if(now >= deadline)
    {
        errno = ETIMEDOUT;
        return -1;
    }
    left = deadline - now;
    left = left/RDY_NS_MS + (left%RDY_NS_MS != 0);
    return left > INT_MAX ? INT_MAX : (int)left;
}

int readiness_close(int *fd)
{
    int saved = *fd;
    *fd = -1;
    return saved >= 0 ? close(saved) : 0;
}

/* Keep startup channels out of standard streams even with absent stdio. */
static int prepare_fd(int *fd)
{
    int flags, replacement;
    if(*fd < 3)
    {
        replacement = fcntl(*fd, F_DUPFD, 3);
        if(replacement < 0)
            return -1;
        if(readiness_close(fd) < 0)
        {
            int error = errno;
            close(replacement);
            errno = error;
            return -1;
        }
        *fd = replacement;
    }
    flags = fcntl(*fd, F_GETFD);
    if(flags < 0 || fcntl(*fd, F_SETFD, flags | FD_CLOEXEC) < 0)
        return -1;
    flags = fcntl(*fd, F_GETFL);
    if(flags < 0 || fcntl(*fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
#if !defined(MSG_NOSIGNAL) && defined(SO_NOSIGPIPE)
    {
        int one = 1;
        if(setsockopt(*fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) < 0)
            return -1;
    }
#elif !defined(MSG_NOSIGNAL)
    errno = ENOTSUP;
    return -1;
#endif
    return 0;
}

int readiness_channel(int pair[2])
{
    int error;
    pair[0] = pair[1] = -1;
    if(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0)
        return -1;
    if(prepare_fd(&pair[0]) == 0 && prepare_fd(&pair[1]) == 0)
        return 0;
    error = errno;
    readiness_close(&pair[0]);
    readiness_close(&pair[1]);
    errno = error;
    return -1;
}

static int send_flags(void)
{
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

/* A single positive byte and EOF represent a completed initialization. */
int readiness_ack(int *fd, uint64_t deadline)
{
    int result = -1, error;
    if(*fd < 0)
        return 0;
    if(budget_ms(deadline) >= 0)
    {
        ssize_t n = send(*fd, "R", 1, send_flags());
        if(n == 1)
            result = 0;
        else if(n >= 0)
            errno = EIO;
    }
    error = errno;
    /* Once submitted, a positive byte cannot be withdrawn. Do not retry
     * an uncertain close or report a contradictory negative result.
     * The receiving process still requires EOF before accepting it.
     */
    readiness_close(fd);
    errno = error;
    return result;
}

int readiness_wait(int *fd, uint64_t deadline, int (*cancel)(void))
{
    char message[2];
    size_t used = 0;
    int result = -1, error;
    while(*fd >= 0)
    {
        int ms, res;
        ssize_t n;
        struct pollfd watch = {*fd, POLLIN, 0};
        if(cancel && cancel()) { errno = EINTR; break; }
        ms = budget_ms(deadline);
        if(ms < 0) break;
        /* Check cancellation periodically even with restarted syscalls. */
        if(ms > 100) ms = 100;
        res = poll(&watch, 1, ms);
        if(res < 0 && errno == EINTR) continue;
        if(res < 0) break;
        if(res == 0) continue;
        if(watch.revents & POLLNVAL) { errno = EBADF; break; }
        if(cancel && cancel()) { errno = EINTR; break; }
        if(budget_ms(deadline) < 0) break;
        n = recv(*fd, message + used, sizeof(message) - used, 0);
        if(n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if(n < 0) break;
        if(n == 0)
        {
            if(used == 1 && message[0] == 'R') result = 0;
            else errno = EIO;
            break;
        }
        used += (size_t)n;
        if(used != 1 || message[0] != 'R') { errno = EIO; break; }
    }
    error = errno;
    if(readiness_close(fd) < 0 && result == 0)
        return -1;
    errno = error;
    return result;
}

static int notify_address(const char *path, struct sockaddr_un *addr, socklen_t *length)
{
    size_t n = strlen(path);
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    if(n < 2 || n >= sizeof(addr->sun_path) || (path[0] != '/' && path[0] != '@'))
    {
        errno = EINVAL;
        return -1;
    }
    memcpy(addr->sun_path, path, n + 1);
    if(path[0] == '@')
    {
#if defined(__linux__)
        addr->sun_path[0] = '\0';
        *length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n);
#else
        errno = ENOTSUP;
        return -1;
#endif
    }
    else
        *length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
    return 0;
}

int readiness_begin(struct readiness *r, enum rdy_capture capture, int tcp,
        int foreground, int live, const char *notification)
{
    uint64_t now;
    struct sockaddr_un addr;
    socklen_t length;
    /* The process owns the initial contract, not each reload. */
    if(r->state == RDY_READY || r->state == RDY_DISABLED)
        return 0;
    if(r->state != RDY_UNSET)
    {
        errno = EINVAL;
        return -1;
    }
    if(notification && (!live || !foreground ||
                notify_address(notification, &addr, &length) < 0 ||
                strlen(notification) >= sizeof(r->notify_path)))
    {
        r->state = RDY_FAILED;
        errno = EINVAL;
        return -1;
    }
    if(!live)
    {
        r->state = RDY_DISABLED;
        return 0;
    }
    if((capture != RDY_PCAP && capture != RDY_NFQ && capture != RDY_UDP) ||
            (tcp && capture != RDY_PCAP))
    {
        r->state = RDY_FAILED;
        errno = EINVAL;
        return -1;
    }
    if(now_ns(&now) < 0)
    {
        r->state = RDY_FAILED;
        return -1;
    }
    if(now > UINT64_MAX - RDY_BUDGET_NS)
    {
        r->state = RDY_FAILED;
        errno = EOVERFLOW;
        return -1;
    }
    r->owner = getpid();
    r->capture = capture;
    r->required = RDY_PID | RDY_REPLAY | RDY_FIREWALL | (tcp ? RDY_TCP : 0);
    r->completed = 0;
    r->deadline = now + RDY_BUDGET_NS;
    if(notification) strcpy(r->notify_path, notification);
    r->state = RDY_STARTING;
    return 0;
}

int readiness_pending(const struct readiness *r)
{
    return r && r->state == RDY_STARTING && r->owner == getpid();
}

int readiness_requires_tcp(const struct readiness *r)
{
    return readiness_pending(r) && (r->required & RDY_TCP);
}

void readiness_mark(struct readiness *r, unsigned step)
{
    if(readiness_pending(r)) r->completed |= step & r->required;
}

int readiness_legacy_child(struct readiness *r, int *fd)
{
    if(!r || r->state != RDY_STARTING || r->legacy_fd >= 0 || *fd < 3)
    {
        errno = EINVAL;
        return -1;
    }
    r->owner = getpid();
    r->legacy_fd = *fd;
    *fd = -1;
    return 0;
}

static int notify_ready(const char *path)
{
    struct sockaddr_un addr;
    socklen_t length;
    int fd, error, result = -1;
    const char message[] = "READY=1";
    if(!*path) return 0;
    if(notify_address(path, &addr, &length) < 0) return -1;
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if(fd < 0) return -1;
    if(prepare_fd(&fd) == 0)
    {
        ssize_t n = sendto(fd, message, sizeof(message)-1, send_flags(),
                (const struct sockaddr *)&addr, length);
        if(n == (ssize_t)(sizeof(message)-1)) result = 0;
        else if(n >= 0) errno = EIO;
    }
    error = errno;
    /* The datagram, if sent, is already submitted; never repeat it. */
    readiness_close(&fd);
    errno = error;
    return result;
}

int readiness_capture(struct readiness *r, enum rdy_capture capture, int cancelled)
{
    if(!r || r->state == RDY_UNSET || r->state == RDY_DISABLED || r->state == RDY_READY)
        return 0;
    if(!readiness_pending(r) || capture != r->capture || cancelled ||
            r->completed != r->required)
    {
        errno = cancelled ? EINTR : EINVAL;
        if(readiness_pending(r)) r->state = RDY_FAILED;
        return -1;
    }
    if(budget_ms(r->deadline) < 0 || notify_ready(r->notify_path) < 0 ||
            readiness_ack(&r->legacy_fd, r->deadline) < 0)
    {
        r->state = RDY_FAILED;
        return -1;
    }
    r->state = RDY_READY;
    return 1;
}

void readiness_end(struct readiness *r)
{
    if(!r || r->state == RDY_UNSET || r->state == RDY_DISABLED) return;
    readiness_close(&r->legacy_fd);
    if(r->state == RDY_READY) r->state = RDY_STOPPING;
    else if(r->state == RDY_STARTING) r->state = RDY_FAILED;
}

int readiness_detach(struct readiness *r)
{
    if(!r || r->state == RDY_UNSET || r->state == RDY_DISABLED) return 0;
    r->state = RDY_DISABLED;
    return readiness_close(&r->legacy_fd);
}
