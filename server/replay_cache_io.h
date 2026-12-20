// SPDX-License-Identifier: GPL-2.0-or-later
/* Private Linux file checks shared with replay_cache.c. */
#ifndef REPLAY_CACHE_IO_H
#define REPLAY_CACHE_IO_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CACHE_FLAGS (O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)

/* A daemon can have closed stdio. Keep logging and command redirection
 * away from both the lock and the data stream. */
static int
cache_open(int dir, const char *name, int flags)
{
    int fd = openat(dir, name, flags | CACHE_FLAGS, 0600);
    if(fd >= 0 && fd <= STDERR_FILENO)
    {
        int high = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO+1);
        int saved = errno;
        if(close(fd) && high >= 0)
        {
            close(high);
            return -1;
        }
        errno = saved;
        return high;
    }
    return fd;
}

/* Do not follow symlinks. Linux /var/run is an alias for /run.
 * Permit a sticky root-owned ancestor such as /tmp, never as the parent.
 */
static int
cache_dir(const char *path, char *name)
{
    char buf[PATH_MAX], *part, *next;
    struct stat st;
    int fd, child;

    if(!path || *path != '/' || strlen(path) >= sizeof(buf))
        return -1;
    if(!strncmp(path, "/var/run/", 9))
        path += 4;
    strcpy(buf, path);
    fd = cache_open(AT_FDCWD, "/", O_RDONLY | O_DIRECTORY);
    for(part = buf + 1; fd >= 0; part = next + 1)
    {
        next = strchr(part, '/');
        if(next)
            *next = '\0';
        if(!*part || !strcmp(part, ".") || !strcmp(part, "..") ||
                strlen(part) > NAME_MAX || fstat(fd, &st) ||
                (st.st_uid != 0 && st.st_uid != geteuid()) ||
                ((st.st_mode & 0022) &&
                 !(next && st.st_uid == 0 && (st.st_mode & S_ISVTX))))
        {
            close(fd);
            return -1;
        }
        if(!next)
        {
            strcpy(name, part);
            return fd;
        }
        child = cache_open(fd, part, O_RDONLY | O_DIRECTORY);
        close(fd);
        fd = child;
    }
    return -1;
}

static int
same_object(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int
checked_file(int dir, const char *name, int fd, struct stat *st)
{
    struct stat named;

    return fd >= 0 && !fstat(fd, st) && S_ISREG(st->st_mode) &&
        st->st_nlink == 1 && (st->st_mode & 07777) == 0600 &&
        st->st_uid == geteuid() && st->st_gid == getegid() &&
        !fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) &&
        same_object(st, &named);
}

#endif
