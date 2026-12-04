/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Diagnostic only: compare allocation lifetimes with identical ASan settings. */
#include <stdlib.h>
#include <string.h>
#ifdef CONTROL_THREAD
#include <pthread.h>
#endif

static __attribute__((noinline)) int exercise(int release)
{
    volatile unsigned char *p = malloc(32);
    if (!p)
        return 65;
    p[0] = 1;
    if (release)
        free((void *)p);
    return 0;
}

#ifdef CONTROL_THREAD
struct task {
    int release;
    int rc;
};

static void *worker(void *opaque)
{
    struct task *task = opaque;
    task->rc = exercise(task->release);
    return NULL;
}
#endif

int main(int argc, char **argv)
{
    int release;
    if (argc != 2)
        return 64;
    if (!strcmp(argv[1], "free"))
        release = 1;
    else if (!strcmp(argv[1], "leak"))
        release = 0;
    else
        return 64;
#ifdef CONTROL_THREAD
    pthread_t thread;
    struct task task = {release, 65};
    if (pthread_create(&thread, NULL, worker, &task) != 0)
        return 66;
    if (pthread_join(thread, NULL) != 0)
        return 67;
    return task.rc;
#else
    return exercise(release);
#endif
}
