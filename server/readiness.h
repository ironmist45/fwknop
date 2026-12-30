/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Internal startup readiness contract. */

#ifndef FWKNOP_READINESS_H
#define FWKNOP_READINESS_H

#include <stdint.h>
#include <sys/types.h>

enum rdy_state { RDY_UNSET, RDY_DISABLED, RDY_STARTING, RDY_READY, RDY_FAILED, RDY_STOPPING };
enum rdy_capture { RDY_PCAP = 1, RDY_NFQ, RDY_UDP };
enum rdy_step { RDY_PID = 1, RDY_REPLAY = 2, RDY_FIREWALL = 4, RDY_TCP = 8 };

struct readiness {
    enum rdy_state state;
    enum rdy_capture capture;
    unsigned required, completed;
    uint64_t deadline;
    pid_t owner;
    int legacy_fd;
    char notify_path[108]; /* Linux UNIX-domain address, checked against sockaddr_un. */
};

#define READINESS_INIT { .state = RDY_UNSET, .legacy_fd = -1 }

int readiness_begin(struct readiness *, enum rdy_capture, int, int, int, const char *);
int readiness_pending(const struct readiness *);
int readiness_requires_tcp(const struct readiness *);
void readiness_mark(struct readiness *, unsigned);
int readiness_capture(struct readiness *, enum rdy_capture, int);
void readiness_end(struct readiness *);
int readiness_detach(struct readiness *);
int readiness_channel(int [2]);
int readiness_close(int *);
int readiness_ack(int *, uint64_t);
int readiness_wait(int *, uint64_t, int (*)(void));
int readiness_legacy_child(struct readiness *, int *);

#endif
