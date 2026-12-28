/**
 * \file server/tcp_server.h
 *
 * \brief Header file for tcp_server.c.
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
#ifndef TCP_SERVER_H
#define TCP_SERVER_H

/* Function prototypes
*/
int run_tcp_server(fko_srv_options_t *opts);

/* Observation results belong only to the registered TCP child.
*/
enum tcp_child_result {
    CHLD_NOT_TRACKED,
    CHLD_PENDING,
    CHLD_EXITED,
    CHLD_SIGNALED,
    CHLD_UNAVAILABLE,
    CHLD_ERROR
};

struct tcp_child_status {
    enum tcp_child_result result;
    pid_t pid;
    int detail;
};

struct tcp_child_status tcp_child_observe(fko_srv_options_t *opts);
/* The descriptor list names capture resources borrowed by the parent.
 * Only the new child closes its inherited copies; negative entries are absent.
 */
void tcp_child_service(fko_srv_options_t *opts, int *last_error,
        const int *capture_fds, size_t capture_count);

enum tcp_stop_result {
    STOP_NOT_ATTEMPTED,
    STOP_NOT_TRACKED,
    STOP_CONFIRMED,
    STOP_UNAVAILABLE,
    STOP_ERROR,
    STOP_TIMEOUT
};

struct tcp_stop_status {
    enum tcp_stop_result result;
    int detail;
};

struct tcp_stop_status tcp_child_stop(fko_srv_options_t *opts);


#endif /* TCP_SERVER_H */

/***EOF***/
