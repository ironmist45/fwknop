/**
 * \file server/udp_server.c
 *
 * \brief Collect SPA packets via a UDP server.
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
#include "sig_handler.h"
#include "incoming_spa.h"
#include "log_msg.h"
#include "fw_util.h"
#include "cmd_cycle.h"
#include "utils.h"
#include <errno.h>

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
#if defined(__linux__)
  #include <poll.h>
  #include <time.h>
#else
  #include <sys/select.h>
#endif

/* Classify the receive result before interpreting any payload or metadata.
 * The receive buffer has room for one byte beyond the accepted payload.
 */
enum udp_receive_result {
    UDP_RX_RETRY, UDP_RX_ERROR, UDP_RX_EMPTY, UDP_RX_DISCARD, UDP_RX_DATA
};

static enum udp_receive_result
udp_classify_receive(ssize_t received, int error)
{
    if(received < 0)
    {
        if(error == EINTR || error == EAGAIN || error == EWOULDBLOCK)
            return UDP_RX_RETRY;
        return UDP_RX_ERROR;
    }
    if(received == 0)
        return UDP_RX_EMPTY;
    if((size_t)received > MAX_SPA_PACKET_LEN)
        return UDP_RX_DISCARD;
    return UDP_RX_DATA;
}

/* Publish complete text and its metadata only after all checks succeed. */
static int
udp_prepare_packet(spa_pkt_info_t *packet, const char *data, size_t length,
        const struct sockaddr_in *peer, socklen_t peer_len,
        const struct sockaddr_in *local)
{
    if(length < MIN_SPA_DATA_SIZE || length > MAX_SPA_PACKET_LEN)
        return 0;
    if(length >= sizeof(packet->packet_data) ||
            memchr(data, '\0', length) != NULL)
        return 0;
    if(peer_len != sizeof(*peer) || peer->sin_family != AF_INET)
        return 0;

    memcpy(packet->packet_data, data, length);
    packet->packet_data[length] = '\0';
    packet->packet_data_len = (unsigned int)length;
    packet->packet_proto = IPPROTO_UDP;
    packet->packet_src_ip = peer->sin_addr.s_addr;
    packet->packet_dst_ip = local->sin_addr.s_addr;
    packet->packet_src_port = ntohs(peer->sin_port);
    packet->packet_dst_port = ntohs(local->sin_port);
    return 1;
}

static const char *
udp_source_text(const struct sockaddr_in *peer, char *buffer, socklen_t capacity)
{
    const char *text = inet_ntop(AF_INET, &peer->sin_addr, buffer, capacity);
    return text != NULL ? text : "unknown";
}

int
run_udp_server(fko_srv_options_t *opts)
{
    int                 s_sock, sfd_flags, wait_result;
    ssize_t             pkt_len;
    enum udp_receive_result received;
    int                 rv=0, chk_rm_all=0;
#if !defined(__linux__)
    fd_set              sfd_set;
    struct timeval      tv;
#endif
    struct sockaddr_in  saddr, caddr;
    char                sipbuf[MAX_IPV4_STR_LEN] = {0};
    char                dgram_msg[MAX_SPA_PACKET_LEN+1];
    socklen_t           clen;

    log_msg(LOG_INFO, "Kicking off UDP server to listen on port %i.",
            opts->udpserv_port);

#if defined(__linux__)
    /* Preserve the configured interval in microseconds. */
    if(opts->udpserv_select_timeout < 1 ||
            opts->udpserv_select_timeout > RCHK_MAX_UDPSERV_SELECT_TIMEOUT)
    {
        log_msg(LOG_ERR, "run_udp_server: invalid wait interval");
        return -1;
    }
#endif

    /* Now, let's make a UDP server
    */
    if ((s_sock = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
    {
        log_msg(LOG_ERR, "run_udp_server: socket() failed: %s",
            strerror(errno));
        return -1;
    }

    /* Make our main socket non-blocking so we don't have to be stuck on
     * listening for incoming datagrams.
    */
    if((sfd_flags = fcntl(s_sock, F_GETFL, 0)) < 0)
    {
        log_msg(LOG_ERR, "run_udp_server: fcntl F_GETFL error: %s",
            strerror(errno));
        rv = -1;
        goto out;
    }

    sfd_flags |= O_NONBLOCK;

    if(fcntl(s_sock, F_SETFL, sfd_flags) < 0)
    {
        log_msg(LOG_ERR, "run_udp_server: fcntl F_SETFL error setting O_NONBLOCK: %s",
            strerror(errno));
        rv = -1;
        goto out;
    }

    /* Construct local address structure */
    memset(&saddr, 0x0, sizeof(saddr));
    saddr.sin_family      = AF_INET;           /* Internet address family */
    saddr.sin_addr.s_addr = htonl(INADDR_ANY); /* Any incoming interface */
    saddr.sin_port        = htons(opts->udpserv_port); /* Local port */

    /* Bind to the local address */
    if (bind(s_sock, (struct sockaddr *) &saddr, sizeof(saddr)) < 0)
    {
        log_msg(LOG_ERR, "run_udp_server: bind() failed: %s",
            strerror(errno));
        rv = -1;
        goto out;
    }

    /* Publish initial readiness only after backend initialization succeeds. */
    if(readiness_pending(opts->readiness))
    {
        int confirmed;
        confirmed = readiness_capture(opts->readiness, RDY_UDP, sig_do_stop());
        if(confirmed < 0)
        {
            log_msg(LOG_ERR, "Startup readiness failed: %s", strerror(errno));
            rv = -1;
            goto out;
        }
        if(confirmed > 0)
            log_msg(LOG_INFO, "Initial service readiness confirmed.");
    }

#if !defined(__linux__)
    FD_ZERO(&sfd_set);
#endif

    /* Now loop and receive SPA packets
    */
    while(1)
    {
        if(sig_do_stop())
        {
            if(opts->verbose)
                log_msg(LOG_INFO,
                        "udp_server: terminating signal received, will stop.");
            break;
        }

        if(!opts->test)
        {
            /* Check for any expired firewall rules and deal with them.
            */
            if(opts->enable_fw)
            {
                if(opts->rules_chk_threshold > 0)
                {
                    opts->check_rules_ctr++;
                    if ((opts->check_rules_ctr % opts->rules_chk_threshold) == 0)
                    {
                        chk_rm_all = 1;
                        opts->check_rules_ctr = 0;
                    }
                }
                check_firewall_rules(opts, chk_rm_all);
                chk_rm_all = 0;
            }

            /* See if any CMD_CYCLE_CLOSE commands need to be executed.
            */
            cmd_cycle_close(opts);
        }

#if defined(__linux__)
        /* A fresh wait state for the single socket on every iteration.
         * The configured interval remains in microseconds.
         */
        struct pollfd watch = {s_sock, POLLIN, 0};
        struct timespec timeout = {
            opts->udpserv_select_timeout / 1000000,
            (long)(opts->udpserv_select_timeout % 1000000) * 1000L
        };

        wait_result = ppoll(&watch, 1, &timeout, NULL);
#else
        /* Preserve the existing non-Linux wait implementation. */
        FD_SET(s_sock, &sfd_set);
        tv.tv_sec = 0;
        tv.tv_usec = opts->udpserv_select_timeout;
        wait_result = select(s_sock+1, &sfd_set, NULL, NULL, &tv);
#endif

        if(wait_result == -1)
        {
            if(errno == EINTR)
            {
                /* restart loop but only after we check for a terminating
                 * signal above in sig_do_stop()
                */
                continue;
            }
            else
            {
                log_msg(LOG_ERR, "run_udp_server: socket wait failed: %s",
                    strerror(errno));
                rv = -1;
                break;
            }
        }

        if(wait_result == 0)
            continue;

#if defined(__linux__)
        /* Only the requested read event permits reception. Report an
         * unexpected event as a backend failure, not a received datagram.
         */
        if(wait_result != 1 || watch.revents != POLLIN)
        {
            log_msg(LOG_ERR, "run_udp_server: unexpected socket wait event");
            rv = -1;
            break;
        }
#else
        if(!FD_ISSET(s_sock, &sfd_set))
            continue;
#endif

        /* Receive into the full buffer so that oversized input is discarded
         * rather than interpreted as a complete candidate.
         */
        memset(&caddr, 0, sizeof(caddr));
        clen = sizeof(caddr);
        pkt_len = recvfrom(s_sock, dgram_msg, sizeof(dgram_msg),
                0, (struct sockaddr *)&caddr, &clen);
        {
            const int receive_errno = pkt_len < 0 ? errno : 0;
            received = udp_classify_receive(pkt_len, receive_errno);
            if(received == UDP_RX_RETRY || received == UDP_RX_EMPTY)
                continue;
            if(received == UDP_RX_ERROR)
            {
                log_msg(LOG_ERR, "run_udp_server: receive failed: %s",
                        strerror(receive_errno));
                rv = -1;
                break;
            }
        }

        if(received == UDP_RX_DATA &&
                udp_prepare_packet(&opts->spa_pkt, dgram_msg, (size_t)pkt_len,
                    &caddr, clen, &saddr))
        {
            if(opts->verbose)
                log_msg(LOG_INFO, "udp_server: Got UDP datagram (%zd bytes) from: %s",
                        pkt_len, udp_source_text(&caddr, sipbuf, sizeof(sipbuf)));
            incoming_spa(opts);
        }

        /* Count nonempty received datagrams, not successful authorizations. */
        opts->packet_ctr += 1;
        if(opts->foreground == 1 && opts->verbose > 2)
            log_msg(LOG_DEBUG, "run_udp_server() received: %u packets",
                    opts->packet_ctr);

        if (opts->packet_ctr_limit && opts->packet_ctr >= opts->packet_ctr_limit)
        {
            log_msg(LOG_WARNING,
                "* Incoming packet count limit of %u reached",
                opts->packet_ctr_limit
            );
            break;
        }

    } /* infinite while loop */

out:
    if(close(s_sock) < 0)
    {
        log_msg(LOG_ERR, "run_udp_server: socket cleanup failed: %s", strerror(errno));
        rv = -1;
    }
    return rv;
}

/***EOF***/
