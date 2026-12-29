/**
 * \file server/nfq_capture.c
 *
 * \brief Capture routine for fwknopd that uses libnetfilter_queue.
 */

/*
 *  Fwknop is developed primarily by the people listed in the file 'AUTHORS'.
 *  Copyright (C) 2009-2014 fwknop developers and contributors. For a full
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
#include "nfq_capture.h"
#include "process_packet.h"
#include "sig_handler.h"
#include "fw_util.h"
#include "log_msg.h"
#include "fwknopd_errors.h"
#include "sig_handler.h"
#include "tcp_server.h"
#include <fcntl.h>
#if HAVE_SYS_WAIT_H
  #include <sys/wait.h>
#endif

#include <limits.h>
#include <arpa/inet.h>
#include <linux/netfilter_ipv4.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

/* Retain callback failures for the entire dispatch, independently of the
 * library's aggregate return value. The queue borrows this context.
 */
struct nfq_callback_context {
    fko_srv_options_t *opts;
    int failed;
};

static int process_nfq_packet(struct nfq_q_handle *qh,
        struct nfgenmsg *nfmsg,
        struct nfq_data *nfa,
        void *data)
{
    struct nfqnl_msg_packet_hdr *ph;
    struct nfq_callback_context *ctx = data;
    fko_srv_options_t *opts;
    unsigned char *full_packet = NULL;
    int pkt_len, res;
    uint32_t id, verdict;

    (void)nfmsg;

    if(!ctx || !ctx->opts || !qh || !nfa)
    {
        log_msg(LOG_ERR, "nfq_capture: invalid callback context");
        goto failure;
    }

    opts = ctx->opts;
    ph = nfq_get_msg_packet_hdr(nfa);
    if(!ph)
    {
        log_msg(LOG_ERR, "nfq_capture: missing packet metadata");
        goto failure;
    }

    /* Preserve the verdict policy, independent of SPA processing. */
    id = ntohl(ph->packet_id);
    verdict = (ph->hook == NF_IP_LOCAL_IN) ? NF_DROP : NF_ACCEPT;
    pkt_len = nfq_get_payload(nfa, &full_packet);

    /* Count nonempty candidates independently of SPA validity. Only pass
     * data representable by the downstream interface to process_packet().
     */
    if(pkt_len > 0 && full_packet != NULL)
    {
        if(opts->packet_ctr < UINT_MAX)
            ++opts->packet_ctr;
        if(pkt_len <= USHRT_MAX)
            process_packet(opts, (unsigned short)pkt_len, full_packet);
    }

    /* A packet with metadata still needs a verdict when data is absent or
     * unsuitable for processing. Do not retry packet processing on error.
     */
    res = nfq_set_verdict(qh, id, verdict, 0, NULL);
    if(res < 0)
    {
        log_msg(LOG_ERR, "nfq_capture: verdict failed (status=%d)", res);
        goto failure;
    }

    /* A positive length without data violates the library contract. */
    if(pkt_len > 0 && full_packet == NULL)
    {
        log_msg(LOG_ERR, "nfq_capture: inconsistent payload result");
        goto failure;
    }
    return 0;

failure:
    if(ctx)
        ctx->failed = 1;
    return -1;
}


/* Keep idle and interrupted operations neutral. Only documented
 * recoverable receive errors use the consecutive-error budget.
 */
enum nfq_receive_result {
    NFQ_RX_IDLE, NFQ_RX_DATA, NFQ_RX_RETRY_ERROR, NFQ_RX_FATAL
};

static enum nfq_receive_result
nfq_classify_receive(ssize_t received, int error)
{
    if(received > 0)
        return NFQ_RX_DATA;
    if(received == 0 || error == EAGAIN || error == EWOULDBLOCK || error == EINTR)
        return NFQ_RX_IDLE;
    if(error == ENOBUFS)
        return NFQ_RX_RETRY_ERROR;
    return NFQ_RX_FATAL;
}

/* Return failure exactly at the configured consecutive-error threshold. */
static int
nfq_record_error(int *errors)
{
    if(*errors < MAX_NFQ_ERRORS_BEFORE_BAIL)
        ++*errors;
    if(*errors >= MAX_NFQ_ERRORS_BEFORE_BAIL)
    {
        log_msg(LOG_ERR, "nfq_capture: %d consecutive errors; giving up", *errors);
        return -1;
    }
    return 0;
}

static int
nfq_should_finish(const fko_srv_options_t *opts)
{
    if(sig_do_stop())
        return 1;
    if(opts->packet_ctr_limit && opts->packet_ctr >= opts->packet_ctr_limit)
    {
        log_msg(LOG_WARNING, "* Incoming packet count limit of %u reached",
                opts->packet_ctr_limit);
        return 1;
    }
    return 0;
}

/* The nfq capture routine.
*/
int
nfq_capture(fko_srv_options_t *opts)
{
    int                 res, fd_flags, rv = -1;
    int                 nfq_errcnt = 0;
    ssize_t             received;
    int                 tcp_child_error = 0;
    char                nfq_buf[1500];
    int                 chk_rm_all = 0;
    struct nfq_callback_context callback_ctx = {opts, 0};

    /* Netfilter-related handles
    */
    int                  nfq_fd;
    struct nfq_handle   *nfq_h;
    struct nfq_q_handle *nfq_qh = NULL;
    struct nfnl_handle  *nfq_nh;

    nfq_h = nfq_open();
    if (!nfq_h) {
        log_msg(LOG_ERR, "[*] nfq_open error\n");
        return -1;
    }

    /* Unbind existing nf_queue handler for AF_INET (if any)
    */
    res = nfq_unbind_pf(nfq_h, AF_INET);
    if (res < 0)  {
        log_msg(LOG_WARNING, "[*] Error during nfq_unbind_pf() error: %d\n", res);
    }

    /* Bind the given queue connection handle to process packets.
    */
    res =  nfq_bind_pf(nfq_h, AF_INET);
    if ( res < 0) {
        log_msg(LOG_ERR, "Error during nfq_bind_pf(), error: %d\n", res);
        goto out;
    }

    /* Create queue
    */
    nfq_qh = nfq_create_queue(nfq_h,  atoi(opts->config[CONF_NFQ_QUEUE_NUMBER]), &process_nfq_packet, &callback_ctx);
    if (!nfq_qh) {
        log_msg(LOG_ERR, "Error during nfq_create_queue()\n");
        goto out;
    }

    /* Set the amount of data to be copied to userspace for each packet
     * queued to the given queue.
    */
    if (nfq_set_mode(nfq_qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        log_msg(LOG_ERR, "Can't set packet_copy mode\n");
        goto out;
    }

    /* Get the netlink handle associated with the given queue connection
     * handle. Then use it to get the file descriptor we will use for
     * receiving the queued packets
    */
    nfq_nh = nfq_nfnlh(nfq_h);
    nfq_fd = nfnl_fd(nfq_nh);

    /* Set our nfq handle nonblocking mode.
     *
    */
    if((fd_flags = fcntl(nfq_fd, F_GETFL, 0)) < 0)
    {
        log_msg(LOG_ERR, "nfq_capture: fcntl F_GETFL error: %s",
            strerror(errno));
        goto out;
    }

    fd_flags |= O_NONBLOCK;

    if(fcntl(nfq_fd, F_SETFL, fd_flags) < 0)
    {
        log_msg(LOG_ERR, "nfq_capture: fcntl F_SETFL error setting O_NONBLOCK: %s",
            strerror(errno));
        goto out;
    }

    /* Publish initial readiness only after backend initialization succeeds. */
    if(readiness_pending(opts->readiness))
    {
        int confirmed;
        confirmed = readiness_capture(opts->readiness, RDY_NFQ, sig_do_stop());
        if(confirmed < 0)
        {
            log_msg(LOG_ERR, "Startup readiness failed: %s", strerror(errno));
            goto out;
        }
        if(confirmed > 0)
            log_msg(LOG_INFO, "Initial service readiness confirmed.");
    }

    log_msg(LOG_INFO, "Starting fwknopd main event loop.");

    /* Finish the current dispatch before observing the packet limit again. */
    while(!nfq_should_finish(opts))
    {
        enum nfq_receive_result result;
        int receive_errno;

        /* Observe the registered TCP child independently of notifications. */
        tcp_child_service(opts, &tcp_child_error, &nfq_fd, 1);

        if(nfq_should_finish(opts))
            break;

        received = recv(nfq_fd, nfq_buf, sizeof(nfq_buf), 0);
        receive_errno = received < 0 ? errno : 0;
        result = nfq_classify_receive(received, receive_errno);

        if(result == NFQ_RX_DATA)
        {
            /* The bounded receive buffer makes conversion to int safe. */
            if((size_t)received > sizeof(nfq_buf))
            {
                log_msg(LOG_ERR, "nfq_capture: invalid receive length");
                goto out;
            }
            callback_ctx.failed = 0;
            res = nfq_handle_packet(nfq_h, nfq_buf, (int)received);
            if(res < 0 || callback_ctx.failed)
            {
                log_msg(LOG_ERR, "nfq_capture: dispatch failed (status=%d, callback=%d)",
                        res, callback_ctx.failed);
                if(nfq_record_error(&nfq_errcnt) < 0)
                    goto out;
            }
            else
                nfq_errcnt = 0;
        }
        else if(result == NFQ_RX_RETRY_ERROR || result == NFQ_RX_FATAL)
        {
            log_msg(LOG_ERR, "nfq_capture: receive failed: %s",
                    strerror(receive_errno));
            if(result == NFQ_RX_FATAL || nfq_record_error(&nfq_errcnt) < 0)
                goto out;
        }

        if(nfq_should_finish(opts))
            break;

        /* Check for any expired firewall rules and deal with them. */
        check_firewall_rules(opts, chk_rm_all);

        usleep(atoi(opts->config[CONF_NFQ_LOOP_SLEEP]));
    }

    log_msg(LOG_INFO, "Gracefully leaving the fwknopd event loop.");

    rv = 0;
out:
    if(nfq_qh != NULL && nfq_destroy_queue(nfq_qh) < 0)
    {
        log_msg(LOG_ERR, "nfq_capture: queue cleanup failed");
        rv = -1;
    }
    if(nfq_close(nfq_h) < 0)
    {
        log_msg(LOG_ERR, "nfq_capture: handle cleanup failed");
        rv = -1;
    }
    return rv;
}
/***EOF***/
