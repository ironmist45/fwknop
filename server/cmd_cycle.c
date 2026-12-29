/**
 * \file server/cmd_cycle.c
 *
 * \brief Fwknop routines for managing command cycles as defined via
 *          access.conf stanzas (CMD_CYCLE_OPEN and CMD_CYCLE_CLOSE).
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
*/

#include "fwknopd_common.h"
#include "log_msg.h"
#include "extcmd.h"
#include "cmd_cycle.h"
#include "access.h"

#include <inttypes.h>

static char err_buf[CMD_CYCLE_BUFSIZE];
static int pid_status;

enum build_status { BUILD_FAILED, BUILD_OK, BUILD_TOO_LONG };

static enum build_status
build_cmd(char out[CMD_CYCLE_BUFSIZE], spa_data_t *spadat,
        const char *template, unsigned int timeout)
{
    char port[32], proto[32], timestamp[32], duration[32];
    acc_port_list_t *ports = NULL;
    size_t used = 0;
    enum build_status status = BUILD_FAILED;

#if HAVE_LIBFIU
    fiu_return_on("cmd_cycle_build_err", BUILD_FAILED);
#endif
    if(expand_acc_port_list(&ports, spadat->spa_message_remain) != 1 || !ports)
        goto done;

    /* Only the first port/protocol pair is used for command cycles. */
    snprintf(port, sizeof(port), "%d", ports->port);
    snprintf(proto, sizeof(proto), "%d", ports->proto);
    snprintf(duration, sizeof(duration), "%u", timeout);
    const struct { const char *name, *value; } vars[] = {
        {"IP", spadat->use_src_ip}, {"SRC", spadat->use_src_ip},
        {"PKT_SRC", spadat->pkt_source_ip}, {"DST", spadat->pkt_destination_ip},
        {"PORT", port}, {"PROTO", proto}, {"CLIENT_TIMEOUT", duration}
    };
    while (*template) {
        const char *part = template++;
        size_t len = 1;
        if (*part == '$') {
            /* Historically an unrecognised '$' is skipped. */
            len = 0;
            if (strncmp(template, "TIMEOUT", 7) == 0) {
                intmax_t start = (intmax_t)spadat->timestamp;
                if (start > INTMAX_MAX - timeout) goto done;
                snprintf(timestamp, sizeof(timestamp), "%" PRIdMAX, start + timeout);
                part = timestamp;
                len = strlen(part);
                template += 7;
            } else {
                for (size_t i = 0; i < sizeof(vars)/sizeof(vars[0]); ++i) {
                    size_t n = strlen(vars[i].name);
                    if (strncmp(template, vars[i].name, n) == 0) {
                        part = vars[i].value;
                        len = strlen(part);
                        template += n;
                        break;
                    }
                }
            }
        }
        if (len >= CMD_CYCLE_BUFSIZE - used) {
            status = BUILD_TOO_LONG;
            goto done;
        }
        memcpy(out + used, part, len);
        used += len;
    }
    out[used] = '\0';
    status = BUILD_OK;
done:
    free_acc_port_list(ports);
    return status;
}

static int
build_cycle_command(char out[CMD_CYCLE_BUFSIZE], spa_data_t *spa,
        const char *template, unsigned int timeout, const char *name, int stanza)
{
    enum build_status status = build_cmd(out, spa, template, timeout);
    if (status == BUILD_TOO_LONG)
        log_msg(LOG_ERR, "[%s] (stanza #%d) Expanded %s exceeds %u bytes; OPEN not run",
                spa->pkt_source_ip, stanza, name, (unsigned int)(CMD_CYCLE_BUFSIZE - 1));
    else if (status == BUILD_FAILED)
        log_msg(LOG_ERR, "[%s] (stanza #%d) Could not build %s command; OPEN not run",
                spa->pkt_source_ip, stanza, name);
    return status == BUILD_OK;
}

static void
free_cycle_list_node(cmd_cycle_list_t *list_node)
{
    if(list_node != NULL)
    {
        if(list_node->close_cmd != NULL)
            free(list_node->close_cmd);
        free(list_node);
    }
    return;
}

/* Keep a fallback deadline ready before running OPEN. Normally the timer
 * starts after OPEN returns, as in the original command-cycle behavior. */
static int
close_deadline(unsigned int timeout, time_t *deadline)
{
    time_t now = time(NULL);
    if (now == (time_t)-1 || (uintmax_t)now > INTMAX_MAX - (uintmax_t)timeout)
        return 0;
    intmax_t end = (intmax_t)now + timeout;
    if ((intmax_t)(time_t)end != end) return 0;
    *deadline = (time_t)end;
    return 1;
}

int
cmd_cycle_open(fko_srv_options_t *opts, acc_stanza_t *acc,
        spa_data_t *spadat, const int stanza_num, int *res)
{
    char open_cmd[CMD_CYCLE_BUFSIZE], close_cmd[CMD_CYCLE_BUFSIZE];
    unsigned int timeout = spadat->client_timeout ? spadat->client_timeout :
        (unsigned int)acc->cmd_cycle_timer;
    cmd_cycle_list_t *pending = NULL;
    (void)res;

    if(opts->offline_pcap)
        return 0;

    if (!build_cycle_command(open_cmd, spadat, acc->cmd_cycle_open, timeout,
                "CMD_CYCLE_OPEN", stanza_num))
        return 0;
    if (acc->cmd_cycle_do_close) {
        if (!build_cycle_command(close_cmd, spadat, acc->cmd_cycle_close, timeout,
                    "CMD_CYCLE_CLOSE", stanza_num))
            return 0;
        if (!(pending = calloc(1, sizeof(*pending))) ||
                !(pending->close_cmd = strdup(close_cmd)) ||
                !close_deadline(timeout, &pending->expire)) {
            free_cycle_list_node(pending);
            log_msg(LOG_ERR, "[%s] (stanza #%d) Could not prepare CMD_CYCLE_CLOSE; OPEN not run",
                    spadat->pkt_source_ip, stanza_num);
            return 0;
        }
        strlcpy(pending->src_ip, spadat->use_src_ip, sizeof(pending->src_ip));
        pending->stanza_num = stanza_num;
    }

    log_msg(LOG_INFO, "[%s] (stanza #%d) Running CMD_CYCLE_OPEN command: %s",
            spadat->pkt_source_ip, stanza_num, open_cmd);
    memset(err_buf, 0, sizeof(err_buf));
    int status = run_extcmd(open_cmd, err_buf, sizeof(err_buf), WANT_STDERR,
            NO_TIMEOUT, &pid_status, opts);
    if (!EXTCMD_NOERROR(status, pid_status)) {
        free_cycle_list_node(pending);
        log_msg(LOG_ERR, "CMD_CYCLE_OPEN outcome not confirmed; side effects may remain");
        return -1;
    }
    if (pending) {
        if (!close_deadline(timeout, &pending->expire))
            log_msg(LOG_WARNING, "Using CMD_CYCLE_CLOSE deadline recorded before OPEN");
        cmd_cycle_list_t **tail = &opts->cmd_cycle_list;
        while (*tail) tail = &(*tail)->next;
        *tail = pending;
        log_msg(LOG_INFO, "[%s] (stanza #%d) Scheduled CMD_CYCLE_CLOSE command: %s",
                spadat->pkt_source_ip, stanza_num, pending->close_cmd);
    }
    return 1;
}

/* Run all close commands based on the expiration timer
*/
void
cmd_cycle_close(fko_srv_options_t *opts)
{
    cmd_cycle_list_t **link = &opts->cmd_cycle_list, *curr;
    time_t now;
    int res;

    if(opts->offline_pcap)
        return;

    time(&now);
    while((curr = *link) != NULL)
    {
        if(curr->close_failed || curr->expire > now)
        {
            link = &curr->next;
            continue;
        }
        log_msg(LOG_INFO,
                "[%s] (stanza #%d) Timer expired, running CMD_CYCLE_CLOSE command: %s",
                curr->src_ip, curr->stanza_num, curr->close_cmd);
        memset(err_buf, 0, sizeof(err_buf));
        res = run_extcmd(curr->close_cmd, err_buf, CMD_CYCLE_BUFSIZE,
                WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
        if(!EXTCMD_IS_SUCCESS(res))
        {
            /* An arbitrary command may already have side effects. Keep the
             * unresolved node until shutdown; do not retry it automatically. */
            curr->close_failed = 1;
            log_msg(LOG_ERR, "[%s] (stanza #%d) CMD_CYCLE_CLOSE unresolved: result=%d, wait status=%d; manual reconciliation required",
                    curr->src_ip, curr->stanza_num, res, pid_status);
            link = &curr->next;
            continue;
        }
        *link = curr->next;
        free_cycle_list_node(curr);
    }
}

void
free_cmd_cycle_list(fko_srv_options_t *opts)
{
    cmd_cycle_list_t   *tmp_clist=NULL, *clist=NULL;

    clist = opts->cmd_cycle_list;

    while(clist != NULL)
    {
        tmp_clist = clist->next;
        free_cycle_list_node(clist);
        clist = tmp_clist;
    }
    return;
}
