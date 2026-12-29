/**
 * \file server/fwknopd.c
 *
 * \brief An implementation of an fwknop server.
 *
 *  Fwknop is developed primarily by the people listed in the file 'AUTHORS'.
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
#include "fwknopd.h"
#include "readiness.h"
#include "access.h"
#include "config_init.h"
#include "log_msg.h"
#include "utils.h"
#include "fw_util.h"
#include "sig_handler.h"
#include "replay_cache.h"
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#if defined(__linux__)
#include <sys/vfs.h>
#include <linux/magic.h>
#endif
#include "tcp_server.h"
#include "udp_server.h"

#if USE_LIBNETFILTER_QUEUE
  #include "nfq_capture.h"
#endif
#if USE_LIBPCAP
  #include "pcap_capture.h"
#endif

#ifndef FWKNOP_BUILD_SUFFIX
#define FWKNOP_BUILD_SUFFIX ""
#endif

/* Prototypes
*/
static int check_dir_path(const char * const path,
        const char * const path_name, const unsigned char use_basename,
        const unsigned char create_missing);
static int make_dir_path(const char * const path);
static void daemonize_process(fko_srv_options_t * const opts);
static int stop_fwknopd(fko_srv_options_t * const opts);
static int status_fwknopd(fko_srv_options_t * const opts);
static int restart_fwknopd(fko_srv_options_t * const opts);
static int write_pid_file(fko_srv_options_t *opts);
static int handle_signals(fko_srv_options_t *opts);
static void setup_pid(fko_srv_options_t *opts);
static int retain_pid(fko_srv_options_t *, int);
static void init_digest_cache(fko_srv_options_t *opts);
static void set_locale(fko_srv_options_t *opts);
static int control_pid(fko_srv_options_t *opts, int sig);
static int query_pid_status(const fko_srv_options_t *opts);
#if AFL_FUZZING
static void afl_enc_pkt_from_file(fko_srv_options_t *opts);
static void afl_pkt_from_stdin(fko_srv_options_t *opts);
#endif

#if HAVE_LIBFIU
static void enable_fault_injections(fko_srv_options_t * const opts);
#endif

#if AFL_FUZZING
#define AFL_MAX_PKT_SIZE  MAX_SPA_ENCODED_MSG_SIZE
#define AFL_DUMP_CTX_SIZE 4096
#endif

static void
initialize_firewall_or_exit(fko_srv_options_t *opts)
{
    if(!opts->test && opts->enable_fw && (fw_initialize(opts) != 1))
    {
#if FIREWALL_IPTABLES
#if USE_LIBNETFILTER_QUEUE
        if(opts->enable_nfq_capture ||
                strncasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE], "Y", 1) == 0)
            clean_exit(opts, FW_CLEANUP, EXIT_FAILURE);
        else
#endif
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
#else
        clean_exit(opts, FW_CLEANUP, EXIT_FAILURE);
#endif
    }
}

#if FIREWALL_IPTABLES
/* fw_config_init clears the static chain counters, retry state and deadlines.
 * Transfer ownership of the old settings across free_configs, then compare
 * before attaching the live backend. Never run cold-start cleanup on HUP. */
static const int backend_keys[] = {
    CONF_FIREWALL_EXE, CONF_ENABLE_DESTINATION_RULE, CONF_ENABLE_RULE_PREPEND,
    CONF_ENABLE_NAT_DNS, CONF_ENABLE_IPT_FORWARDING, CONF_ENABLE_IPT_LOCAL_NAT,
    CONF_ENABLE_IPT_SNAT, CONF_SNAT_TRANSLATE_IP, CONF_ENABLE_IPT_OUTPUT,
    CONF_FLUSH_IPT_AT_INIT, CONF_FLUSH_IPT_AT_EXIT, CONF_IPT_INPUT_ACCESS,
    CONF_IPT_OUTPUT_ACCESS, CONF_IPT_FORWARD_ACCESS, CONF_IPT_DNAT_ACCESS,
    CONF_IPT_SNAT_ACCESS, CONF_IPT_MASQUERADE_ACCESS, CONF_ENABLE_IPT_COMMENT_CHECK,
#if USE_LIBNETFILTER_QUEUE
    CONF_ENABLE_NFQ_CAPTURE, CONF_NFQ_INTERFACE, CONF_NFQ_PORT, CONF_NFQ_TABLE,
    CONF_NFQ_CHAIN, CONF_NFQ_QUEUE_NUMBER,
#endif
};

struct backend_reload {
    struct fw_config *live;
    char *value[sizeof(backend_keys)/sizeof(backend_keys[0])];
    unsigned char enabled, disable_check;
};

static void
save_backend(fko_srv_options_t *opts, struct backend_reload *old)
{
    size_t i;
    old->live = opts->fw_config;
    old->enabled = opts->enable_fw;
    old->disable_check = opts->ipt_disable_check_support;
    for(i = 0; i < sizeof(backend_keys)/sizeof(backend_keys[0]); i++)
    {
        old->value[i] = opts->config[backend_keys[i]];
        opts->config[backend_keys[i]] = NULL;
    }
}

static int
restore_backend(fko_srv_options_t *opts, struct backend_reload *old)
{
    size_t i;
    int ok = old->live && old->disable_check == opts->ipt_disable_check_support;
    for(i = 0; i < sizeof(backend_keys)/sizeof(backend_keys[0]); i++)
    {
        const char *a = old->value[i], *b = opts->config[backend_keys[i]];
        if((!a != !b) || (a && b && strcmp(a, b)))
            ok = 0;
        free(old->value[i]);
        old->value[i] = NULL;
    }
    if(ok)
        opts->fw_config = old->live;
    return ok;
}

static int
prepare_backend(fko_srv_options_t *opts, struct backend_reload *old)
{
    return old->live ? restore_backend(opts, old) : fw_config_init(opts) == 1;
}

static int
start_backend(fko_srv_options_t *opts, const struct backend_reload *old)
{
    if(!old->live)
        initialize_firewall_or_exit(opts);
    else if(old->enabled != opts->enable_fw || opts->fw_config != old->live)
        return 0;
    else
        log_msg(LOG_INFO, "Retained iptables backend on reload");
    return 1;
}
#endif

/* Capture selection is independent of backend execution and resource ownership. */
enum capture_backend {
    CAPTURE_NONE, CAPTURE_PCAP, CAPTURE_NFQ, CAPTURE_UDP
};

static enum capture_backend
select_capture_backend(int nfq_requested, int udp_requested,
        int pcap_allowed, int nfq_available, int pcap_available)
{
    if(nfq_requested)
        return nfq_available ? CAPTURE_NFQ : CAPTURE_NONE;
    if(udp_requested)
        return CAPTURE_UDP;
    if(pcap_allowed && pcap_available)
        return CAPTURE_PCAP;
    return CAPTURE_NONE;
}

static enum capture_backend
capture_backend_for_config(const fko_srv_options_t *opts)
{
    const char *udp = opts->config[CONF_ENABLE_UDP_SERVER];
    int nfq_requested = opts->enable_nfq_capture;
    int nfq_available = 0, pcap_available = 0;

#if USE_LIBNETFILTER_QUEUE
    nfq_available = 1;
    if(opts->config[CONF_ENABLE_NFQ_CAPTURE] != NULL &&
            strncasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE], "Y", 1) == 0)
        nfq_requested = 1;
#endif
#if USE_LIBPCAP
    pcap_available = 1;
#endif
    return select_capture_backend(nfq_requested,
            opts->enable_udp_server || (udp && strncasecmp(udp, "Y", 1) == 0),
            udp && strncasecmp(udp, "N", 1) == 0,
            nfq_available, pcap_available);
}

/* The source and operational policy are validated once per startup. */
static const char *offline_profile_error(fko_srv_options_t *opts,
        enum capture_backend selected, int reload)
{
    const char *file = opts->config[CONF_PCAP_FILE];
    opts->offline_pcap = 0;
    if(opts->cli_mode != CLI_MODE_RUN || file == NULL)
        return NULL;
    if(!file[0] || selected != CAPTURE_PCAP)
        return "PCAP_FILE requires a nonempty file and the PCAP backend";
    if(reload)
        return "Offline PCAP requires a separate process";
    if(!opts->test || !opts->foreground || opts->afl_fuzzing ||
            opts->rotate_digest_cache)
        return "Offline PCAP requires foreground test mode without rotation";
#if !USE_FILE_CACHE || defined(NO_DIGEST_CACHE)
    return "Offline PCAP requires a file-cache build";
#else
    opts->offline_pcap = 1;
    return NULL;
#endif
}

struct capture_operations {
    int (*pcap_run)(fko_srv_options_t *);
    int (*nfq_run)(fko_srv_options_t *);
    int (*udp_run)(fko_srv_options_t *);
    int (*tcp_run)(fko_srv_options_t *);
};

/* Return the common lifecycle decision, not a second capture selection.
 * Backends return zero after local cleanup, or -1 on failure. */
static int
run_selected_capture(fko_srv_options_t *opts, enum capture_backend selected,
        const struct capture_operations *ops)
{
    int result = -1;

    opts->pcap_end = PCAP_END_NONE;
    switch(selected)
    {
        case CAPTURE_PCAP:
            if(!ops->pcap_run)
                break;
            if(!opts->offline_pcap && opts->config[CONF_ENABLE_TCP_SERVER] != NULL &&
                    strncasecmp(opts->config[CONF_ENABLE_TCP_SERVER], "Y", 1) == 0)
            {
                if(!ops->tcp_run || ops->tcp_run(opts) < 0)
                {
                    log_msg(LOG_ERR, "Fatal run_tcp_server() error");
                    return -1;
                }
            }
            result = ops->pcap_run(opts);
            break;
        case CAPTURE_NFQ:
            if(ops->nfq_run)
                result = ops->nfq_run(opts);
            break;
        case CAPTURE_UDP:
            if(ops->udp_run)
                result = ops->udp_run(opts);
            break;
        case CAPTURE_NONE:
        default:
            break;
    }
    if(result != 0 || readiness_pending(opts->readiness))
    {
        log_msg(LOG_ERR, "Capture backend failed or startup was not confirmed");
        return -1;
    }
    return handle_signals(opts);
}

int
main(int argc, char **argv)
{
    fko_srv_options_t   opts = {0};
    int depth = 0;
#if FIREWALL_IPTABLES
    struct backend_reload backend = {0};
#endif
    struct readiness startup = READINESS_INIT;
    int pid_owner = -1; /* Process lifetime, independent of config_init(). */
    int run_started = 0;
    const struct capture_operations capture_ops = {
#if USE_LIBPCAP
        .pcap_run = pcap_capture,
#endif
#if USE_LIBNETFILTER_QUEUE
        .nfq_run = nfq_capture,
#endif
        .udp_run = run_udp_server,
        .tcp_run = run_tcp_server
    };

    while(1)
    {
        enum capture_backend selected = CAPTURE_NONE;

        /* Initialize configuration and process command-line options.
        */
        config_init(&opts, argc, argv);
        opts.readiness = &startup;

#if HAVE_LIBFIU
        /* Set any fault injection points early
        */
        enable_fault_injections(&opts);
#endif

#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
        if(!replay_settings_ok(&opts))
        {
            log_msg(LOG_ERR, "Incompatible digest settings or format change");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        if(opts.cli_mode == CLI_MODE_CACHE_MIGRATE || opts.cli_mode == CLI_MODE_CACHE_EXPORT)
        {
            if(opts.test || opts.afl_fuzzing || opts.exit_parse_digest_cache ||
                    opts.exit_after_parse_config || opts.rotate_digest_cache ||
                    opts.kill || opts.restart || opts.status || opts.fw_flush ||
                    opts.fw_list || opts.fw_list_all || opts.dump_config ||
                    opts.config[CONF_ACCESS_FOLDER] ||
                    strcmp(opts.config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y") ||
                    parse_access_file(&opts, opts.config[CONF_ACCESS_FILE], &depth) ||
                    !valid_access_stanzas(opts.acc_stanzas) ||
                    (opts.export_v1 ? !replay_export_v1(&opts, DEF_CONF_DIR "/dc2.required") : replay_cache_init(&opts) < 0))
            {
                log_msg(LOG_ERR, "DC2 conversion failed, inspect destination before retry");
                clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
            if(opts.export_v1)
                log_msg(LOG_INFO, "DC2 export verified, v1 history complete");
            else
                log_msg(LOG_INFO, "DC2 migration verified, legacy records pinned");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
        }
#else
        if(opts.migrate_digest || opts.export_v1 || opts.config[CONF_DIGEST_CACHE_FORMAT] ||
                opts.config[CONF_ENABLE_DIGEST_EXPIRATION] ||
                opts.config[CONF_DIGEST_RETENTION_TIME] ||
                opts.config[CONF_DIGEST_CLEANUP_INTERVAL])
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
#endif

        /* Validation cannot start a daemon, mutate rules or rotate a file. */
        if(opts.cli_mode == CLI_MODE_VALIDATE_CACHE)
        {
#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
            if(!opts.rotate_digest_cache && !opts.afl_fuzzing &&
                    !strncasecmp(opts.config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y", 1) &&
                    replay_cache_init(&opts) >= 0)
            {
                log_msg(LOG_INFO, "Digest cache parsed, exiting.");
                clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
            }
#endif
            log_msg(LOG_ERR, "Digest validation unavailable, busy or failed");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        if(opts.test && opts.rotate_digest_cache)
        {
            log_msg(LOG_ERR, "Digest rotation is incompatible with test mode");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        /* Handle command options that terminate without starting capture.
        */

        /* Kill the currently running fwknopd process?
        */
        if(opts.cli_mode == CLI_MODE_PID_STOP)
            clean_exit(&opts, NO_FW_CLEANUP, stop_fwknopd(&opts));

        /* Status of the currently running fwknopd process?
        */
        if(opts.cli_mode == CLI_MODE_PID_STATUS)
            clean_exit(&opts, NO_FW_CLEANUP, status_fwknopd(&opts));

        /* Restart the currently running fwknopd process?
        */
        if(opts.cli_mode == CLI_MODE_PID_RESTART)
            clean_exit(&opts, NO_FW_CLEANUP, restart_fwknopd(&opts));

        /* Initialize logging.
        */
        init_logging(&opts);

        /* Update the verbosity level for the log module */
        log_set_verbosity(LOG_DEFAULT_VERBOSITY + opts.verbose);

#if HAVE_LOCALE_H
        /* Set the locale if specified.
        */
        set_locale(&opts);
#endif

        /* Validate run-mode capture before acquiring startup resources.
         * On an incompatible reload, retain the existing no-firewall-cleanup
         * policy; terminal CLI modes do not require a capture backend. */
        if(opts.cli_mode == CLI_MODE_RUN)
        {
            const char *profile_error;
            selected = capture_backend_for_config(&opts);
            profile_error = offline_profile_error(&opts, selected, run_started);
            if(profile_error != NULL)
            {
                log_msg(LOG_ERR, "%s", profile_error);
                clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
            if(selected == CAPTURE_NONE)
            {
                log_msg(LOG_ERR, "No available capture mode specified. Aborting.");
                clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
            run_started = 1;
        }

        /* Check the runtime path without creating it for terminal modes. */
        if(!opts.offline_pcap && !opts.afl_fuzzing
                && ! check_dir_path((const char *)opts.config[CONF_FWKNOP_RUN_DIR],
                    "Run", 0, opts.cli_mode == CLI_MODE_RUN))
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        /* Initialize our signal handlers. You can check the return value for
         * the number of signals that were *not* set.  Those that were not set
         * will be listed in the log/stderr output.
        */
        if(set_sig_handlers() > 0) {
            log_msg(LOG_ERR, "Errors encountered when setting signal handlers.");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        /* Prepare the firewall configuration before listing or flushing rules.
         * For iptables, retain the existing backend on a compatible reload
         * rather than reinitializing its runtime state.
        */
#if FIREWALL_IPTABLES
        if(!prepare_backend(&opts, &backend))
        {
            if(backend.live)
                log_msg(LOG_ERR, "Incompatible iptables reload, controlled restart required");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
#else
        if(fw_config_init(&opts) != 1)
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
#endif

        if(opts.cli_mode == CLI_MODE_FW_LIST)
        {
#if FIREWALL_IPTABLES
            int list_status = fw_dump_rules(&opts);
            clean_exit(&opts, NO_FW_CLEANUP, list_status ? EXIT_FAILURE : EXIT_SUCCESS);
#else
            fw_dump_rules(&opts);
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
#endif
        }

        if(opts.cli_mode == CLI_MODE_FW_FLUSH)
        {
            fprintf(stdout, "Deleting any existing firewall rules...\n");
            opts.enable_fw = 1;
            clean_exit(&opts, FW_CLEANUP, EXIT_SUCCESS);
        }

        /* A configured access folder takes precedence over access.conf. */
        if (opts.config[CONF_ACCESS_FOLDER] != NULL)
        {
            if (parse_access_folder(&opts, opts.config[CONF_ACCESS_FOLDER], &depth) != EXIT_SUCCESS)
            {
                clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
        }
        else if (parse_access_file(&opts, opts.config[CONF_ACCESS_FILE], &depth) != EXIT_SUCCESS)
        {
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        /* We must have at least one valid access stanza at this point
        */
        if(! valid_access_stanzas(opts.acc_stanzas))
        {
            log_msg(LOG_ERR, "Fatal, could not find any valid access.conf stanzas");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
        if(!replay_profile_ok(&opts))
        {
            log_msg(LOG_ERR, "Unsupported digest cache access profile");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
#if !USE_LIBPCAP || !defined(__linux__)
        if(opts.config[CONF_DIGEST_CACHE_FORMAT] &&
                !strcmp(opts.config[CONF_DIGEST_CACHE_FORMAT], "v2"))
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
#endif
#endif

        /* Dump the configuration and access stanzas, then exit.
        */
        if(opts.cli_mode == CLI_MODE_DUMP_CONFIG)
        {
            dump_config(&opts);
            dump_access_list(&opts);
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
        }

        /* Exit after configuration parsing when requested.
        */
        if(opts.cli_mode == CLI_MODE_VALIDATE_CONFIG)
        {
            log_msg(LOG_INFO, "Configs parsed, exiting.");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
        }

        /* No terminal operation may fall through to startup. */
        if(opts.cli_mode != CLI_MODE_RUN)
        {
            log_msg(LOG_ERR, "Unexpected CLI dispatch state");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        /* Initial readiness belongs to the live service, not terminal modes
         * or subsequent passes through the reload loop.
        */
        {
            int live = !opts.test && !opts.afl_fuzzing && !opts.offline_pcap;
            const int tcp = !opts.offline_pcap && selected == CAPTURE_PCAP &&
                opts.config[CONF_ENABLE_TCP_SERVER] &&
                strncasecmp(opts.config[CONF_ENABLE_TCP_SERVER], "Y", 1) == 0;
            const enum rdy_capture capture = selected == CAPTURE_PCAP ? RDY_PCAP :
                selected == CAPTURE_NFQ ? RDY_NFQ : selected == CAPTURE_UDP ? RDY_UDP : 0;
#if CODE_COVERAGE
            live = 0;
#endif
            if(readiness_begin(&startup, capture, tcp, opts.foreground, live,
                        getenv("NOTIFY_SOCKET")) < 0)
            {
                log_msg(LOG_ERR, "Cannot initialize startup readiness: %s", strerror(errno));
                clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
        }

        /* Acquire the PID file lock on initial startup or retain the existing
         * lock across configuration reloads, except in AFL fuzzing mode.
        */
        if(!opts.offline_pcap)
        {
            pid_owner = retain_pid(&opts, pid_owner);
            readiness_mark(&startup, RDY_PID);
        }

        if(opts.verbose > 1 && opts.foreground)
        {
            dump_config(&opts);
            dump_access_list(&opts);
        }

        /* Initialize replay protection using the configured digest cache.
         * For file-backed caches, check the required DC2 deployment before
         * initialization and confirm it afterwards outside test mode.
        */
#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
        if(!opts.test && !replay_guard(&opts, DEF_CONF_DIR "/dc2.required", false))
        {
            log_msg(LOG_ERR, "Required DC2 deployment missing or incompatible");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
#endif
        init_digest_cache(&opts);
#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
        if(!opts.test && !replay_guard(&opts, DEF_CONF_DIR "/dc2.required", true))
        {
            log_msg(LOG_ERR, "Cannot confirm durable DC2 deployment");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
#endif

        readiness_mark(&startup, RDY_REPLAY);

#if AFL_FUZZING
        /* Decode AFL input from the configured packet file or standard input. */
        if(opts.afl_fuzzing)
        {
            if(opts.config[CONF_AFL_PKT_FILE] != 0x0)
            {
                afl_enc_pkt_from_file(&opts);
            }
            else
            {
                afl_pkt_from_stdin(&opts);
            }
        }
#endif

#if FIREWALL_IPTABLES
        if(!opts.offline_pcap && !start_backend(&opts, &backend))
        {
            log_msg(LOG_ERR, "Firewall mode changed on reload, controlled restart required");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
#else
        if(!opts.offline_pcap)
            initialize_firewall_or_exit(&opts);
#endif

        readiness_mark(&startup, RDY_FIREWALL);

        /* Start exactly one backend, then use the shared lifecycle decision. */
        {
            const int signal_result = run_selected_capture(&opts, selected, &capture_ops);
            if(signal_result < 0)
                clean_exit(&opts, opts.offline_pcap ? NO_FW_CLEANUP : FW_CLEANUP,
                        EXIT_FAILURE);
            if(signal_result == 1)
                break;
        }
#if FIREWALL_IPTABLES
        save_backend(&opts, &backend);
#endif
        free_configs(&opts);
    }

    log_msg(LOG_INFO, "Shutting Down fwknopd.");

    clean_exit(&opts, opts.offline_pcap ? NO_FW_CLEANUP : FW_CLEANUP, EXIT_SUCCESS);

    return(EXIT_SUCCESS);  /* This never gets called */
}

static void set_locale(fko_srv_options_t *opts)
{
    char               *locale;

    if(opts->config[CONF_LOCALE] != NULL
      && strncasecmp(opts->config[CONF_LOCALE], "NONE", 4) != 0)
    {
        locale = setlocale(LC_ALL, opts->config[CONF_LOCALE]);

        if(locale == NULL)
        {
            log_msg(LOG_ERR,
                "WARNING: Unable to set locale to '%s'.",
                opts->config[CONF_LOCALE]
            );
        }
        else
        {
            log_msg(LOG_INFO,
                "Locale set to '%s'.", opts->config[CONF_LOCALE]
            );
        }
    }
    return;
}

#if AFL_FUZZING
static void afl_enc_pkt_from_file(fko_srv_options_t *opts)
{
    FILE                *fp = NULL;
    fko_ctx_t           decrypt_ctx = NULL;
    unsigned char       enc_spa_pkt[AFL_MAX_PKT_SIZE] = {0}, rc;
    int                 res = 0, es = EXIT_SUCCESS, enc_msg_len;
    char                dump_buf[AFL_DUMP_CTX_SIZE];

    fp = fopen(opts->config[CONF_AFL_PKT_FILE], "rb");
    if(fp != NULL)
    {
        enc_msg_len = 0;
        while(fread(&rc, 1, 1, fp))
        {
            enc_spa_pkt[enc_msg_len] = rc;
            enc_msg_len++;
            if(enc_msg_len == AFL_MAX_PKT_SIZE-2)
                break;
        }
        fclose(fp);
        enc_msg_len++;

        fko_new(&decrypt_ctx);

        res = fko_afl_set_spa_data(decrypt_ctx, (const char *)enc_spa_pkt,
                enc_msg_len);
        if(res == FKO_SUCCESS)
            res = fko_decrypt_spa_data(decrypt_ctx, "fwknoptest",
                    strlen("fwknoptest"));
        if(res == FKO_SUCCESS)
            res = dump_ctx_to_buffer(decrypt_ctx, dump_buf, sizeof(dump_buf));
        if(res == FKO_SUCCESS)
            log_msg(LOG_INFO, "%s", dump_buf);
        else
            log_msg(LOG_ERR, "Error (%d): %s", res, fko_errstr(res));

        fko_destroy(decrypt_ctx);

        if(res == FKO_SUCCESS)
        {
            log_msg(LOG_INFO, "SPA packet decode: %s", fko_errstr(res));
            es = EXIT_SUCCESS;
        }
        else
        {
            log_msg(LOG_ERR, "Could not decode SPA packet: %s", fko_errstr(res));
            es = EXIT_FAILURE;
        }
    }
    else
        log_msg(LOG_ERR, "Could not acquire SPA packet from file: %s.",
                opts->config[CONF_AFL_PKT_FILE]);

    clean_exit(opts, NO_FW_CLEANUP, es);
}

static void afl_pkt_from_stdin(fko_srv_options_t *opts)
{
    FILE                *fp = NULL;
    fko_ctx_t           decode_ctx = NULL;
    unsigned char       spa_pkt[AFL_MAX_PKT_SIZE] = {0};
    int                 res = 0, es = EXIT_SUCCESS;
    char                dump_buf[AFL_DUMP_CTX_SIZE];

    fp = fdopen(STDIN_FILENO, "r");
    if(fp != NULL)
    {
        if(fgets((char *)spa_pkt, AFL_MAX_PKT_SIZE, fp) == NULL)
        {
            fclose(fp);
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        fclose(fp);

        fko_new(&decode_ctx);

        res = fko_set_encoded_data(decode_ctx, (char *) spa_pkt,
                strlen((char *)spa_pkt), 0, FKO_DIGEST_SHA256);

        if(res == FKO_SUCCESS)
            res = fko_set_spa_data(decode_ctx, (const char *) spa_pkt);
        if(res == FKO_SUCCESS)
            res = fko_decode_spa_data(decode_ctx);
        if(res == FKO_SUCCESS)
            res = dump_ctx_to_buffer(decode_ctx, dump_buf, sizeof(dump_buf));
        if(res == FKO_SUCCESS)
            log_msg(LOG_INFO, "%s", dump_buf);

        fko_destroy(decode_ctx);

        if(res == FKO_SUCCESS)
        {
            log_msg(LOG_INFO, "SPA packet decode: %s", fko_errstr(res));
            es = EXIT_SUCCESS;
        }
        else
        {
            log_msg(LOG_ERR, "Could not decode SPA packet: %s", fko_errstr(res));
            es = EXIT_FAILURE;
        }
    }
    else
        log_msg(LOG_ERR, "Could not acquire SPA packet from stdin.");

    clean_exit(opts, NO_FW_CLEANUP, es);
}
#endif

static void init_digest_cache(fko_srv_options_t *opts)
{
    int     rp_cache_count;

#if AFL_FUZZING
    if(opts->afl_fuzzing)
        return;
#endif

    if(strncasecmp(opts->config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y", 1) == 0)
    {
        rp_cache_count = replay_cache_init(opts);

        if(rp_cache_count < 0)
        {
#if USE_FILE_CACHE
            log_msg(LOG_ERR, "Required digest cache unavailable, busy or invalid");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
#else
            log_msg(LOG_WARNING,
                "Error opening digest cache file. Incoming digests will not be remembered."
            );
            /* Destination points to heap memory, and is guaranteed to be
             * at least two bytes large via validate_options(),
             * DEF_ENABLE_DIGEST_PERSISTENCE, and set_config_entry()
            */
            strlcpy(opts->config[CONF_ENABLE_DIGEST_PERSISTENCE], "N", 2);
            return;
#endif
        }

        if(opts->verbose)
            log_msg(LOG_INFO,
                "Using Digest Cache: '%s' (entry count = %i)",
#if USE_FILE_CACHE
                opts->config[CONF_DIGEST_FILE], rp_cache_count
#else
                opts->config[CONF_DIGEST_DB_FILE], rp_cache_count
#endif
            );
    }
#if USE_FILE_CACHE
    else if(opts->digest_cache || opts->rotate_digest_cache)
    {
        log_msg(LOG_ERR, "Cannot disable an active digest cache or rotate a disabled cache");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }
#endif
    return;
}

static int
retain_pid(fko_srv_options_t *opts, int pid_owner)
{
    if(pid_owner < 0)
    {
        opts->lock_fd = -1;
        setup_pid(opts);
        pid_owner = opts->lock_fd;
    }
    else
    {
        /* Closing even a second descriptor for this inode drops lockf. */
        struct stat held, named;
        if(fstat(pid_owner, &held) ||
                lstat(opts->config[CONF_FWKNOP_PID_FILE], &named) ||
                !S_ISREG(named.st_mode) || held.st_dev != named.st_dev ||
                held.st_ino != named.st_ino || held.st_nlink != 1)
        {
            log_msg(LOG_ERR, "PID file changed during reload");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        opts->lock_fd = pid_owner;
        log_msg(LOG_INFO, "Re-starting %s", MY_NAME);
    }
    return pid_owner;
}

static void setup_pid(fko_srv_options_t *opts)
{
    pid_t    old_pid;

#if AFL_FUZZING
    if(opts->afl_fuzzing)
        return;
#endif

    /* Always acquire the initial lock, even on PID reuse. */
    if(opts->foreground == 0)
    {
        daemonize_process(opts);
    }
    else
    {
        old_pid = write_pid_file(opts);
        if(old_pid > 0)
        {
            fprintf(stderr,
                "[*] An instance of fwknopd is already running: (PID=%i).\n", old_pid
            );

            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        else if(old_pid < 0)
        {
            fprintf(stderr, "[*] PID file lock unavailable.\n");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
    }

    log_msg(LOG_INFO, "Starting " MY_NAME " " MY_VERSION FWKNOP_BUILD_SUFFIX);
    return;
}

static int restart_fwknopd(fko_srv_options_t * const opts)
{
    return control_pid(opts, SIGHUP);
}

static int status_fwknopd(fko_srv_options_t * const opts)
{
    return query_pid_status(opts);
}

static int handle_signals(fko_srv_options_t *opts)
{
    int      last_sig = 0, rv = 1;

    if(got_signal) {
        last_sig   = got_signal;
        got_signal = 0;

        if(got_sighup && opts->offline_pcap)
        {
            got_sighup = got_sigint = got_sigterm = 0;
            log_msg(LOG_INFO, "Offline PCAP session ended on reload request.");
            return 1;
        }
        if(got_sighup)
        {
            const struct tcp_stop_status stopped = tcp_child_stop(opts);

            log_msg(LOG_WARNING, "Got SIGHUP. Re-reading configs.");
            if(stopped.result != STOP_NOT_TRACKED && stopped.result != STOP_CONFIRMED)
            {
                log_msg(LOG_ERR, "TCP child stop unresolved; reload aborted (result=%i, detail=%i).",
                        (int)stopped.result, stopped.detail);
                return -1;
            }
            if(got_sigint || got_sigterm)
                return 1;
            got_sighup = 0;
            rv = 0;  /* this means fwknopd will not exit */
        }
        else if(got_sigint)
        {
            log_msg(LOG_WARNING, "Got SIGINT. Exiting...");
            got_sigint = 0;
        }
        else if(got_sigterm)
        {
            log_msg(LOG_WARNING, "Got SIGTERM. Exiting...");
            got_sigterm = 0;
        }
        else
        {
            log_msg(LOG_WARNING,
                "Got signal %i. No defined action but to exit.", last_sig);
        }
    }
    else if (opts->packet_ctr_limit > 0
        && opts->packet_ctr >= opts->packet_ctr_limit)
    {
        log_msg(LOG_INFO,
            "Packet count limit (%d) reached. Exiting...",
            opts->packet_ctr_limit);
    }
    else if(opts->pcap_end == PCAP_END_EOF)
    {
        log_msg(LOG_INFO, "End of pcap file. Exiting...");
    }
    else if(opts->pcap_end == PCAP_END_BREAK)
    {
        log_msg(LOG_INFO, "PCAP capture interrupted. Exiting...");
    }
    else    /* Capture ended without a signal or a reached packet limit. */
    {
        log_msg(LOG_WARNING,
            "Capture ended without signal. Exiting...");
    }
    return rv;
}

static int stop_fwknopd(fko_srv_options_t * const opts)
{
    return control_pid(opts, SIGTERM);
}

/* Check an absolute directory path or the directory portion of a file path.
 * Create missing directories only for daemon startup.
 * Return 1 on success or 0 on failure.
*/
static int
check_dir_path(const char * const filepath, const char * const fp_desc,
        const unsigned char use_basename, const unsigned char create_missing)
{
    struct stat     st = {0};
    int             res = 0;
    char            tmp_path[MAX_PATH_LEN];
    const char      *ndx;

    /* Validate input pointers before dereferencing or formatting them.
    */
    if(filepath == NULL)
    {
        log_msg(LOG_ERR,
            "Internal error: filepath is NULL in check_dir_path()."
        );
        return 0;
    }

    if(fp_desc == NULL)
    {
        log_msg(LOG_ERR,
            "Internal error: fp_desc is NULL in check_dir_path()."
        );
        return 0;
    }

    /* Reject paths that do not begin with PATH_SEP.
    */
    if(*filepath != PATH_SEP)
    {
        log_msg(LOG_ERR,
            "Path '%s' is not absolute.", filepath
        );
        return 0;
    }

    /* Extract the directory prefix or copy the complete path.
     * Reject paths that cannot fit in the internal buffer.
    */
    if(use_basename && ((ndx = strrchr(filepath, PATH_SEP)) != NULL))
    {
        size_t prefix_len = (size_t)(ndx - filepath);

        if(prefix_len >= sizeof(tmp_path))
        {
            log_msg(LOG_ERR,
                "%s directory path exceeds internal buffer capacity.",
                fp_desc
            );
            return 0;
        }

        memcpy(tmp_path, filepath, prefix_len);
        tmp_path[prefix_len] = '\0';
    }
    else
    {
        size_t path_len = strlcpy(tmp_path, filepath, sizeof(tmp_path));

        if(path_len >= sizeof(tmp_path))
        {
            log_msg(LOG_ERR,
                "%s directory path too long: length %zu, buffer size %zu.",
                fp_desc, path_len, sizeof(tmp_path)
            );
            return 0;
        }
    }

    /* Accept a copied path shorter than two characters without
     * performing a filesystem check.
    */
    if(strlen(tmp_path) < 2)
        return 1;

    /* Inspect the directory path and attempt creation if stat() reports ENOENT.
    */
    res = stat(tmp_path, &st);
    if(res != 0)
    {
        if(errno == ENOENT)
        {
            /* Diagnostic operations validate the path without creating it. */
            if(!create_missing)
                return 1;
            log_msg(LOG_WARNING,
                "%s directory: %s does not exist. Attempting to create it.",
                fp_desc, tmp_path
            );

            /* Directory does not exist, so attempt to create it.
            */
            res = make_dir_path(tmp_path);
            if(res != 0)
            {
                log_msg(LOG_ERR,
                    "Unable to create %s directory: %s (error: %i)",
                    fp_desc, tmp_path, res
                );
                return 0;
            }

            log_msg(LOG_INFO,
                "%s directory is available: %s", fp_desc, tmp_path
            );
        }
        else
        {
            log_msg(LOG_ERR,
                "Stat of %s returned error %i", tmp_path, errno
            );
            return 0;
        }
    }
    else
    {
        /* Reject existing filesystem objects that are not directories.
        */
        if(! S_ISDIR(st.st_mode))
        {
            log_msg(LOG_ERR,
                "Specified %s directory: %s is NOT a directory", fp_desc, tmp_path
            );
            return 0;
        }
    }
    return 1;
}

/* Ensure that the specified path refers to a directory.
 * Create the directory if it does not exist.
 * Return 0 on success or an errno value on failure.
*/
static int
ensure_dir_component(const char * const path)
{
    struct stat     st = {0};

    if(stat(path, &st) == 0)
        return S_ISDIR(st.st_mode) ? 0 : ENOTDIR;

    if(errno != ENOENT)
        return errno;

    if(mkdir(path, S_IRWXU) != 0)
    {
        const int saved_errno = errno;

        if(saved_errno != EEXIST)
            return saved_errno;
    }

    /* Verify the directory after creation or concurrent creation.
    */
    if(stat(path, &st) != 0)
        return errno;

    return S_ISDIR(st.st_mode) ? 0 : ENOTDIR;
}

/* Ensure that all intermediate directories and the final directory exist.
 * Newly created directories are requested with mode S_IRWXU.
 * Return 0 on success or an errno value on failure.
*/
static int
make_dir_path(const char * const run_dir)
{
    int             res;
    char            tmp_path[MAX_PATH_LEN];
    char            *ndx;

    if(run_dir == NULL || *run_dir != PATH_SEP)
        return EINVAL;

    if(strlcpy(tmp_path, run_dir, sizeof(tmp_path)) >= sizeof(tmp_path))
        return ENAMETOOLONG;

    /* Strip the trailing directory separator, except for the root path.
    */
    if(tmp_path[1] != '\0')
        chop_char(tmp_path, PATH_SEP);

    /* Validate or create each intermediate directory.
    */
    for(ndx = tmp_path+1; *ndx; ndx++)
    {
        if(*ndx == PATH_SEP)
        {
            *ndx = '\0';

            res = ensure_dir_component(tmp_path);

            *ndx = PATH_SEP;

            if(res != 0)
                return res;
        }
    }

    /* Apply the same contract to the final directory.
    */
    return ensure_dir_component(tmp_path);
}

/* Consume an owned, unlocked, close-on-exec descriptor. Reserve the
 * standard descriptor range for stdio. Never use this after lockf().
*/
static int
normalize_owned_fd(int fd)
{
    int moved, saved_errno;

    if(fd < 0 || fd > STDERR_FILENO)
        return fd;

    moved = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if(moved < 0)
    {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    if(close(fd) < 0)
    {
        saved_errno = errno;
        close(moved);
        errno = saved_errno;
        return -1;
    }
    return moved;
}

/* Attach all standard streams to /dev/null before acquiring the PID lock.
 * The temporary descriptor must not alias any of the destination streams.
*/
static int
prepare_daemon_stdio(void)
{
    int fd, target, saved_errno;

    fd = open("/dev/null", O_RDWR|O_CLOEXEC);
    if(fd < 0)
        return -1;

    fd = normalize_owned_fd(fd);
    if(fd < 0)
        return -1;

    for(target = STDIN_FILENO; target <= STDERR_FILENO; target++)
    {
        if(dup2(fd, target) < 0)
        {
            saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }

    return close(fd);
}

/* Become a daemon: fork(), start a new session, redirect stdio and chdir "/".
*/
static void
daemonize_process(fko_srv_options_t * const opts)
{
    pid_t pid, old_pid;
    int channel[2] = {-1, -1};
    const int confirm = readiness_pending(opts->readiness);

    if(confirm && readiness_channel(channel) < 0)
    {
        log_msg(LOG_ERR, "Cannot create startup confirmation channel: %s", strerror(errno));
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Clear the process file creation mask.
    */
    umask(0);

    if ((pid = fork()) < 0)
    {
        const int saved = errno;
        readiness_close(&channel[0]);
        readiness_close(&channel[1]);
        errno = saved;
        perror("Unable to fork");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }
    else if (pid != 0) /* parent */
    {
        int ok = 1;
        if(confirm)
        {
            ok = readiness_close(&channel[1]) == 0 &&
                readiness_wait(&channel[0], opts->readiness->deadline, sig_do_stop) == 0;
            if(!ok)
                log_msg(LOG_ERR, "Daemon startup was not confirmed.");
            readiness_close(&channel[0]);
        }
        opts->readiness = NULL;
        clean_exit(opts, NO_FW_CLEANUP, ok ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    /* The daemon child alone owns the startup state and confirmation writer. */
    if(confirm && (readiness_close(&channel[0]) < 0 ||
                readiness_legacy_child(opts->readiness, &channel[1]) < 0))
    {
        readiness_close(&channel[1]);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    if(setsid() < 0)
    {
        log_msg(LOG_ERR, "Cannot create daemon session: %s", strerror(errno));
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    if(prepare_daemon_stdio() < 0)
    {
        log_msg(LOG_ERR, "Unable to prepare daemon standard streams: %s",
                strerror(errno));
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Acquire the PID file lock and write the current PID.
     * Abort startup if the lock is held or acquisition fails.
    */
    old_pid = write_pid_file(opts);
    if(old_pid > 0)
    {
        log_msg(LOG_ERR, "An instance of fwknopd is already running (PID=%i).",
                old_pid);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }
    else if(old_pid < 0)
    {
        log_msg(LOG_ERR, "PID file lock unavailable.");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Chdir to the root of the filesystem
    */
    if ((chdir("/")) < 0) {
        log_msg(LOG_ERR, "Could not chdir() to /: %s", strerror(errno));
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    return;
}

/* Validate the opened PID file without resolving its path again.
*/
static int
validate_pid_fd(int fd)
{
    struct stat pid_stat;

    if(fstat(fd, &pid_stat) == -1)
    {
        perror("Unable to stat PID descriptor");
        return 0;
    }

    if(!S_ISREG(pid_stat.st_mode) || pid_stat.st_uid != geteuid() ||
            pid_stat.st_nlink != 1 || (pid_stat.st_mode & 07777) != 0600)
    {
        log_msg(LOG_ERR, "PID descriptor rejected");
        return 0;
    }

    return 1;
}

/* Accept positive ASCII decimal PIDs with at most one trailing LF.
 * The record need not be NUL-terminated.
*/
static int
parse_pid_record(const char *buf, size_t len)
{
    size_t i;
    int pid = 0, digit;

    if(buf == NULL || len == 0 || len > PID_RECORD_MAX)
        return 0;

    if(buf[len-1] == '\n')
        len--;

    if(len == 0 || len > PID_RECORD_MAX-1 ||
            buf[0] < '1' || buf[0] > '9')
        return 0;

    for(i=0; i<len; i++)
    {
        if(buf[i] < '0' || buf[i] > '9')
            return 0;

        digit = buf[i] - '0';
        if(pid > (PID_MAX_VALUE - digit) / 10)
            return 0;

        pid = pid * 10 + digit;
    }

    return pid;
}

/* Read at most one byte beyond the maximum record length.
 * Only parse a record after confirming EOF.
*/
static int
read_pid_value(int fd)
{
    char buf[PID_BUFLEN];
    size_t used = 0;
    ssize_t n;

    while(used <= PID_RECORD_MAX)
    {
        n = read(fd, buf + used, PID_RECORD_MAX + 1 - used);
        if(n < 0)
        {
            if(errno == EINTR)
                continue;

            perror("Unable to read PID file");
            return 0;
        }

        if(n == 0)
            return parse_pid_record(buf, used);

        used += (size_t)n;
    }

    return 0;
}

/* PID control uses a single file descriptor and an anchored proc directory.
 * Linux 4.15 has no pidfd signaling: the final numeric kill remains racy.
 */
#if defined(__linux__)
enum pid_identity_result {
    PID_ID_VERIFIED,
    PID_ID_NOT_FOUND,
    PID_ID_UNLOCKED,
    PID_ID_INVALID,
    PID_ID_MISMATCH,
    PID_ID_GONE,
    PID_ID_UNKNOWN
};

struct pid_target {
    pid_t pid;
    uint64_t starttime;
    uid_t uid;
    dev_t pid_dev, exe_dev;
    ino_t pid_ino, exe_ino;
    int pid_file_fd, proc_dir_fd;
};

static const char *
pid_identity_name(enum pid_identity_result result)
{
    switch(result)
    {
        case PID_ID_VERIFIED: return "verified";
        case PID_ID_NOT_FOUND: return "PID file not found";
        case PID_ID_UNLOCKED: return "PID file unlocked";
        case PID_ID_INVALID: return "invalid or unreadable PID record or metadata";
        case PID_ID_MISMATCH: return "process identity mismatch";
        case PID_ID_GONE: return "original process gone";
        default: return "identity unavailable";
    }
}

static struct pid_target
pid_target_init(int fd)
{
    struct pid_target target = {0};

    target.pid_file_fd = fd;
    target.proc_dir_fd = -1;
    target.uid = geteuid();
    return target;
}

/* Linux releases descriptor numbers even on most close errors.
 * Never retry cleanup on the same descriptor number.
 */
static int
pid_close_fd(int *fd)
{
    int old = *fd;

    *fd = -1;
    if(old >= 0 && close(old) == -1)
    {
        perror("Unable to close PID identity descriptor");
        return 0;
    }
    return 1;
}

static int
pid_target_close(struct pid_target *target)
{
    int proc_ok = pid_close_fd(&target->proc_dir_fd);
    int file_ok = pid_close_fd(&target->pid_file_fd);

    return proc_ok && file_ok;
}

static int
pid_u64(const char *p, const char *end, uint64_t *value)
{
    uint64_t n = 0, digit;

    if(p == end)
        return 0;
    while(p < end)
    {
        if(*p < '0' || *p > '9')
            return 0;
        digit = (uint64_t)(*p++ - '0');
        if(n > (UINT64_MAX - digit) / 10)
            return 0;
        n = n * 10 + digit;
    }
    *value = n;
    return 1;
}

/* The comm field can contain both spaces and parentheses, including LF.
 * Numeric fields follow the final closing parenthesis.
 */
static int
parse_proc_stat(const char *buf, size_t len, pid_t pid,
        char *state, uint64_t *starttime)
{
    const char *p, *q, *end, *right;
    uint64_t value;
    unsigned int field = 4;
    char s;

    if(len < 8 || buf[len-1] != '\n' || memchr(buf, '\0', len))
        return 0;

    end = buf + len - 1;
    p = memchr(buf, ' ', len);
    if(p == NULL || p + 1 >= end || p[1] != '(' ||
            !pid_u64(buf, p, &value) || value != (uint64_t)pid)
        return 0;

    right = end;
    while(right > p + 1 && *right != ')')
        right--;
    if(right <= p + 1 || end - right < 5 ||
            right[1] != ' ' || right[3] != ' ')
        return 0;
    s = right[2];
    if(strchr("RSDTtIZXx", s) == NULL)
        return 0;

    p = right + 4;
    while(p < end)
    {
        int negative = *p == '-';

        if(negative)
            p++;
        q = p;
        while(q < end && *q != ' ')
            q++;
        if(!pid_u64(p, q, &value))
            return 0;
        if(field == 22)
        {
            if(negative)
                return 0;
            *starttime = value;
        }
        field++;
        if(q == end)
            break;
        p = q + 1;
        if(p == end)
            return 0;
    }

    /* Field 52 was introduced before the supported Linux 4.15 baseline.
     * Permit additional numeric fields on future kernels.
     */
    if(field < 53)
        return 0;

    *state = s;
    return 1;
}

static int
pid_status_values(const char *p, const char *end,
        uint64_t expected, unsigned int count)
{
    const char *q;
    uint64_t value;

    while(count--)
    {
        while(p < end && (*p == ' ' || *p == '\t'))
            p++;
        q = p;
        while(q < end && *q != ' ' && *q != '\t')
            q++;
        if(!pid_u64(p, q, &value) || value != expected)
            return 0;
        p = q;
    }
    while(p < end && (*p == ' ' || *p == '\t'))
        p++;
    return p == end;
}

/* Require a single PID namespace view and ordinary, unchanged credentials.
 * The supported kernel baseline exposes NStgid and NSpid.
 */
static int
parse_proc_status(const char *buf, size_t len, pid_t pid, uid_t uid)
{
    static const char * const keys[] = {
        "Pid:", "Tgid:", "NSpid:", "NStgid:", "Uid:"
    };
    const char *p = buf, *end = buf + len, *line;
    unsigned int seen = 0, i;
    size_t n;

    if(len == 0 || buf[len-1] != '\n' || memchr(buf, '\0', len))
        return 0;

    while(p < end)
    {
        line = memchr(p, '\n', (size_t)(end - p));
        if(line == NULL)
            return 0;
        for(i=0; i<sizeof(keys)/sizeof(keys[0]); i++)
        {
            n = strlen(keys[i]);
            if((size_t)(line-p) < n || memcmp(p, keys[i], n))
                continue;
            if((seen & (1U << i)) ||
                    !pid_status_values(p+n, line,
                        i == 4 ? (uint64_t)uid : (uint64_t)pid,
                        i == 4 ? 4 : 1))
                return 0;
            seen |= 1U << i;
            break;
        }
        p = line + 1;
    }
    return seen == 31U;
}

/* Read a bounded virtual file to EOF. ESRCH is meaningful only on
 * an already anchored process directory; ENOENT remains ambiguous.
 */
static enum pid_identity_result
read_proc_record(int dir, const char *name, char *buf, size_t cap, size_t *len)
{
    int fd, saved, interruptions = 0;
    ssize_t n;
    size_t used = 0;
    enum pid_identity_result result = PID_ID_UNKNOWN;

    fd = openat(dir, name, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd == -1)
        return errno == ESRCH ? PID_ID_GONE : PID_ID_UNKNOWN;

    while(used < cap)
    {
        n = read(fd, buf + used, cap - used);
        if(n == 0)
        {
            *len = used;
            result = PID_ID_VERIFIED;
            break;
        }
        if(n < 0)
        {
            saved = errno;
            if(saved == EINTR && ++interruptions <= 8)
                continue;
            if(saved == ESRCH)
                result = PID_ID_GONE;
            break;
        }
        used += (size_t)n;
    }
    if(!pid_close_fd(&fd))
        return PID_ID_UNKNOWN;
    return result;
}

static int
pid_metadata(const struct stat *st, uid_t uid)
{
    return S_ISREG(st->st_mode) && st->st_uid == uid &&
            st->st_nlink == 1 && (st->st_mode & 07777) == 0600;
}

static enum pid_identity_result
pid_lock_owner(int fd, pid_t *owner)
{
    struct flock lock = {0};

    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    if(fcntl(fd, F_GETLK, &lock) == -1)
        return PID_ID_UNKNOWN;
    if(lock.l_type == F_UNLCK)
        return PID_ID_UNLOCKED;
    if(lock.l_type != F_WRLCK || lock.l_whence != SEEK_SET ||
            lock.l_start != 0 || lock.l_len != 0 ||
            lock.l_pid <= 1 || lock.l_pid > PID_MAX_VALUE ||
            lock.l_pid == getpid())
        return PID_ID_INVALID;
    *owner = lock.l_pid;
    return PID_ID_VERIFIED;
}

/* All reads and lock queries are on the same open inode.
 * lstat is an additional namespace check, never a fallback for fstat.
 */
static enum pid_identity_result
pid_file_evidence(struct pid_target *target, const char *path, int initial)
{
    struct stat held, named;
    pid_t owner, again;
    int pid;
    enum pid_identity_result result;

    if(fstat(target->pid_file_fd, &held) == -1)
        return PID_ID_UNKNOWN;
    if(!pid_metadata(&held, target->uid))
        return PID_ID_INVALID;
    if(lstat(path, &named) == -1)
        return PID_ID_UNKNOWN;
    if(!pid_metadata(&named, target->uid) ||
            held.st_dev != named.st_dev || held.st_ino != named.st_ino ||
            (!initial && (held.st_dev != target->pid_dev ||
                          held.st_ino != target->pid_ino)))
        return PID_ID_MISMATCH;

    result = pid_lock_owner(target->pid_file_fd, &owner);
    if(result != PID_ID_VERIFIED)
        return result;
    if(lseek(target->pid_file_fd, 0, SEEK_SET) == (off_t)-1)
        return PID_ID_UNKNOWN;
    pid = read_pid_value(target->pid_file_fd);
    if(pid <= 1 || pid == getpid())
        return PID_ID_INVALID;
    if(pid != owner || (!initial && pid != target->pid))
        return PID_ID_MISMATCH;
    result = pid_lock_owner(target->pid_file_fd, &again);
    if(result != PID_ID_VERIFIED)
        return result;
    if(again != owner)
        return PID_ID_MISMATCH;
    if(fstat(target->pid_file_fd, &held) == -1 || lstat(path, &named) == -1)
        return PID_ID_UNKNOWN;
    if(!pid_metadata(&held, target->uid) || !pid_metadata(&named, target->uid) ||
            held.st_dev != named.st_dev || held.st_ino != named.st_ino ||
            (!initial && (held.st_dev != target->pid_dev ||
                          held.st_ino != target->pid_ino)))
        return PID_ID_MISMATCH;
    if(initial)
    {
        target->pid = owner;
        target->pid_dev = held.st_dev;
        target->pid_ino = held.st_ino;
    }
    return PID_ID_VERIFIED;
}

static enum pid_identity_result
pid_proc_stat(struct pid_target *target, char *state, uint64_t *starttime)
{
    char buf[4096];
    size_t n = 0;
    enum pid_identity_result result;

    result = read_proc_record(target->proc_dir_fd, "stat", buf, sizeof(buf), &n);
    if(result != PID_ID_VERIFIED)
        return result;
    if(!parse_proc_stat(buf, n, target->pid, state, starttime))
        return PID_ID_INVALID;
    if(*state == 'Z' || *state == 'X' || *state == 'x')
        return PID_ID_GONE;
    return PID_ID_VERIFIED;
}

static enum pid_identity_result
pid_executable(int dir, struct stat *st)
{
    int fd, ok;

    /* Follow the kernel's exe magic link intentionally, not a path string. */
    fd = openat(dir, "exe", O_PATH|O_CLOEXEC);
    if(fd == -1)
        return PID_ID_UNKNOWN;
    ok = fstat(fd, st) == 0 && S_ISREG(st->st_mode);
    if(!pid_close_fd(&fd) || !ok)
        return PID_ID_UNKNOWN;
    return PID_ID_VERIFIED;
}

static enum pid_identity_result
pid_process_evidence(struct pid_target *target, int initial)
{
    char stat_state, status[65536];
    uint64_t starttime = 0, final_start = 0;
    size_t n = 0;
    struct stat exe;
    enum pid_identity_result result;

    result = pid_proc_stat(target, &stat_state, &starttime);
    if(result != PID_ID_VERIFIED)
        return result;
    if(!initial && starttime != target->starttime)
        return PID_ID_MISMATCH;

    result = read_proc_record(target->proc_dir_fd, "status", status,
            sizeof(status), &n);
    if(result != PID_ID_VERIFIED)
    {
        /* Confirm a concurrent exit on stat, not on an ambiguous missing
         * executable or status entry.
         */
        return pid_proc_stat(target, &stat_state, &final_start) == PID_ID_GONE ?
                PID_ID_GONE : PID_ID_UNKNOWN;
    }
    if(!parse_proc_status(status, n, target->pid, target->uid))
        return PID_ID_MISMATCH;
    if(pid_executable(target->proc_dir_fd, &exe) != PID_ID_VERIFIED)
        return pid_proc_stat(target, &stat_state, &final_start) == PID_ID_GONE ?
                PID_ID_GONE : PID_ID_UNKNOWN;
    if(exe.st_dev != target->exe_dev || exe.st_ino != target->exe_ino)
        return PID_ID_MISMATCH;
    result = pid_proc_stat(target, &stat_state, &final_start);
    if(result != PID_ID_VERIFIED)
        return result;
    if(final_start != starttime)
        return PID_ID_MISMATCH;
    if(initial)
        target->starttime = starttime;
    return PID_ID_VERIFIED;
}

static enum pid_identity_result
pid_open_proc(struct pid_target *target)
{
    int root = -1, self = -1, count;
    char name[PID_BUFLEN], status[65536];
    size_t n = 0;
    struct statfs fs;
    struct stat exe;
    enum pid_identity_result result = PID_ID_UNKNOWN;

    root = open("/proc", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root < 0)
        goto out;
    if(fstatfs(root, &fs) == -1 || fs.f_type != PROC_SUPER_MAGIC)
        goto out;
    self = openat(root, "self", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(self < 0)
        goto out;
    if(read_proc_record(self, "status", status, sizeof(status), &n) != PID_ID_VERIFIED ||
            !parse_proc_status(status, n, getpid(), target->uid) ||
            pid_executable(self, &exe) != PID_ID_VERIFIED)
        goto out;
    target->exe_dev = exe.st_dev;
    target->exe_ino = exe.st_ino;
    count = snprintf(name, sizeof(name), "%ld", (long)target->pid);
    if(count <= 0 || (size_t)count >= sizeof(name))
        goto out;
    target->proc_dir_fd = openat(root, name,
            O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(target->proc_dir_fd == -1)
        goto out;
    result = PID_ID_VERIFIED;
out:
    if(!pid_close_fd(&self))
        result = PID_ID_UNKNOWN;
    if(!pid_close_fd(&root))
        result = PID_ID_UNKNOWN;
    return result;
}

static enum pid_identity_result
pid_inspect(struct pid_target *target, const char *path)
{
    enum pid_identity_result result = pid_file_evidence(target, path, 1);

    if(result == PID_ID_VERIFIED)
        result = pid_open_proc(target);
    if(result == PID_ID_VERIFIED)
        result = pid_process_evidence(target, 1);
    return result;
}

static enum pid_identity_result
pid_revalidate(struct pid_target *target, const char *path)
{
    enum pid_identity_result result = pid_file_evidence(target, path, 0);

    if(result == PID_ID_VERIFIED)
        result = pid_process_evidence(target, 0);
    if(result == PID_ID_VERIFIED)
        result = pid_file_evidence(target, path, 0);
    if(result == PID_ID_VERIFIED)
        result = pid_process_evidence(target, 0);
    return result;
}

static int
query_pid_status(const fko_srv_options_t *opts)
{
    const char *path = opts->config[CONF_FWKNOP_PID_FILE];
    struct pid_target target = pid_target_init(-1);
    enum pid_identity_result result;
    int rechecking = 0;
    int open_errno = 0;

    /* Reject an unavailable PID file path.
    */
    if(path == NULL || *path == '\0')
    {
        fprintf(stderr, "Cannot establish fwknopd status: invalid PID file path.\n");
        return EXIT_FAILURE;
    }

    /* Observe the PID file without acquiring ownership.
    */
    target.pid_file_fd = open(path,
            O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);

    if(target.pid_file_fd == -1)
    {
        open_errno = errno;
        result = open_errno == ENOENT ?
                PID_ID_NOT_FOUND : PID_ID_UNKNOWN;
    }
    else
    {
        result = pid_inspect(&target, path);

        /* Revalidate the initially verified instance.
        */
        if(result == PID_ID_VERIFIED)
        {
            rechecking = 1;
            result = pid_revalidate(&target, path);
        }
    }

    /* Complete descriptor cleanup before reporting success.
    */
    if(!pid_target_close(&target))
    {
        fprintf(stderr,
                "Cannot establish fwknopd status: descriptor cleanup failed.\n");
        return EXIT_FAILURE;
    }

    if(result == PID_ID_VERIFIED)
    {
        fprintf(stdout,
                "Detected fwknopd is running (pid=%i).\n",
                target.pid);
        return EXIT_SUCCESS;
    }

    if(!rechecking &&
            (result == PID_ID_NOT_FOUND ||
             result == PID_ID_UNLOCKED))
    {
        fprintf(stdout, "No running fwknopd detected.\n");
    }
    else if(open_errno != 0)
    {
        fprintf(stderr,
                "Cannot establish fwknopd status: %s.\n",
                strerror(open_errno));
    }
    else if(rechecking)
    {
        fprintf(stderr,
                "Cannot revalidate fwknopd status: %s.\n",
                pid_identity_name(result));
    }
    else
    {
        fprintf(stderr,
                "Cannot establish fwknopd status: %s.\n",
                pid_identity_name(result));
    }

    return EXIT_FAILURE;
}

/* Never call this on a descriptor for which this process owns the lock.
 * Ownership of the failed contender's descriptor is transferred here.
 */
static int
inspect_contended_pid(int fd, const char *path)
{
    struct pid_target target = pid_target_init(fd);
    enum pid_identity_result result = pid_inspect(&target, path);

    if(result == PID_ID_VERIFIED)
        result = pid_revalidate(&target, path);
    if(!pid_target_close(&target))
        result = PID_ID_UNKNOWN;
    if(result == PID_ID_VERIFIED)
        return target.pid;
    fprintf(stderr, "PID file contention: %s.\n", pid_identity_name(result));
    return -1;
}

/* No second signal is issued, even when the deadline expires. */
static int
wait_pid_exit(struct pid_target *target)
{
    struct timespec start, now, delay;
    time_t elapsed;
    long ns;
    enum pid_identity_result result;

    if(clock_gettime(CLOCK_MONOTONIC, &start) == -1)
    {
        perror("SIGTERM sent; unable to obtain shutdown clock");
        return EXIT_FAILURE;
    }
    for(;;)
    {
        result = pid_process_evidence(target, 0);
        if(result == PID_ID_GONE)
        {
            fprintf(stdout, "Original fwknopd instance terminated (pid=%i)\n",
                    target->pid);
            return EXIT_SUCCESS;
        }
        if(result != PID_ID_VERIFIED)
        {
            fprintf(stderr, "SIGTERM sent; termination not confirmed: %s.\n",
                    pid_identity_name(result));
            return EXIT_FAILURE;
        }
        if(clock_gettime(CLOCK_MONOTONIC, &now) == -1)
        {
            perror("SIGTERM sent; unable to read shutdown clock");
            return EXIT_FAILURE;
        }
        elapsed = now.tv_sec - start.tv_sec;
        ns = now.tv_nsec - start.tv_nsec;
        if(ns < 0)
        {
            elapsed--;
            ns += 1000000000L;
        }
        if(elapsed >= 4)
        {
            fprintf(stderr, "SIGTERM sent; shutdown timed out, no SIGKILL sent.\n");
            return EXIT_FAILURE;
        }
        delay.tv_sec = 1;
        delay.tv_nsec = 0;
        if(elapsed == 3 && ns)
        {
            delay.tv_sec = 0;
            delay.tv_nsec = 1000000000L - ns;
        }
        if(nanosleep(&delay, NULL) == -1 && errno != EINTR)
        {
            perror("SIGTERM sent; shutdown wait failed");
            return EXIT_FAILURE;
        }
    }
}

/* Report the asynchronous request only after local identity cleanup.
 * A successful request is not an acknowledgement from the daemon.
 */
static int
report_reload_request(pid_t pid, int sent, int cleanup_ok)
{
    if(!cleanup_ok)
    {
        if(sent)
            fprintf(stderr, "Reload request sent; PID identity cleanup failed.\n");
        return EXIT_FAILURE;
    }
    if(!sent)
        return EXIT_FAILURE;

    fprintf(stdout, "Configuration reload requested for fwknopd (pid=%i).\n", pid);
    fprintf(stdout, "Reload completion is not confirmed.\n");
    return EXIT_SUCCESS;
}

static int
control_pid(fko_srv_options_t *opts, int sig)
{
    const char *path = opts->config[CONF_FWKNOP_PID_FILE];
    struct pid_target target = pid_target_init(-1);
    enum pid_identity_result result;
    int outcome = EXIT_FAILURE, sent = 0, saved, cleanup_ok;

    if(sig != SIGTERM && sig != SIGHUP)
        return EXIT_FAILURE;
    target.pid_file_fd = open(path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(target.pid_file_fd == -1)
        result = errno == ENOENT ? PID_ID_NOT_FOUND : PID_ID_UNKNOWN;
    else if(!validate_pid_fd(target.pid_file_fd))
        result = PID_ID_INVALID;
    else
        result = pid_inspect(&target, path);

    if(result == PID_ID_VERIFIED)
        result = pid_revalidate(&target, path);
    if(result != PID_ID_VERIFIED)
    {
        if(result == PID_ID_NOT_FOUND || result == PID_ID_UNLOCKED)
            fprintf(stderr, "No running fwknopd detected (%s).\n",
                    pid_identity_name(result));
        else
            fprintf(stderr, "Cannot verify fwknopd instance: %s.\n",
                    pid_identity_name(result));
        goto out;
    }
    /* Legacy Linux cannot atomically bind this numeric signal to the
     * verified process. Keep the final check adjacent to the call.
     */
    if(kill(target.pid, sig) == -1)
    {
        saved = errno;
        if(saved == ESRCH)
            fprintf(stderr, "Target disappeared before signal delivery.\n");
        else if(saved == EPERM)
            fprintf(stderr, "Permission denied sending signal to fwknopd.\n");
        else
        {
            errno = saved;
            perror("Unable to send signal to fwknopd");
        }
        goto out;
    }
    sent = 1;
    if(sig == SIGTERM)
        outcome = wait_pid_exit(&target);
out:
    cleanup_ok = pid_target_close(&target);
    if(sig == SIGHUP)
        return report_reload_request(target.pid, sent, cleanup_ok);
    if(!cleanup_ok)
    {
        if(sent)
            fprintf(stderr, "Signal sent; PID identity cleanup failed.\n");
        outcome = EXIT_FAILURE;
    }
    return outcome;
}
#else
/* Do not fall back to unverified signaling on unsupported systems. */
static int
inspect_contended_pid(int fd, const char *path)
{
    (void)path;
    close(fd);
    fprintf(stderr, "PID process identity verification unavailable.\n");
    return -1;
}

static int
control_pid(fko_srv_options_t *opts, int sig)
{
    (void)opts;
    (void)sig;
    fprintf(stderr, "PID process identity verification unavailable.\n");
    return EXIT_FAILURE;
}
static int
query_pid_status(const fko_srv_options_t *opts)
{
    (void)opts;
    fprintf(stderr, "Cannot establish fwknopd status: PID process identity verification unavailable.\n");
    return EXIT_FAILURE;
}
#endif


static int
write_pid_file(fko_srv_options_t *opts)
{
    pid_t   my_pid;
    int     op_fd, lck_res, record_len;
    ssize_t num_bytes;
    char    buf[PID_BUFLEN] = {0};

    /* Reset errno (just in case)
    */
    errno = 0;

    /* Open the PID file
    */
    op_fd = open(
        opts->config[CONF_FWKNOP_PID_FILE],
        O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,
        S_IRUSR|S_IWUSR
    );

    if(op_fd == -1)
    {
        if(opts->foreground)
            perror("Error trying to open PID file: ");
        else
            log_msg(LOG_ERR, "Error trying to open PID file: %s", strerror(errno));
        return -1;
    }

    if(!validate_pid_fd(op_fd))
    {
        close(op_fd);
        return -1;
    }

    /* Move an owned descriptor out of the standard stream range before
     * taking the lock. The helper consumes the original on failure.
    */
    op_fd = normalize_owned_fd(op_fd);
    if(op_fd < 0)
    {
        log_msg(LOG_ERR, "Unable to reserve PID descriptor: %s", strerror(errno));
        return -1;
    }

    /* Attempt to acquire a nonblocking PID file lock.
     * Preserve the original lock error across descriptor cleanup.
     */
    lck_res = lockf(op_fd, F_TLOCK, 0);
    if(lck_res == -1)
    {
        const int saved_errno = errno;

        if(saved_errno != EAGAIN && saved_errno != EACCES)
        {
            close(op_fd);
            errno = saved_errno;
            if(opts->foreground)
                perror("Unexpected error from lockf");
            else
                log_msg(LOG_ERR, "Unexpected error from lockf: %s", strerror(saved_errno));
            return -1;
        }

        /* Verify the lock owner and record using this same descriptor.
        */
        return inspect_contended_pid(op_fd, opts->config[CONF_FWKNOP_PID_FILE]);
    }

    /* Truncate the locked PID file, write and synchronize the current PID,
     * then retain the open descriptor to preserve the lock.
    */
    my_pid = getpid();
    if(my_pid <= 0 || my_pid > PID_MAX_VALUE)
    {
        log_msg(LOG_ERR, "Current PID out of range");
        close(op_fd);
        return -1;
    }

    record_len = snprintf(buf, sizeof(buf), "%ld\n", (long)my_pid);
    if(record_len <= 0 || (size_t)record_len >= sizeof(buf) ||
            record_len > PID_RECORD_MAX)
    {
        log_msg(LOG_ERR, "Unable to format PID record");
        close(op_fd);
        return -1;
    }

    log_msg(LOG_DEBUG, "[+] Writing my PID (%i) to the lock file: %s",
        my_pid, opts->config[CONF_FWKNOP_PID_FILE]);

    if(ftruncate(op_fd, 0))
    {
        close(op_fd);
        return -1;
    }
    num_bytes = write(op_fd, buf, (size_t)record_len);

    if(num_bytes < 0 || num_bytes != record_len || fsync(op_fd))
    {
        close(op_fd);
        return -1;
    }
    opts->lock_fd = op_fd;

    return 0;
}


#if HAVE_LIBFIU
static void
enable_fault_injections(fko_srv_options_t * const opts)
{
    if(opts->config[CONF_FAULT_INJECTION_TAG] != NULL)
    {
        if(opts->verbose)
            log_msg(LOG_INFO, "Enable fault injection tag: %s",
                    opts->config[CONF_FAULT_INJECTION_TAG]);
        if(fiu_init(0) != 0)
        {
            fprintf(stderr, "[*] Could not enable fault injection tag: %s\n",
                    opts->config[CONF_FAULT_INJECTION_TAG]);
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        if (fiu_enable(opts->config[CONF_FAULT_INJECTION_TAG], 1, NULL, 0) != 0)
        {
            fprintf(stderr, "[*] Could not enable fault injection tag: %s\n",
                    opts->config[CONF_FAULT_INJECTION_TAG]);
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
    }
    return;
}
#endif

/***EOF***/
