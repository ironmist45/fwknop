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
#include "access.h"
#include "config_init.h"
#include "log_msg.h"
#include "utils.h"
#include "fw_util.h"
#include "sig_handler.h"
#include "replay_cache.h"
#include <stdbool.h>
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
        const char * const path_name, const unsigned char use_basename);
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
static pid_t get_running_pid(const fko_srv_options_t *opts);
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

int
main(int argc, char **argv)
{
    fko_srv_options_t   opts = {0};
    int depth = 0;
#if FIREWALL_IPTABLES
    struct backend_reload backend = {0};
#endif
    int pid_owner = -1; /* Process lifetime, independent of config_init(). */

    while(1)
    {
        /* Initialize configuration and process command-line options.
        */
        config_init(&opts, argc, argv);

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
        if(opts.migrate_digest || opts.export_v1)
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
        if(opts.exit_parse_digest_cache)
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
        if(opts.kill == 1)
            clean_exit(&opts, NO_FW_CLEANUP, stop_fwknopd(&opts));

        /* Status of the currently running fwknopd process?
        */
        if(opts.status == 1)
            clean_exit(&opts, NO_FW_CLEANUP, status_fwknopd(&opts));

        /* Restart the currently running fwknopd process?
        */
        if(opts.restart == 1)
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

        /* Check the configured runtime directory, except in AFL fuzzing mode.
        */
        if(!opts.afl_fuzzing
                && ! check_dir_path((const char *)opts.config[CONF_FWKNOP_RUN_DIR], "Run", 0))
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

        if(opts.fw_list == 1 || opts.fw_list_all == 1)
        {
#if FIREWALL_IPTABLES
            int list_status = fw_dump_rules(&opts);
            clean_exit(&opts, NO_FW_CLEANUP, list_status ? EXIT_FAILURE : EXIT_SUCCESS);
#else
            fw_dump_rules(&opts);
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
#endif
        }

        if(opts.fw_flush == 1)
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
        if(opts.dump_config == 1)
        {
            dump_config(&opts);
            dump_access_list(&opts);
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
        }

        /* Exit after configuration parsing when requested.
        */
        if(opts.exit_after_parse_config)
        {
            log_msg(LOG_INFO, "Configs parsed, exiting.");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_SUCCESS);
        }

        /* Acquire the PID file lock on initial startup or retain the existing
         * lock across configuration reloads, except in AFL fuzzing mode.
        */
        pid_owner = retain_pid(&opts, pid_owner);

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
        if(!start_backend(&opts, &backend))
        {
            log_msg(LOG_ERR, "Firewall mode changed on reload, controlled restart required");
            clean_exit(&opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
#else
        initialize_firewall_or_exit(&opts);
#endif

#if USE_LIBNETFILTER_QUEUE
        /* If we are to acquire SPA data via a libnetfilter_queue, start it up here.
        */
        if(opts.enable_nfq_capture ||
                strncasecmp(opts.config[CONF_ENABLE_NFQ_CAPTURE], "Y", 1) == 0)
        {
            nfq_capture(&opts);
        }
        else
#endif
        /* If we are to acquire SPA data via a UDP socket, start it up here.
        */
        if(opts.enable_udp_server ||
                strncasecmp(opts.config[CONF_ENABLE_UDP_SERVER], "Y", 1) == 0)
        {
            if(run_udp_server(&opts) < 0)
            {
                log_msg(LOG_ERR, "Fatal run_udp_server() error");
                clean_exit(&opts, FW_CLEANUP, EXIT_FAILURE);
            }
            else
            {
                break;
            }
        }

        /* Start the optional TCP server before the conditional libpcap capture block.
        */
        if(strncasecmp(opts.config[CONF_ENABLE_TCP_SERVER], "Y", 1) == 0)
        {
            if(run_tcp_server(&opts) < 0)
            {
                log_msg(LOG_ERR, "Fatal run_tcp_server() error");
                clean_exit(&opts, FW_CLEANUP, EXIT_FAILURE);
            }
        }

#if USE_LIBPCAP
        /* Start packet capture through libpcap.
        */
        if(!opts.enable_udp_server
            && strncasecmp(opts.config[CONF_ENABLE_UDP_SERVER], "N", 1) == 0)
        {
            pcap_capture(&opts);
        }
        else
        {
            log_msg(LOG_ERR, "No available capture mode specified.  Aborting.");
            clean_exit(&opts, FW_CLEANUP, EXIT_FAILURE);
        }
#endif

        /* Exit the main loop when capture termination requires shutdown.
         * Otherwise, preserve the iptables backend where applicable and
         * release configuration data before reloading.
        */
        if(handle_signals(&opts) == 1)
            break;
#if FIREWALL_IPTABLES
        save_backend(&opts, &backend);
#endif
        free_configs(&opts);
    }

    log_msg(LOG_INFO, "Shutting Down fwknopd.");

    /* Kill the TCP server (if we have one running).
    */
    if(opts.tcp_server_pid > 0)
    {
        log_msg(LOG_INFO, "Killing the TCP server (pid=%i)",
            opts.tcp_server_pid);

        kill(opts.tcp_server_pid, SIGTERM);

        /* Send SIGKILL immediately after SIGTERM; neither signal result
         * is checked here.
        */
        kill(opts.tcp_server_pid, SIGKILL);
    }

    clean_exit(&opts, FW_CLEANUP, EXIT_SUCCESS);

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
    int      res = 0;
    pid_t    old_pid;

    old_pid = get_running_pid(opts);

    if(old_pid > 0)
    {
        res = kill(old_pid, SIGHUP);
        if(res == 0)
        {
            fprintf(stdout, "Sent restart signal to fwknopd (pid=%i)\n", old_pid);
            return EXIT_SUCCESS;
        }
        else
        {
            perror("Unable to send signal to fwknop: ");
            return EXIT_FAILURE;
        }
    }

    fprintf(stdout, "No running fwknopd detected.\n");
    return EXIT_FAILURE;
}

static int status_fwknopd(fko_srv_options_t * const opts)
{
    pid_t    old_pid;

    old_pid = write_pid_file(opts);

    if(old_pid > 0)
    {
        fprintf(stdout, "Detected fwknopd is running (pid=%i).\n", old_pid);
        return EXIT_SUCCESS;
    }

    fprintf(stdout, "No running fwknopd detected.\n");
    return EXIT_FAILURE;
}

static int handle_signals(fko_srv_options_t *opts)
{
    int      last_sig = 0, rv = 1;

    if(got_signal) {
        last_sig   = got_signal;
        got_signal = 0;

        if(got_sighup)
        {
            log_msg(LOG_WARNING, "Got SIGHUP. Re-reading configs.");
            if(opts->tcp_server_pid > 0)
                kill(opts->tcp_server_pid, SIGTERM);
            usleep(1000000);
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
    else    /* Capture ended without a signal or a reached packet limit. */
    {
        log_msg(LOG_WARNING,
            "Capture ended without signal. Exiting...");
    }
    return rv;
}

static int stop_fwknopd(fko_srv_options_t * const opts)
{
    int      res = 0, is_err = 0, sleep_num = 0;
    pid_t    old_pid;

    old_pid = get_running_pid(opts);

    if(old_pid > 0)
    {
        res    = kill(old_pid, SIGTERM);
        is_err = kill(old_pid, 0);

        if(res == 0 && is_err != 0)
        {
            fprintf(stdout, "Killed fwknopd (pid=%i)\n", old_pid);
            return EXIT_SUCCESS;
        }
        else
        {
            /* give a bit of time for process shutdown and check again
            */
            for (sleep_num = 0; sleep_num < 4; sleep_num++) {
                is_err = kill(old_pid, 0);
                if(is_err != 0)
                {
                    fprintf(stdout, "Killed fwknopd (pid=%i) via SIGTERM\n",
                            old_pid);
                    return EXIT_SUCCESS;
                }
                sleep(1);
            }

            /* Escalate to SIGKILL after the shutdown polling loop completes.
            */
            res    = kill(old_pid, SIGKILL);
            is_err = kill(old_pid, 0);
            if(res == 0 && is_err != 0)
            {
                fprintf(stdout,
                        "Killed fwknopd (pid=%i) via SIGKILL\n",
                        old_pid);
                return EXIT_SUCCESS;
            }
            else
            {
                sleep(1);
                is_err = kill(old_pid, 0);
                if(is_err != 0)
                {
                    fprintf(stdout,
                            "Killed fwknopd (pid=%i) via SIGKILL\n",
                            old_pid);
                    return EXIT_SUCCESS;
                }
                else
                {
                    perror("Unable to kill fwknop: ");
                    return EXIT_FAILURE;
                }
            }
        }
    }

    fprintf(stderr, "No running fwknopd detected.\n");
    return EXIT_FAILURE;
}

/* Check an absolute directory path or the directory portion of a file path.
 * Attempt to create missing directories. Return 1 on success or 0 on failure.
*/
static int
check_dir_path(const char * const filepath, const char * const fp_desc, const unsigned char use_basename)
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

/* Become a daemon: fork(), start a new session, chdir "/",
 * and close unneeded standard filehandles.
*/
static void
daemonize_process(fko_srv_options_t * const opts)
{
    pid_t pid, old_pid;

    /* Clear the process file creation mask.
    */
    umask(0);

    if ((pid = fork()) < 0)
    {
        perror("Unable to fork: ");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }
    else if (pid != 0) /* parent */
    {
        clean_exit(opts, NO_FW_CLEANUP, EXIT_SUCCESS);
    }

    /* Child process from here on out */

    /* Start a new session
    */
    setsid();

    /* Acquire the PID file lock and write the current PID.
     * Abort startup if the lock is held or acquisition fails.
    */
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
        fprintf(stderr,
                "[*] PID file lock unavailable.\n");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Chdir to the root of the filesystem
    */
    if ((chdir("/")) < 0) {
        perror("Could not chdir() to /: ");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Close the standard input, output and error descriptors.
    */
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);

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

static int
write_pid_file(fko_srv_options_t *opts)
{
    pid_t   old_pid, my_pid;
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
        O_WRONLY|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,
        S_IRUSR|S_IWUSR
    );

    if(op_fd == -1)
    {
        perror("Error trying to open PID file: ");
        return -1;
    }

    if(!validate_pid_fd(op_fd))
    {
        close(op_fd);
        return -1;
    }

    /* Attempt to acquire a nonblocking PID file lock.
     * Preserve the original lock error across descriptor cleanup.
    */
    lck_res = lockf(op_fd, F_TLOCK, 0);
    if(lck_res == -1)
    {
        const int saved_errno = errno;

        close(op_fd);

        /* Distinguish lock contention from other lock errors.
        */
        if(saved_errno != EAGAIN && saved_errno != EACCES)
        {
            errno = saved_errno;
            perror("Unexpected error from lockf");
            return -1;
        }

        /* Attempt to obtain the PID of the existing instance.
        */
        old_pid = get_running_pid(opts);
        if(old_pid > 0)
            return old_pid;

        /* The PID reader does not guarantee errno on failure.
        */
        fprintf(stderr,
            "PID file is locked, but no valid PID could be obtained.\n"
        );

        return -1;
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

/* Read and parse the PID stored in the configured PID file.
 * Return 0 if no valid PID can be obtained.
 * This function does not independently verify process liveness.
*/
static pid_t
get_running_pid(const fko_srv_options_t *opts)
{
    int op_fd;
    pid_t rpid;

    op_fd = open(opts->config[CONF_FWKNOP_PID_FILE],
        O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);

    if(op_fd == -1)
    {
        if((opts->foreground != 0) && (opts->verbose != 0))
            perror("Error trying to open PID file: ");
        return 0;
    }

    if(!validate_pid_fd(op_fd))
    {
        close(op_fd);
        return 0;
    }

    rpid = (pid_t)read_pid_value(op_fd);
    if(close(op_fd) == -1)
    {
        perror("Unable to close PID file");
        return 0;
    }

    return rpid;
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
