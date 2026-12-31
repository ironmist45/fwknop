/**
 * @file server/config_init.c
 * @brief Command-line and config file processing for fwknop server.
 *
 * Fwknop is developed primarily by the people listed in the file AUTHORS.
 *
 * Copyright (C) 2009-2015 fwknop developers and contributors.
 * For a full list of contributors, see the file CREDITS.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * See the COPYING file for the complete license text.
 * https://www.gnu.org/licenses/
 */

#include "fwknopd_common.h"
#include "fwknopd_errors.h"
#include "config_init.h"
#include "replay_cache.h"
#include "access.h"
#include "cmd_opts.h"
#include "utils.h"
#include "log_msg.h"
#include <limits.h>
#include <signal.h>

#if FIREWALL_FIREWALLD
  #include "fw_util_firewalld.h"
#elif FIREWALL_IPTABLES
  #include "fw_util_iptables.h"
#endif

/* Check to see if an integer variable has a value that is within a
 * specific range
*/
static int
range_check(fko_srv_options_t *opts, char *var, char *val, int low, int high)
{
    int     is_err, rv;

    rv = strtol_wrapper(val, low, high, NO_EXIT_UPON_ERR, &is_err);
    if(is_err != FKO_SUCCESS)
    {
        log_msg(LOG_ERR, "[*] var %s value '%s' not in the range %d-%d",
            var, val, low, high);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    return rv;
}

/* Take an index and a string value. malloc the space for the value
 * and assign it to the array at the specified index.
*/
static void
set_config_entry(fko_srv_options_t *opts, const int var_ndx, const char *value)
{
    size_t space_needed;

    /* Sanity check the index value.
    */
    if(var_ndx < 0 || var_ndx >= NUMBER_OF_CONFIG_ENTRIES)
    {
        log_msg(LOG_ERR, "[*] Index value of %i is not valid", var_ndx);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* If this particular entry was already set (i.e. not NULL), then
     * assume it needs to be freed first.
    */
    if(opts->config[var_ndx] != NULL)
        free(opts->config[var_ndx]);

    /* If we are setting it to NULL, do it and be done.
    */
    if(value == NULL)
    {
        opts->config[var_ndx] = NULL;
        return;
    }

    /* Otherwise, make the space we need and set it.
    */
    space_needed = strlen(value) + 1;

    opts->config[var_ndx] = calloc(1, space_needed);

    if(opts->config[var_ndx] == NULL)
    {
        log_msg(LOG_ERR, "[*] Fatal memory allocation error!");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    strlcpy(opts->config[var_ndx], value, space_needed);

    return;
}

/* Given a config parameter name, return its index or -1 if not found.
*/
static int
config_entry_index(const fko_srv_options_t *opts, const char *var)
{
    int i;

    for(i=0; i<NUMBER_OF_CONFIG_ENTRIES; i++)
        if(opts->config[i] != NULL && CONF_VAR_IS(var, config_map[i]))
            return(i);

    return(-1);
}

/* Free the config memory
*/
void
free_configs(fko_srv_options_t *opts)
{
    int i;

    free_acc_stanzas(opts);

    for(i=0; i<NUMBER_OF_CONFIG_ENTRIES; i++)
        if(opts->config[i] != NULL)
            free(opts->config[i]);
}

#if USE_LIBNETFILTER_QUEUE
/* Only modes that validate the full configuration or use its backend. */
static int
nfq_numeric_config_required(enum fwknopd_cli_mode mode)
{
    return mode == CLI_MODE_RUN || mode == CLI_MODE_DUMP_CONFIG ||
        mode == CLI_MODE_VALIDATE_CONFIG || mode == CLI_MODE_FW_LIST ||
        mode == CLI_MODE_FW_FLUSH;
}

/* The generic numeric converter handles representation and range; enforce
 * the unsigned decimal token contract locally for these two options. */
static int
nfq_decimal_value(const char *text, int low, int high, int *out)
{
    const unsigned char *p = (const unsigned char *)text;
    int err, value;

    if(text == NULL)
        return 0;
    while(isspace(*p))
        ++p;
    if(*p < '0' || *p > '9')
        return 0;
    while(*p >= '0' && *p <= '9')
        ++p;
    while(isspace(*p))
        ++p;
    if(*p != '\0')
        return 0;
    value = strtol_wrapper(text, low, high, NO_EXIT_UPON_ERR, &err);
    if(err != FKO_SUCCESS)
        return 0;
    *out = value;
    return 1;
}

static void
set_nfq_numeric_defaults(fko_srv_options_t *opts)
{
    if(opts->config[CONF_NFQ_QUEUE_NUMBER] == NULL)
        set_config_entry(opts, CONF_NFQ_QUEUE_NUMBER, DEF_NFQ_QUEUE_NUMBER);
    if(opts->config[CONF_NFQ_LOOP_SLEEP] == NULL)
        set_config_entry(opts, CONF_NFQ_LOOP_SLEEP, DEF_CONF_NFQ_LOOP_SLEEP);
}

/* Check both fields before publishing the derived configuration. The
 * canonical queue text also serves the existing firewall/reload consumers. */
static void
validate_nfq_numeric_options(fko_srv_options_t *opts)
{
    int queue, delay, len;
    char canonical[6]; /* UINT16_MAX plus the terminating NUL. */

    if(!nfq_numeric_config_required(opts->cli_mode))
        return;

    if(!nfq_decimal_value(opts->config[CONF_NFQ_QUEUE_NUMBER],
            0, RCHK_MAX_NFQ_QUEUE_NUMBER, &queue))
    {
        log_msg(LOG_ERR, "Invalid NFQ_QUEUE_NUMBER (expected decimal 0-%d)",
                RCHK_MAX_NFQ_QUEUE_NUMBER);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        return;
    }
    if(!nfq_decimal_value(opts->config[CONF_NFQ_LOOP_SLEEP],
            1, RCHK_MAX_NFQ_LOOP_SLEEP, &delay))
    {
        log_msg(LOG_ERR, "Invalid NFQ_LOOP_SLEEP (expected decimal 1-%d microseconds)",
                RCHK_MAX_NFQ_LOOP_SLEEP);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        return;
    }

    len = snprintf(canonical, sizeof(canonical), "%d", queue);
    if(len < 0 || (size_t)len >= sizeof(canonical))
    {
        log_msg(LOG_ERR, "Cannot normalize NFQ_QUEUE_NUMBER");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        return;
    }

    if(strcmp(opts->config[CONF_NFQ_QUEUE_NUMBER], canonical) != 0)
        set_config_entry(opts, CONF_NFQ_QUEUE_NUMBER, canonical);
    opts->nfq_queue_number = (uint16_t)queue;
    opts->nfq_loop_sleep_us = (uint32_t)delay;
}

/* Recognize a named directive with no value, including an attached
 * terminator. Keep the existing parser behavior for all other names. */
static int
nfq_numeric_name(const char *name)
{
    return CONF_VAR_IS(name, "NFQ_QUEUE_NUMBER") ||
        CONF_VAR_IS(name, "NFQ_LOOP_SLEEP") ||
        CONF_VAR_IS(name, "NFQ_QUEUE_NUMBER;") ||
        CONF_VAR_IS(name, "NFQ_LOOP_SLEEP;");
}
#endif

static void
validate_int_var_ranges(fko_srv_options_t *opts)
{
#if FIREWALL_IPFW
    int     is_err = FKO_SUCCESS;
#endif

    opts->pcap_loop_sleep = range_check(opts,
            "PCAP_LOOP_SLEEP", opts->config[CONF_PCAP_LOOP_SLEEP],
            1, RCHK_MAX_PCAP_LOOP_SLEEP);
    opts->pcap_dispatch_count = range_check(opts,
            "PCAP_DISPATCH_COUNT", opts->config[CONF_PCAP_DISPATCH_COUNT],
            1, RCHK_MAX_PCAP_DISPATCH_COUNT);
    opts->max_spa_packet_age = range_check(opts,
            "MAX_SPA_PACKET_AGE", opts->config[CONF_MAX_SPA_PACKET_AGE],
            1, RCHK_MAX_SPA_PACKET_AGE);
    opts->max_sniff_bytes = range_check(opts,
            "MAX_SNIFF_BYTES", opts->config[CONF_MAX_SNIFF_BYTES],
            1, RCHK_MAX_SNIFF_BYTES);
    opts->rules_chk_threshold = range_check(opts,
            "RULES_CHECK_THRESHOLD", opts->config[CONF_RULES_CHECK_THRESHOLD],
            0, RCHK_MAX_RULES_CHECK_THRESHOLD);
    opts->tcpserv_port = range_check(opts,
            "TCPSERV_PORT", opts->config[CONF_TCPSERV_PORT],
            1, RCHK_MAX_TCPSERV_PORT);
    opts->udpserv_port = range_check(opts,
            "UDPSERV_PORT", opts->config[CONF_UDPSERV_PORT],
            1, RCHK_MAX_UDPSERV_PORT);
    opts->udpserv_select_timeout = range_check(opts,
            "UDPSERV_SELECT_TIMEOUT", opts->config[CONF_UDPSERV_SELECT_TIMEOUT],
            1, RCHK_MAX_UDPSERV_SELECT_TIMEOUT);

#if USE_LIBNETFILTER_QUEUE
    validate_nfq_numeric_options(opts);
#endif

#if FIREWALL_IPFW
    range_check(opts, "IPFW_START_RULE_NUM", opts->config[CONF_IPFW_START_RULE_NUM],
        0, RCHK_MAX_IPFW_START_RULE_NUM);
    range_check(opts, "IPFW_MAX_RULES", opts->config[CONF_IPFW_MAX_RULES],
        1, RCHK_MAX_IPFW_MAX_RULES);
    range_check(opts, "IPFW_ACTIVE_SET_NUM", opts->config[CONF_IPFW_ACTIVE_SET_NUM],
        0, RCHK_MAX_IPFW_SET_NUM);
    range_check(opts, "IPFW_EXPIRE_SET_NUM", opts->config[CONF_IPFW_EXPIRE_SET_NUM],
        0, RCHK_MAX_IPFW_SET_NUM);
    range_check(opts, "IPFW_EXPIRE_PURGE_INTERVAL",
        opts->config[CONF_IPFW_EXPIRE_PURGE_INTERVAL],
        1, RCHK_MAX_IPFW_PURGE_INTERVAL);

    /* Make sure the active and expire sets are not identical whenever
     * they are non-zero
    */
    if((strtol_wrapper(opts->config[CONF_IPFW_ACTIVE_SET_NUM],
                    0, RCHK_MAX_IPFW_SET_NUM, NO_EXIT_UPON_ERR, &is_err) > 0
            && strtol_wrapper(opts->config[CONF_IPFW_EXPIRE_SET_NUM],
                0, RCHK_MAX_IPFW_SET_NUM, NO_EXIT_UPON_ERR, &is_err) > 0)
            && strtol_wrapper(opts->config[CONF_IPFW_ACTIVE_SET_NUM],
                0, RCHK_MAX_IPFW_SET_NUM, NO_EXIT_UPON_ERR, &is_err)
                == strtol_wrapper(opts->config[CONF_IPFW_EXPIRE_SET_NUM],
                    0, RCHK_MAX_IPFW_SET_NUM, NO_EXIT_UPON_ERR, &is_err))
    {
        log_msg(LOG_ERR,
                "[*] Cannot set identical ipfw active and expire sets.");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    if(is_err != FKO_SUCCESS)
    {
        log_msg(LOG_ERR, "[*] invalid integer conversion error.\n");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

#elif FIREWALL_PF
    range_check(opts, "PF_EXPIRE_INTERVAL", opts->config[CONF_PF_EXPIRE_INTERVAL],
        1, RCHK_MAX_PF_EXPIRE_INTERVAL);

#endif /* FIREWALL type */

    return;
}

/* Return the first output error. A file stream is owned by this operation,
 * whereas stdout remains borrowed. A failed close must never be retried.
 */
static int
key_output_error(void)
{
    return errno != 0 ? errno : EIO;
}

static int
write_generated_keys(FILE *stream, int owned, const char *key,
        const char *hmac, const char **failed_stage)
{
    int error = 0;

    *failed_stage = "write";
    errno = 0;
    if(fprintf(stream, "KEY_BASE64: %s\nHMAC_KEY_BASE64: %s\n", key, hmac) < 0)
        error = key_output_error();
    else if(ferror(stream))
        error = EIO;

    if(owned)
    {
        errno = 0;
        if(fclose(stream) != 0 && error == 0)
        {
            error = key_output_error();
            *failed_stage = "close";
        }
    }
    else if(error == 0)
    {
        errno = 0;
        if(fflush(stream) != 0)
        {
            error = key_output_error();
            *failed_stage = "flush";
        }
        else if(ferror(stream))
        {
            error = EIO;
            *failed_stage = "flush";
        }
    }

    return error;
}

/* This is used only by the terminal key-generation operation, which exits
 * without entering the daemon lifecycle. Keep SIGPIPE ignored until exit so
 * stdio failures can be reported through the operation's return status.
 */
static int
prepare_key_output(void)
{
    struct sigaction action = {0};

    action.sa_handler = SIG_IGN;
    errno = 0;
    if(sigemptyset(&action.sa_mask) < 0 || sigaction(SIGPIPE, &action, NULL) < 0)
        return key_output_error();
    return 0;
}

/* A status message is secondary to an already completed file write. */
static void
report_key_file_written(const char *path)
{
    int error = 0;

    errno = 0;
    if(fprintf(stdout, "[+] Wrote Rijndael and HMAC keys to: %s", path) < 0)
        error = key_output_error();
    else if(ferror(stdout))
        error = EIO;
    else
    {
        errno = 0;
        if(fflush(stdout) != 0)
            error = key_output_error();
        else if(ferror(stdout))
            error = EIO;
    }
    if(error != 0)
        log_msg(LOG_WARNING, "Key file written, but status output failed: %s",
                strerror(error));
}

/**
 * @brief Generate Rijndael + HMAC keys from /dev/urandom (base64 encoded).
 *
 * @param options FKO command line option structure
 */
static void
generate_keys(fko_srv_options_t *options)
{
    char key_base64[MAX_B64_KEY_LEN+1];
    char hmac_key_base64[MAX_B64_KEY_LEN+1];

    FILE  *key_gen_file_ptr = NULL;
    const char *failed_stage;
    int res;

    /* Set defaults and validate for --key-gen mode
    */
    if(options->key_len == 0)
        options->key_len = FKO_DEFAULT_KEY_LEN;

    if(options->hmac_key_len == 0)
        options->hmac_key_len = FKO_DEFAULT_HMAC_KEY_LEN;

    if(options->hmac_type == 0)
        options->hmac_type = FKO_DEFAULT_HMAC_MODE;

    /* Zero out the key buffers */
    memset(key_base64, 0x00, sizeof(key_base64));
    memset(hmac_key_base64, 0x00, sizeof(hmac_key_base64));

    /* Generate the key through libfko */
    res = fko_key_gen(key_base64, options->key_len,
            hmac_key_base64, options->hmac_key_len,
            options->hmac_type);

    if(res != FKO_SUCCESS)
    {
        log_msg(LOG_ERR, "%s: fko_key_gen: Error %i - %s",
            MY_NAME, res, fko_errstr(res));
        clean_exit(options, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    res = prepare_key_output();
    if(res != 0)
    {
        log_msg(LOG_ERR, "Unable to prepare key output: %s", strerror(res));
        clean_exit(options, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    if(options->key_gen_file[0] != '\0')
    {
        res = key_destination_open(options->key_gen_file, &key_gen_file_ptr);
        if(res != 0)
        {
            log_msg(LOG_ERR, "Unable to create key gen file: %s: %s",
                options->key_gen_file, strerror(res));
            clean_exit(options, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        res = write_generated_keys(key_gen_file_ptr, 1, key_base64,
                hmac_key_base64, &failed_stage);
        if(res != 0)
        {
            log_msg(LOG_ERR, "Unable to %s key gen file: %s: %s",
                    failed_stage, options->key_gen_file, strerror(res));
            clean_exit(options, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        report_key_file_written(options->key_gen_file);
    }
    else
    {
        res = write_generated_keys(stdout, 0, key_base64,
                hmac_key_base64, &failed_stage);
        if(res != 0)
        {
            log_msg(LOG_ERR, "Unable to %s generated keys to stdout: %s",
                    failed_stage, strerror(res));
            clean_exit(options, NO_FW_CLEANUP, EXIT_FAILURE);
        }
    }
    clean_exit(options, NO_FW_CLEANUP, EXIT_SUCCESS);
}

/* Parse the config file...
*/
static void
parse_config_file(fko_srv_options_t *opts, const char *filename)
{
    FILE           *cfile_ptr;
    char           *config_file;
    unsigned int    numLines = 0;
    unsigned int    i, good_ent;
    int             cndx, line_status;

    char            conf_line_buf[MAX_LINE_LEN] = {0};
    char            var[MAX_LINE_LEN]  = {0};
    char            val[MAX_LINE_LEN]  = {0};
    char            tmp1[MAX_LINE_LEN] = {0};
    char            tmp2[MAX_LINE_LEN] = {0};
    size_t          var_len;

    /* CONFIG_FILE can be reassigned while parsing; keep the diagnostic path
     * independent of the mutable options table. */
    config_file = calloc(1, strlen(filename) + 1);
    if(config_file == NULL)
    {
        log_msg(LOG_ERR, "[*] Fatal memory allocation error");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }
    memcpy(config_file, filename, strlen(filename) + 1);

    /* See the comment in the parse_access_file() function regarding security
     * here relative to a TOCTOU bug flagged by Coverity.
    */
    if ((cfile_ptr = fopen(config_file, "r")) == NULL)
    {
        log_msg(LOG_ERR, "[*] Could not open config file: %s",
            config_file);
        perror(NULL);
        free(config_file);

        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

#if HAVE_FILENO
    if(verify_file_perms_ownership(config_file, fileno(cfile_ptr)) != 1)
#else
    if(verify_file_perms_ownership(config_file, -1) != 1)
#endif
    {
        fclose(cfile_ptr);
        free(config_file);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    while ((line_status = read_complete_config_line(cfile_ptr, conf_line_buf,
                sizeof(conf_line_buf))) > 0)
    {
        numLines++;

        /* Get past comments and empty lines (note: we only look at the
         * first character.
        */
        if(IS_EMPTY_LINE(conf_line_buf[0]))
            continue;

        var[0] = '\0';
        if(sscanf(conf_line_buf, "%s %[^;\n\r]", var, val) != 2)
        {
#if USE_LIBNETFILTER_QUEUE
            if(nfq_numeric_config_required(opts->cli_mode) && nfq_numeric_name(var))
            {
                log_msg(LOG_ERR, "Missing value for %s in %s at line %u",
                        var, config_file, numLines);
                fclose(cfile_ptr);
                free(config_file);
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                return;
            }
#endif
            log_msg(LOG_ERR,
                "*Invalid config file entry in %s at line %i.\n - '%s'",
                config_file, numLines, conf_line_buf
            );
            continue;
        }
        /* Remove any trailing whitespace from the value
        */
        chop_whitespace(val);

        good_ent = 0;
        for(i=0; i<NUMBER_OF_CONFIG_ENTRIES; i++)
        {
            if(CONF_VAR_IS(config_map[i], var))
            {
                /* First check to see if we need to do a varable expansion
                 * on this value.  Note: this only supports one expansion and
                 * only if the value starts with the variable.
                */
                if(*val == '$')
                {
                    var_len = strspn(val + 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_");
                    if(var_len != 0)
                    {
                        memcpy(tmp1, val + 1, var_len);
                        tmp1[var_len] = '\0';
                        /* The whole suffix belongs to the value, not just its
                         * first whitespace-delimited token. */
                        memcpy(tmp2, val + 1 + var_len,
                                strlen(val + 1 + var_len) + 1);
                        if((cndx = config_entry_index(opts, tmp1)) >= 0)
                        {
                            if(!config_value_join(val, sizeof(val), opts->config[cndx], tmp2))
                            {
                                log_msg(LOG_ERR, "[*] Expanded configuration value exceeds capacity");
                                fclose(cfile_ptr);
                                free(config_file);
                                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                            }
                        }
                        else
                        {
                            /* We didn't map the embedded variable to a valid
                             * config parameter
                            */
                            log_msg(LOG_ERR,
                                "[*] Invalid embedded variable in: '%s'", val);
#if USE_LIBNETFILTER_QUEUE
                            if(nfq_numeric_config_required(opts->cli_mode) &&
                                    (i == CONF_NFQ_QUEUE_NUMBER || i == CONF_NFQ_LOOP_SLEEP))
                            {
                                fclose(cfile_ptr);
                                free(config_file);
                                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                                return;
                            }
#endif
                            break;
                        }
                    }
                }

                set_config_entry(opts, i, val);
                good_ent++;
                break;
            }
        }

        if(good_ent == 0)
            log_msg(LOG_ERR,
                "[*] Ignoring unknown configuration parameter: '%s' in %s",
                var, config_file
            );
    }

    fclose(cfile_ptr);
    free(config_file);
    if(line_status < 0)
    {
        log_msg(LOG_ERR, "[*] Incomplete or unreadable configuration line");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    return;
}

/* Build a default state path without truncating the directory or suffix. */
static int
build_state_path(char *dst, size_t capacity, const char *dir, const char *name)
{
    size_t len = strlen(dir), suffix = strlen(name), separator;
    if(len == 0 || len >= capacity)
        return 0;
    separator = dir[len-1] != '/';
    if(separator >= capacity - len || suffix >= capacity - len - separator)
        return 0;
    memcpy(dst, dir, len);
    if(separator)
        dst[len++] = '/';
    memcpy(dst + len, name, suffix + 1);
    return 1;
}

#if defined(__linux__) && USE_LIBPCAP
/* Called after the backend defaults and CLI flags have been resolved.
 * Do not interpret a live PCAP option for another operational profile.
 */
static int
normalize_live_pcap_direction(fko_srv_options_t *opts)
{
    const char *udp = opts->config[CONF_ENABLE_UDP_SERVER];
    const char *value = opts->config[CONF_ENABLE_PCAP_ANY_DIRECTION];

    if(opts->cli_mode != CLI_MODE_RUN || opts->afl_fuzzing ||
            opts->config[CONF_PCAP_FILE] != NULL ||
            opts->enable_nfq_capture || opts->enable_udp_server ||
            udp == NULL || strncasecmp(udp, "N", 1) != 0)
        return 1;

    /* The existing explicit CLI flag takes precedence over file settings. */
    if(opts->pcap_any_direction)
        return 1;

    if(value == NULL)
        value = DEF_ENABLE_PCAP_ANY_DIRECTION;

    if(strcasecmp(value, "N") == 0)
        opts->pcap_any_direction = 0;
    else if(strcasecmp(value, "Y") == 0)
        opts->pcap_any_direction = 1;
    else
        return 0;

    return 1;
}
#endif

/* Set defaults, and do sanity and bounds checks for the various options.
*/
static void
validate_options(fko_srv_options_t *opts)
{
    char tmp_path[MAX_PATH_LEN] = {0};

    /* If no conf dir is set in the config file, use the default.
    */
    if(opts->config[CONF_FWKNOP_CONF_DIR] == NULL)
        set_config_entry(opts, CONF_FWKNOP_CONF_DIR, DEF_CONF_DIR);

    /* If no access.conf path was specified on the command line or set in
     * the config file, use the default.
    */
    if(opts->config[CONF_ACCESS_FILE] == NULL)
        set_config_entry(opts, CONF_ACCESS_FILE, DEF_ACCESS_FILE);

    /* If the pid and digest cache files where not set in the config file or
     * via command-line, then grab the defaults. Start with RUN_DIR as the
     * files may depend on that.
    */
    if(opts->config[CONF_FWKNOP_RUN_DIR] == NULL)
        set_config_entry(opts, CONF_FWKNOP_RUN_DIR, DEF_RUN_DIR);

    if(opts->config[CONF_FWKNOP_PID_FILE] == NULL)
    {
        if(!build_state_path(tmp_path, sizeof(tmp_path),
                opts->config[CONF_FWKNOP_RUN_DIR], DEF_PID_FILENAME))
        {
            log_msg(LOG_ERR, "[*] Invalid or oversized default state path");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        set_config_entry(opts, CONF_FWKNOP_PID_FILE, tmp_path);
    }

#if USE_FILE_CACHE
    if(opts->config[CONF_DIGEST_FILE] == NULL)
#else
    if(opts->config[CONF_DIGEST_DB_FILE] == NULL)
#endif
    {
#if USE_FILE_CACHE
        if(!build_state_path(tmp_path, sizeof(tmp_path),
                opts->config[CONF_FWKNOP_RUN_DIR], DEF_DIGEST_CACHE_FILENAME))
        {
            log_msg(LOG_ERR, "[*] Invalid or oversized default state path");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        set_config_entry(opts, CONF_DIGEST_FILE, tmp_path);
#else
        if(!build_state_path(tmp_path, sizeof(tmp_path),
                opts->config[CONF_FWKNOP_RUN_DIR], DEF_DIGEST_CACHE_DB_FILENAME))
        {
            log_msg(LOG_ERR, "[*] Invalid or oversized default state path");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
        set_config_entry(opts, CONF_DIGEST_DB_FILE, tmp_path);
#endif
    }

    /* Set remaining require CONF_ vars if they are not already set.  */

    /* PCAP capture interface - note that if '-r <pcap file>' is specified
     * on the command line, then this will override the pcap interface setting.
    */
    if(opts->config[CONF_PCAP_INTF] == NULL)
        set_config_entry(opts, CONF_PCAP_INTF, DEF_INTERFACE);

    /* PCAP Promiscuous mode.
    */
    if(opts->config[CONF_ENABLE_PCAP_PROMISC] == NULL)
        set_config_entry(opts, CONF_ENABLE_PCAP_PROMISC,
            DEF_ENABLE_PCAP_PROMISC);

    /* The packet count argument to pcap_dispatch()
    */
    if(opts->config[CONF_PCAP_DISPATCH_COUNT] == NULL)
        set_config_entry(opts, CONF_PCAP_DISPATCH_COUNT,
            DEF_PCAP_DISPATCH_COUNT);

    /* Microseconds to sleep between pcap loop iterations
    */
    if(opts->config[CONF_PCAP_LOOP_SLEEP] == NULL)
        set_config_entry(opts, CONF_PCAP_LOOP_SLEEP,
            DEF_PCAP_LOOP_SLEEP);

    /* Control whether to exit if the interface where we're sniffing
     * goes down.
    */
    if(opts->config[CONF_EXIT_AT_INTF_DOWN] == NULL)
        set_config_entry(opts, CONF_EXIT_AT_INTF_DOWN,
            DEF_EXIT_AT_INTF_DOWN);

    /* PCAP Filter.
    */
    if(opts->config[CONF_PCAP_FILTER] == NULL)
        set_config_entry(opts, CONF_PCAP_FILTER, DEF_PCAP_FILTER);

    if(opts->cli_mode == CLI_MODE_RUN && opts->config[CONF_PCAP_FILE] &&
            !opts->config[CONF_PCAP_FILE][0])
    {
        log_msg(LOG_ERR, "PCAP_FILE must not be empty");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Enable SPA packet aging unless we're getting packet data
     * directly from a pcap file
    */
    if(opts->config[CONF_ENABLE_SPA_PACKET_AGING] == NULL)
    {
        if(opts->config[CONF_PCAP_FILE] == NULL)
        {
            set_config_entry(opts, CONF_ENABLE_SPA_PACKET_AGING,
                DEF_ENABLE_SPA_PACKET_AGING);
        }
        else
        {
            set_config_entry(opts, CONF_ENABLE_SPA_PACKET_AGING, "N");
        }
    }

    /* SPA packet age.
    */
    if(opts->config[CONF_MAX_SPA_PACKET_AGE] == NULL)
        set_config_entry(opts, CONF_MAX_SPA_PACKET_AGE,
            DEF_MAX_SPA_PACKET_AGE);

    /* Enable digest persistence.
    */
    if(opts->config[CONF_ENABLE_DIGEST_PERSISTENCE] == NULL)
        set_config_entry(opts, CONF_ENABLE_DIGEST_PERSISTENCE,
            DEF_ENABLE_DIGEST_PERSISTENCE);

    /* Set firewall rule "deep" collection interval - this allows
     * fwknopd to remove rules with proper _exp_<time> expiration
     * times even when added by a different program.
    */
    if(opts->config[CONF_RULES_CHECK_THRESHOLD] == NULL)
        set_config_entry(opts, CONF_RULES_CHECK_THRESHOLD,
            DEF_RULES_CHECK_THRESHOLD);

    /* Enable destination rule.
    */
    if(opts->config[CONF_ENABLE_DESTINATION_RULE] == NULL)
        set_config_entry(opts, CONF_ENABLE_DESTINATION_RULE,
            DEF_ENABLE_DESTINATION_RULE);

    /* Max sniff bytes.
    */
    if(opts->config[CONF_MAX_SNIFF_BYTES] == NULL)
        set_config_entry(opts, CONF_MAX_SNIFF_BYTES, DEF_MAX_SNIFF_BYTES);

#if FIREWALL_FIREWALLD
    /* Enable FIREWD forwarding.
    */
    if(opts->config[CONF_ENABLE_FIREWD_FORWARDING] == NULL)
        set_config_entry(opts, CONF_ENABLE_FIREWD_FORWARDING,
            DEF_ENABLE_FIREWD_FORWARDING);

    /* Enable FIREWD local NAT.
    */
    if(opts->config[CONF_ENABLE_FIREWD_LOCAL_NAT] == NULL)
        set_config_entry(opts, CONF_ENABLE_FIREWD_LOCAL_NAT,
            DEF_ENABLE_FIREWD_LOCAL_NAT);

    /* Enable FIREWD SNAT.
    */
    if(opts->config[CONF_ENABLE_FIREWD_SNAT] == NULL)
        set_config_entry(opts, CONF_ENABLE_FIREWD_SNAT,
            DEF_ENABLE_FIREWD_SNAT);

    /* Make sure we have a valid IP if SNAT is enabled
    */
    if(strncasecmp(opts->config[CONF_ENABLE_FIREWD_SNAT], "Y", 1) == 0)
    {
        /* Note that fw_config_init() will set use_masquerade if necessary
        */
        if(opts->config[CONF_SNAT_TRANSLATE_IP] != NULL)
        {
            if(! is_valid_ipv4_addr(opts->config[CONF_SNAT_TRANSLATE_IP], strlen(opts->config[CONF_SNAT_TRANSLATE_IP])))
            {
                log_msg(LOG_ERR,
                    "Invalid IPv4 addr for SNAT_TRANSLATE_IP"
                );
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
        }
    }

    /* Enable FIREWD OUTPUT.
    */
    if(opts->config[CONF_ENABLE_FIREWD_OUTPUT] == NULL)
        set_config_entry(opts, CONF_ENABLE_FIREWD_OUTPUT,
            DEF_ENABLE_FIREWD_OUTPUT);

    /* Flush FIREWD at init.
    */
    if(opts->config[CONF_FLUSH_FIREWD_AT_INIT] == NULL)
        set_config_entry(opts, CONF_FLUSH_FIREWD_AT_INIT, DEF_FLUSH_FIREWD_AT_INIT);

    /* Flush FIREWD at exit.
    */
    if(opts->config[CONF_FLUSH_FIREWD_AT_EXIT] == NULL)
        set_config_entry(opts, CONF_FLUSH_FIREWD_AT_EXIT, DEF_FLUSH_FIREWD_AT_EXIT);

    /* FIREWD input access.
    */
    if(opts->config[CONF_FIREWD_INPUT_ACCESS] == NULL)
        set_config_entry(opts, CONF_FIREWD_INPUT_ACCESS,
            DEF_FIREWD_INPUT_ACCESS);

    if(validate_firewd_chain_conf(opts->config[CONF_FIREWD_INPUT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid FIREWD_INPUT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* FIREWD output access.
    */
    if(opts->config[CONF_FIREWD_OUTPUT_ACCESS] == NULL)
        set_config_entry(opts, CONF_FIREWD_OUTPUT_ACCESS,
            DEF_FIREWD_OUTPUT_ACCESS);

    if(validate_firewd_chain_conf(opts->config[CONF_FIREWD_OUTPUT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid FIREWD_OUTPUT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* FIREWD forward access.
    */
    if(opts->config[CONF_FIREWD_FORWARD_ACCESS] == NULL)
        set_config_entry(opts, CONF_FIREWD_FORWARD_ACCESS,
            DEF_FIREWD_FORWARD_ACCESS);

    if(validate_firewd_chain_conf(opts->config[CONF_FIREWD_FORWARD_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid FIREWD_FORWARD_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* FIREWD dnat access.
    */
    if(opts->config[CONF_FIREWD_DNAT_ACCESS] == NULL)
        set_config_entry(opts, CONF_FIREWD_DNAT_ACCESS,
            DEF_FIREWD_DNAT_ACCESS);

    if(validate_firewd_chain_conf(opts->config[CONF_FIREWD_DNAT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid FIREWD_DNAT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* FIREWD snat access.
    */
    if(opts->config[CONF_FIREWD_SNAT_ACCESS] == NULL)
        set_config_entry(opts, CONF_FIREWD_SNAT_ACCESS,
            DEF_FIREWD_SNAT_ACCESS);

    if(validate_firewd_chain_conf(opts->config[CONF_FIREWD_SNAT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid FIREWD_SNAT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* FIREWD masquerade access.
    */
    if(opts->config[CONF_FIREWD_MASQUERADE_ACCESS] == NULL)
        set_config_entry(opts, CONF_FIREWD_MASQUERADE_ACCESS,
            DEF_FIREWD_MASQUERADE_ACCESS);

    if(validate_firewd_chain_conf(opts->config[CONF_FIREWD_MASQUERADE_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid FIREWD_MASQUERADE_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Check for the firewalld 'comment' match at init time
    */
    if(opts->config[CONF_ENABLE_FIREWD_COMMENT_CHECK] == NULL)
        set_config_entry(opts, CONF_ENABLE_FIREWD_COMMENT_CHECK,
            DEF_ENABLE_FIREWD_COMMENT_CHECK);

#elif FIREWALL_IPTABLES
    /* Enable IPT forwarding.
    */
    if(opts->config[CONF_ENABLE_IPT_FORWARDING] == NULL)
        set_config_entry(opts, CONF_ENABLE_IPT_FORWARDING,
            DEF_ENABLE_IPT_FORWARDING);

    /* Enable IPT local NAT.
    */
    if(opts->config[CONF_ENABLE_IPT_LOCAL_NAT] == NULL)
        set_config_entry(opts, CONF_ENABLE_IPT_LOCAL_NAT,
            DEF_ENABLE_IPT_LOCAL_NAT);

    /* Enable IPT SNAT.
    */
    if(opts->config[CONF_ENABLE_IPT_SNAT] == NULL)
        set_config_entry(opts, CONF_ENABLE_IPT_SNAT,
            DEF_ENABLE_IPT_SNAT);

    /* Make sure we have a valid IP if SNAT is enabled
    */
    if(strncasecmp(opts->config[CONF_ENABLE_IPT_SNAT], "Y", 1) == 0)
    {
        /* Note that fw_config_init() will set use_masquerade if necessary
        */
        if(opts->config[CONF_SNAT_TRANSLATE_IP] != NULL)
        {
            if(! is_valid_ipv4_addr(opts->config[CONF_SNAT_TRANSLATE_IP], strlen(opts->config[CONF_SNAT_TRANSLATE_IP])))
            {
                log_msg(LOG_ERR,
                    "Invalid IPv4 addr for SNAT_TRANSLATE_IP"
                );
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
            }
        }
    }

    /* Enable IPT OUTPUT.
    */
    if(opts->config[CONF_ENABLE_IPT_OUTPUT] == NULL)
        set_config_entry(opts, CONF_ENABLE_IPT_OUTPUT,
            DEF_ENABLE_IPT_OUTPUT);

    /* Flush IPT at init.
    */
    if(opts->config[CONF_FLUSH_IPT_AT_INIT] == NULL)
        set_config_entry(opts, CONF_FLUSH_IPT_AT_INIT, DEF_FLUSH_IPT_AT_INIT);

    /* Flush IPT at exit.
    */
    if(opts->config[CONF_FLUSH_IPT_AT_EXIT] == NULL)
        set_config_entry(opts, CONF_FLUSH_IPT_AT_EXIT, DEF_FLUSH_IPT_AT_EXIT);

    /* IPT input access.
    */
    if(opts->config[CONF_IPT_INPUT_ACCESS] == NULL)
        set_config_entry(opts, CONF_IPT_INPUT_ACCESS,
            DEF_IPT_INPUT_ACCESS);

    if(validate_ipt_chain_conf(opts->config[CONF_IPT_INPUT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid IPT_INPUT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* IPT output access.
    */
    if(opts->config[CONF_IPT_OUTPUT_ACCESS] == NULL)
        set_config_entry(opts, CONF_IPT_OUTPUT_ACCESS,
            DEF_IPT_OUTPUT_ACCESS);

    if(validate_ipt_chain_conf(opts->config[CONF_IPT_OUTPUT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid IPT_OUTPUT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* IPT forward access.
    */
    if(opts->config[CONF_IPT_FORWARD_ACCESS] == NULL)
        set_config_entry(opts, CONF_IPT_FORWARD_ACCESS,
            DEF_IPT_FORWARD_ACCESS);

    if(validate_ipt_chain_conf(opts->config[CONF_IPT_FORWARD_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid IPT_FORWARD_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* IPT dnat access.
    */
    if(opts->config[CONF_IPT_DNAT_ACCESS] == NULL)
        set_config_entry(opts, CONF_IPT_DNAT_ACCESS,
            DEF_IPT_DNAT_ACCESS);

    if(validate_ipt_chain_conf(opts->config[CONF_IPT_DNAT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid IPT_DNAT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* IPT snat access.
    */
    if(opts->config[CONF_IPT_SNAT_ACCESS] == NULL)
        set_config_entry(opts, CONF_IPT_SNAT_ACCESS,
            DEF_IPT_SNAT_ACCESS);

    if(validate_ipt_chain_conf(opts->config[CONF_IPT_SNAT_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid IPT_SNAT_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* IPT masquerade access.
    */
    if(opts->config[CONF_IPT_MASQUERADE_ACCESS] == NULL)
        set_config_entry(opts, CONF_IPT_MASQUERADE_ACCESS,
            DEF_IPT_MASQUERADE_ACCESS);

    if(validate_ipt_chain_conf(opts->config[CONF_IPT_MASQUERADE_ACCESS]) != 1)
    {
        log_msg(LOG_ERR,
            "Invalid IPT_MASQUERADE_ACCESS specification, see fwknopd.conf comments"
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Check for the iptables 'comment' match at init time
    */
    if(opts->config[CONF_ENABLE_IPT_COMMENT_CHECK] == NULL)
        set_config_entry(opts, CONF_ENABLE_IPT_COMMENT_CHECK,
            DEF_ENABLE_IPT_COMMENT_CHECK);

#elif FIREWALL_IPFW

    /* Flush ipfw rules at init.
    */
    if(opts->config[CONF_FLUSH_IPFW_AT_INIT] == NULL)
        set_config_entry(opts, CONF_FLUSH_IPFW_AT_INIT, DEF_FLUSH_IPFW_AT_INIT);

    /* Flush ipfw rules at exit.
    */
    if(opts->config[CONF_FLUSH_IPFW_AT_EXIT] == NULL)
        set_config_entry(opts, CONF_FLUSH_IPFW_AT_EXIT, DEF_FLUSH_IPFW_AT_EXIT);

    /* Set IPFW start rule number.
    */
    if(opts->config[CONF_IPFW_START_RULE_NUM] == NULL)
        set_config_entry(opts, CONF_IPFW_START_RULE_NUM,
            DEF_IPFW_START_RULE_NUM);

    /* Set IPFW max rules.
    */
    if(opts->config[CONF_IPFW_MAX_RULES] == NULL)
        set_config_entry(opts, CONF_IPFW_MAX_RULES,
            DEF_IPFW_MAX_RULES);

    /* Set IPFW active set number.
    */
    if(opts->config[CONF_IPFW_ACTIVE_SET_NUM] == NULL)
        set_config_entry(opts, CONF_IPFW_ACTIVE_SET_NUM,
            DEF_IPFW_ACTIVE_SET_NUM);

    /* Set IPFW expire set number.
    */
    if(opts->config[CONF_IPFW_EXPIRE_SET_NUM] == NULL)
        set_config_entry(opts, CONF_IPFW_EXPIRE_SET_NUM,
            DEF_IPFW_EXPIRE_SET_NUM);

    /* Set IPFW Dynamic rule expiry interval.
    */
    if(opts->config[CONF_IPFW_EXPIRE_PURGE_INTERVAL] == NULL)
        set_config_entry(opts, CONF_IPFW_EXPIRE_PURGE_INTERVAL,
            DEF_IPFW_EXPIRE_PURGE_INTERVAL);

    /* Set IPFW Dynamic rule expiry interval.
    */
    if(opts->config[CONF_IPFW_ADD_CHECK_STATE] == NULL)
        set_config_entry(opts, CONF_IPFW_ADD_CHECK_STATE,
            DEF_IPFW_ADD_CHECK_STATE);

#elif FIREWALL_PF
    /* Set PF anchor name
    */
    if(opts->config[CONF_PF_ANCHOR_NAME] == NULL)
        set_config_entry(opts, CONF_PF_ANCHOR_NAME,
            DEF_PF_ANCHOR_NAME);

    /* Set PF rule expiry interval.
    */
    if(opts->config[CONF_PF_EXPIRE_INTERVAL] == NULL)
        set_config_entry(opts, CONF_PF_EXPIRE_INTERVAL,
            DEF_PF_EXPIRE_INTERVAL);

#elif FIREWALL_IPF
    /* --DSS Place-holder */

#endif /* FIREWALL type */

    /* Disallow ENABLE_X_FORWARDED_FOR by default*/
    if(opts->config[CONF_ENABLE_X_FORWARDED_FOR] == NULL)
        set_config_entry(opts, CONF_ENABLE_X_FORWARDED_FOR, DEF_ENABLE_X_FORWARDED_FOR);

    /* Prepend firewall rules*/
    if(opts->config[CONF_ENABLE_RULE_PREPEND] == NULL)
        set_config_entry(opts, CONF_ENABLE_RULE_PREPEND, DEF_ENABLE_RULE_PREPEND);

    /* NAT DNS enabled*/
    if(opts->config[CONF_ENABLE_NAT_DNS] == NULL)
        set_config_entry(opts, CONF_ENABLE_NAT_DNS, DEF_ENABLE_NAT_DNS);

    /* GPG Home dir.
    */
    if(opts->config[CONF_GPG_HOME_DIR] == NULL)
        set_config_entry(opts, CONF_GPG_HOME_DIR, DEF_GPG_HOME_DIR);

    /* GPG executable
    */
    if(opts->config[CONF_GPG_EXE] == NULL)
        set_config_entry(opts, CONF_GPG_EXE, DEF_GPG_EXE);

    /* sudo executable
    */
    if(opts->config[CONF_SUDO_EXE] == NULL)
        set_config_entry(opts, CONF_SUDO_EXE, DEF_SUDO_EXE);

    /* Enable SPA over HTTP.
    */
    if(opts->config[CONF_ENABLE_SPA_OVER_HTTP] == NULL)
        set_config_entry(opts, CONF_ENABLE_SPA_OVER_HTTP,
            DEF_ENABLE_SPA_OVER_HTTP);

    /* When CONF_ENABLE_SPA_OVER_HTTP is enabled, control whether to require the
     * User-Agent string to begin with 'Fwknop'. The default is 'N', but setting
     * this to 'Y' in the fwknopd.conf file allows any User-Agent to be used.
     * Then, from the client, a custom User-Agent can be set with the
     * '--user-agent' command line option.
    */
    if(opts->config[CONF_ALLOW_ANY_USER_AGENT] == NULL)
        set_config_entry(opts, CONF_ALLOW_ANY_USER_AGENT,
            DEF_ALLOW_ANY_USER_AGENT);

    /* Enable TCP server.
    */
    if(opts->config[CONF_ENABLE_TCP_SERVER] == NULL)
        set_config_entry(opts, CONF_ENABLE_TCP_SERVER, DEF_ENABLE_TCP_SERVER);

    /* TCP Server port.
    */
    if(opts->config[CONF_TCPSERV_PORT] == NULL)
        set_config_entry(opts, CONF_TCPSERV_PORT, DEF_TCPSERV_PORT);

#if USE_LIBNETFILTER_QUEUE
    /* Enable NFQ Capture
    */
    if(opts->config[CONF_ENABLE_NFQ_CAPTURE] == NULL)
        set_config_entry(opts, CONF_ENABLE_NFQ_CAPTURE, DEF_ENABLE_NFQ_CAPTURE);

    if((strncasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE], "Y", 1) == 0) &&
            !opts->enable_nfq_capture)
    {
        opts->enable_nfq_capture = 1;
    }

    /* NFQ Interface
    */
    if(opts->config[CONF_NFQ_INTERFACE] == NULL)
        set_config_entry(opts, CONF_NFQ_INTERFACE, DEF_NFQ_INTERFACE);

    /* NFQ port.
    */
    if(opts->config[CONF_NFQ_PORT] == NULL)
        set_config_entry(opts, CONF_NFQ_PORT, DEF_NFQ_PORT);

    /* NFQ numeric defaults, before validation of the effective values. */
    set_nfq_numeric_defaults(opts);

    /* NFQ Chain
    */
    if(opts->config[CONF_NFQ_CHAIN] == NULL)
        set_config_entry(opts, CONF_NFQ_CHAIN, DEF_NFQ_CHAIN);

    /* NFQ Table
    */
    if(opts->config[CONF_NFQ_TABLE] == NULL)
        set_config_entry(opts, CONF_NFQ_TABLE, DEF_NFQ_TABLE);

#endif

    /* Enable UDP server.
    */
    if(opts->config[CONF_ENABLE_UDP_SERVER] == NULL)
    {
        if((strncasecmp(DEF_ENABLE_UDP_SERVER, "Y", 1) == 0) &&
                !opts->enable_udp_server)
        {
            log_msg(LOG_ERR, "pcap capture not compiled in, forcing UDP server mode");
            opts->enable_udp_server = 1;
        }
        set_config_entry(opts, CONF_ENABLE_UDP_SERVER, DEF_ENABLE_UDP_SERVER);
    }

    /* UDP Server port.
    */
    if(opts->config[CONF_UDPSERV_PORT] == NULL)
        set_config_entry(opts, CONF_UDPSERV_PORT, DEF_UDPSERV_PORT);

    /* UDP server select() timeout in microseconds
    */
    if(opts->config[CONF_UDPSERV_SELECT_TIMEOUT] == NULL)
        set_config_entry(opts, CONF_UDPSERV_SELECT_TIMEOUT,
            DEF_UDPSERV_SELECT_TIMEOUT);

    /* Syslog identity.
    */
    if(opts->config[CONF_SYSLOG_IDENTITY] == NULL)
        set_config_entry(opts, CONF_SYSLOG_IDENTITY, DEF_SYSLOG_IDENTITY);

    /* Syslog facility.
    */
    if(opts->config[CONF_SYSLOG_FACILITY] == NULL)
        set_config_entry(opts, CONF_SYSLOG_FACILITY, DEF_SYSLOG_FACILITY);


    /* Validate integer variable ranges
    */
    validate_int_var_ranges(opts);

#if defined(__linux__) && USE_LIBPCAP
    if(!normalize_live_pcap_direction(opts))
    {
        log_msg(LOG_ERR, "ENABLE_PCAP_ANY_DIRECTION must be Y or N for live PCAP");
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }
#endif

    /* PID control/query and configuration dump retain their historical
     * independence from the firewall executable requirement.
    */
    if(opts->cli_mode == CLI_MODE_DUMP_CONFIG ||
            opts->cli_mode == CLI_MODE_PID_STOP ||
            opts->cli_mode == CLI_MODE_PID_RESTART ||
            opts->cli_mode == CLI_MODE_PID_STATUS)
        return;

    if(opts->config[CONF_FIREWALL_EXE] == NULL)
    {
        log_msg(LOG_ERR,
            "[*] No firewall command executable is set. Please check FIREWALL_EXE in fwknopd.conf."
        );
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    return;
}

void
set_preconfig_entries(fko_srv_options_t *opts)
{
    /* First, set any default or otherwise static settings here.  Some may
     * end up being overwritten via config file or command-line.
    */

    /* Setup the firewall executable based on build-time info.
     * --DSS Note: We will want to either force external script mode, or
     *             error out if we do not have a firewall executable defined.
    */
#ifdef FIREWALL_EXE
    set_config_entry(opts, CONF_FIREWALL_EXE, FIREWALL_EXE);
#endif

}

/* Classify the complete command line before any operation is dispatched.
 * No configuration files, keys, PID files or backend resources are touched.
 * A configuration dump includes validation, so those two requests normalize
 * to one diagnostic operation. The two list flags select one list operation.
*/
static const char *
resolve_cli_mode(int argc, char **argv, enum fwknopd_cli_mode *selected)
{
    enum fwknopd_cli_mode mode = CLI_MODE_UNSET, next;
    const char *error = NULL;
    int arg, old_opterr = opterr;
    char key_destination[MAX_PATH_LEN] = {0};
    int key_modifier = 0, config_modifier = 0;
    int test_mode = 0, rotate = 0, afl = 0, conversions = 0;

    *selected = CLI_MODE_UNSET;
    opterr = 0;
    optind = 0;
    while((arg = getopt_long(argc, argv, GETOPTS_OPTION_STRING, cmd_opts, NULL)) != -1)
    {
        next = CLI_MODE_UNSET;
        switch(arg)
        {
            case '?': case ':':
                error = "Invalid command-line option or missing argument";
                goto done;
            case 'h': next = CLI_MODE_HELP; break;
            case 'V': next = CLI_MODE_VERSION; break;
            case KEY_GEN_FILE:
                if(key_destination_set(key_destination, sizeof(key_destination),
                            optarg) != 0)
                {
                    error = "Invalid, repeated or unsupported key output destination";
                    goto done;
                }
                next = CLI_MODE_KEY_GEN;
                break;
            case 'k': next = CLI_MODE_KEY_GEN; break;
            case KEY_LEN: case HMAC_KEY_LEN: case HMAC_DIGEST_TYPE:
                key_modifier = 1; break;
            case DUMP_SERVER_ERR_CODES: next = CLI_MODE_ERROR_CODES; break;
            case 'D': next = CLI_MODE_DUMP_CONFIG; break;
            case EXIT_AFTER_PARSE_CONFIG: next = CLI_MODE_VALIDATE_CONFIG; break;
            case EXIT_VALIDATE_DIGEST_CACHE: next = CLI_MODE_VALIDATE_CACHE; break;
            case 'K': next = CLI_MODE_PID_STOP; break;
            case 'R': next = CLI_MODE_PID_RESTART; break;
            case 'S': next = CLI_MODE_PID_STATUS; break;
            case FW_LIST: case FW_LIST_ALL: next = CLI_MODE_FW_LIST; break;
            case FW_FLUSH: next = CLI_MODE_FW_FLUSH; break;
            case MIGRATE_DIGEST_CACHE: next = CLI_MODE_CACHE_MIGRATE; conversions++; break;
            case EXPORT_V1_CACHE: next = CLI_MODE_CACHE_EXPORT; conversions++; break;
            case 't': test_mode = 1; config_modifier = 1; break;
            case ROTATE_DIGEST_CACHE: rotate = 1; config_modifier = 1; break;
            case 'A': case AFL_PKT_FILE: afl = 1; config_modifier = 1; break;
            default: config_modifier = 1; break;
        }
        if(next == CLI_MODE_UNSET || next == mode)
            continue;
        if(mode == CLI_MODE_UNSET)
            mode = next;
        else if((mode == CLI_MODE_DUMP_CONFIG && next == CLI_MODE_VALIDATE_CONFIG) ||
                (mode == CLI_MODE_VALIDATE_CONFIG && next == CLI_MODE_DUMP_CONFIG))
            mode = CLI_MODE_DUMP_CONFIG;
        else
        {
            error = "Conflicting command-line modes";
            goto done;
        }
    }
    if(optind != argc)
        error = "Unexpected positional command-line argument";
    else if(conversions > 1)
        error = "Specify exactly one digest conversion destination";
    else if(key_modifier && mode != CLI_MODE_KEY_GEN)
        error = "Key options require key generation mode";
    else if(config_modifier && (mode == CLI_MODE_HELP || mode == CLI_MODE_VERSION ||
                mode == CLI_MODE_KEY_GEN))
        error = "Configuration options are incompatible with this standalone mode";
    else if(mode == CLI_MODE_VALIDATE_CACHE && (rotate || afl))
        error = "Digest validation unavailable, busy or failed";
    else if(test_mode && rotate)
        error = "Digest rotation is incompatible with test mode";
    else if(afl && rotate)
        error = "Digest rotation is incompatible with AFL mode";
    else if((rotate || afl) && mode != CLI_MODE_UNSET)
        error = "Startup modifier requires daemon run mode";
    else if(test_mode && mode != CLI_MODE_UNSET &&
            mode != CLI_MODE_VALIDATE_CONFIG && mode != CLI_MODE_DUMP_CONFIG &&
            mode != CLI_MODE_VALIDATE_CACHE)
        error = "Test mode is incompatible with this operation";

done:
    opterr = old_opterr;
    optind = 0;
    if(!error)
        *selected = mode == CLI_MODE_UNSET ? CLI_MODE_RUN : mode;
    return error;
}

/* Initialize program configuration via config file and/or command-line
 * switches.
*/
void
config_init(fko_srv_options_t *opts, int argc, char **argv)
{
    int             cmd_arg, index, is_err;
    const char      *cli_error;

    char            override_file[MAX_LINE_LEN] = {0};
    char           *ndx, *cmrk;

#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
    /* main initializes opts on first entry. Preserve the owner on HUP. */
    struct replay_store *store = opts->digest_cache;
#endif
    memset(opts, 0x00, sizeof(fko_srv_options_t));
    /* Only retain_pid() restores the separately owned PID descriptor. */
    opts->lock_fd = -1;
#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
    opts->digest_cache = store;
#endif

    /* Set some preconfiguration options (i.e. build-time defaults)
    */
    set_preconfig_entries(opts);

    /* In case this is a re-config.
    */
    optind = 0;

    /* Enable access.conf parsing (in case this is a re-config)
    */
    enable_acc_stanzas_init();

    cli_error = resolve_cli_mode(argc, argv, &opts->cli_mode);
    if(cli_error)
    {
        log_msg(LOG_ERR, "%s", cli_error);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
    }

    /* Standalone operations run only after complete CLI classification. */
    if(opts->cli_mode == CLI_MODE_VERSION)
    {
        fprintf(stdout, "fwknopd server %s, compiled for firewall bin: %s\n",
                MY_VERSION, FIREWALL_EXE);
        clean_exit(opts, NO_FW_CLEANUP, EXIT_SUCCESS);
    }
    if(opts->cli_mode == CLI_MODE_HELP)
    {
        usage();
        clean_exit(opts, NO_FW_CLEANUP, EXIT_SUCCESS);
    }

    /* Preserve key parameter validation and generation without reading config. */
    if(opts->cli_mode == CLI_MODE_KEY_GEN)
    {
        while ((cmd_arg = getopt_long(argc, argv,
                GETOPTS_OPTION_STRING, cmd_opts, &index)) != -1) {
            switch(cmd_arg) {
                case 'k':
                    opts->key_gen = 1;
                    break;
                case KEY_GEN_FILE:
                    opts->key_gen = 1;
                    if(key_destination_set(opts->key_gen_file,
                                sizeof(opts->key_gen_file), optarg) != 0)
                    {
                        log_msg(LOG_ERR, "Invalid, repeated or unsupported key output destination");
                        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                    }
                    break;
                case KEY_LEN:  /* used in --key-gen mode only */
                    opts->key_len = strtol_wrapper(optarg, 1,
                            MAX_KEY_LEN, NO_EXIT_UPON_ERR, &is_err);
                    if(is_err != FKO_SUCCESS)
                    {
                        log_msg(LOG_ERR,
                                "Invalid key length '%s', must be in [%d-%d]",
                                optarg, 1, MAX_KEY_LEN);
                        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                    }
                    break;
                case HMAC_DIGEST_TYPE:  /* used in --key-gen mode only */
                    if((opts->hmac_type = hmac_digest_strtoint(optarg)) < 0)
                    {
                        log_msg(LOG_ERR,
                            "* Invalid hmac digest type: %s, use {md5,sha1,sha256,sha384,sha512}",
                            optarg);
                        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                    }
                    break;
                case HMAC_KEY_LEN:  /* used in --key-gen mode only */
                    opts->hmac_key_len = strtol_wrapper(optarg, 1,
                            MAX_KEY_LEN, NO_EXIT_UPON_ERR, &is_err);
                    if(is_err != FKO_SUCCESS)
                    {
                        log_msg(LOG_ERR,
                                "Invalid hmac key length '%s', must be in [%d-%d]",
                                optarg, 1, MAX_KEY_LEN);
                        clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                    }
                    break;
            }
        }
        generate_keys(opts); /* this function exits */
    }

    /* Reset the options index so we can run through them again.
    */
    optind = 0;

    /* Collect configuration paths after the selected mode is validated. */
    while ((cmd_arg = getopt_long(argc, argv,
            GETOPTS_OPTION_STRING, cmd_opts, &index)) != -1) {

        switch(cmd_arg) {
            /* Look for configuration file arg.
            */
            case 'c':
                set_config_entry(opts, CONF_CONFIG_FILE, optarg);
                break;
            case 'O':
                set_config_entry(opts, CONF_OVERRIDE_CONFIG, optarg);
                break;
        }
    }

    /* If no alternate configuration file was specified, we use the
     * default.
    */
    if(opts->config[CONF_CONFIG_FILE] == NULL)
        set_config_entry(opts, CONF_CONFIG_FILE, DEF_CONFIG_FILE);

    /* Parse configuration file to populate any params not already specified
     * via command-line options.
    */
    parse_config_file(opts, opts->config[CONF_CONFIG_FILE]);

    /* If there are override configuration entries, process them
     * here.
    */
    if(opts->config[CONF_OVERRIDE_CONFIG] != NULL)
    {
        /* Make a copy of the override_config string so we can munge it.
        */
        if(!config_value_copy(override_file, sizeof(override_file), opts->config[CONF_OVERRIDE_CONFIG]))
        {
            log_msg(LOG_ERR, "[*] Override configuration list exceeds capacity");
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }

        ndx  = override_file;
        cmrk = strchr(ndx, ',');

        if(cmrk == NULL)
        {
            /* Only one to process...
            */
            parse_config_file(opts, ndx);

        } else {
            /* Walk the string pulling the next config override
             * at the comma delimiters.
            */
            while(cmrk != NULL) {
                *cmrk = '\0';
                parse_config_file(opts, ndx);
                ndx = cmrk + 1;
                cmrk = strchr(ndx, ',');
            }

            /* Process the last entry
            */
            parse_config_file(opts, ndx);
        }
    }

    /* Set up the verbosity level according to the value found in the
     * config files */
    if (opts->config[CONF_VERBOSE] != NULL)
    {
        opts->verbose = strtol_wrapper(opts->config[CONF_VERBOSE], 0, -1,
                                       NO_EXIT_UPON_ERR, &is_err);
        if(is_err != FKO_SUCCESS)
        {
            log_msg(LOG_ERR, "[*] VERBOSE value '%s' not in the range (>0)",
                opts->config[CONF_VERBOSE]);
            clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
    }

    /* Reset the options index so we can run through them again.
    */
    optind = 0;

    /* Last, but not least, we process command-line options (some of which
     * may override configuration file options.
    */
    while ((cmd_arg = getopt_long(argc, argv,
            GETOPTS_OPTION_STRING, cmd_opts, &index)) != -1) {

        switch(cmd_arg) {
            case 'A':
#if AFL_FUZZING
                opts->afl_fuzzing = 1;
#else
                log_msg(LOG_ERR, "[*] fwknopd not compiled with AFL fuzzing support");
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
#endif
                break;
            case AFL_PKT_FILE:
#if AFL_FUZZING
                opts->afl_fuzzing = 1;
                set_config_entry(opts, CONF_AFL_PKT_FILE, optarg);
#else
                log_msg(LOG_ERR, "[*] fwknopd not compiled with AFL fuzzing support");
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
#endif
                break;
            case 'a':
                if (is_valid_file(optarg))
                    set_config_entry(opts, CONF_ACCESS_FILE, optarg);
                else
                {
                    log_msg(LOG_ERR,
                        "[*] Invalid access.conf file path '%s'", optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case ACCESS_FOLDER:
                chop_char(optarg, PATH_SEP);
                if (is_valid_dir(optarg))
                    set_config_entry(opts, CONF_ACCESS_FOLDER, optarg);
                else
                {
                    log_msg(LOG_ERR,
                        "[*] Invalid access folder directory '%s' could not lstat(), does not exist, or too large?",
                        optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case 'c':
                /* This was handled earlier */
                break;
            case 'C':
                opts->packet_ctr_limit = strtol_wrapper(optarg,
                        0, INT_MAX, NO_EXIT_UPON_ERR, &is_err);
                if(is_err != FKO_SUCCESS)
                {
                    log_msg(LOG_ERR,
                        "[*] invalid -C packet count limit '%s'",
                        optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case 'd':
#if USE_FILE_CACHE
                set_config_entry(opts, CONF_DIGEST_FILE, optarg);
#else
                set_config_entry(opts, CONF_DIGEST_DB_FILE, optarg);
#endif
                break;
            case 'D':
                opts->dump_config = 1;
                break;
            case DUMP_SERVER_ERR_CODES:
                break; /* Dispatched after the full option pass. */
            case EXIT_AFTER_PARSE_CONFIG:
                opts->exit_after_parse_config = 1;
                opts->foreground = 1;
                break;
            case EXIT_VALIDATE_DIGEST_CACHE:
                opts->exit_parse_digest_cache = 1;
                opts->foreground = 1;
                break;
            case 'f':
                opts->foreground = 1;
                break;
            case FAULT_INJECTION_TAG:
#if HAVE_LIBFIU
                set_config_entry(opts, CONF_FAULT_INJECTION_TAG, optarg);
#else
                log_msg(LOG_ERR, "[*] fwknopd not compiled with libfiu support");
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
#endif
                break;
            case FW_LIST:
                opts->fw_list = 1;
                break;
            case FW_LIST_ALL:
                opts->fw_list = 1;
                opts->fw_list_all = 1;
                break;
            case FW_FLUSH:
                opts->fw_flush = 1;
                break;
            case GPG_EXE_PATH:
                if (is_valid_exe(optarg))
                    set_config_entry(opts, CONF_GPG_EXE, optarg);
                else
                {
                    log_msg(LOG_ERR,
                        "[*] gpg path '%s' could not lstat()/not executable?",
                        optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case GPG_HOME_DIR:
                chop_char(optarg, PATH_SEP);
                if (is_valid_dir(optarg))
                    set_config_entry(opts, CONF_GPG_HOME_DIR, optarg);
                else
                {
                    log_msg(LOG_ERR,
                        "[*] gpg home directory '%s' could not lstat(), does not exist, or too large?",
                        optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case 'i':
                set_config_entry(opts, CONF_PCAP_INTF, optarg);
                break;
            case FIREWD_DISABLE_CHECK_SUPPORT:
                opts->firewd_disable_check_support = 1;
                break;
            case IPT_DISABLE_CHECK_SUPPORT:
                opts->ipt_disable_check_support = 1;
                break;
            case 'K':
                opts->kill = 1;
                break;
            case 'l':
                set_config_entry(opts, CONF_LOCALE, optarg);
                break;
#if USE_LIBNETFILTER_QUEUE
            case 'n':
                opts->enable_nfq_capture = 1;
                break;
#endif
            case 'O':
                /* This was handled earlier */
                break;
            case 'p':
                set_config_entry(opts, CONF_FWKNOP_PID_FILE, optarg);
                break;
            case 'P':
                set_config_entry(opts, CONF_PCAP_FILTER, optarg);
                break;
            case PCAP_FILE:
                if (is_valid_file(optarg))
                    set_config_entry(opts, CONF_PCAP_FILE, optarg);
                else
                {
                    log_msg(LOG_ERR,
                        "[*] Invalid pcap file path '%s'", optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case ENABLE_PCAP_ANY_DIRECTION:
                opts->pcap_any_direction = 1;
                break;
            case EXPORT_V1_CACHE:
                if(opts->migrate_digest || opts->export_v1 || !optarg || *optarg != '/')
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                opts->export_v1 = optarg;
                opts->foreground = 1;
                break;
            case MIGRATE_DIGEST_CACHE:
                if(opts->migrate_digest || opts->export_v1 || !optarg || *optarg != '/')
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                opts->migrate_digest = optarg;
                opts->foreground = 1;
                break;
            case ROTATE_DIGEST_CACHE:
                opts->rotate_digest_cache = 1;
                break;
            case 'R':
                opts->restart = 1;
                break;
            case 'r':
                set_config_entry(opts, CONF_FWKNOP_RUN_DIR, optarg);
                break;
            case 'S':
                opts->status = 1;
                break;
            case SUDO_EXE_PATH:
                if (is_valid_exe(optarg))
                    set_config_entry(opts, CONF_SUDO_EXE, optarg);
                else
                {
                    log_msg(LOG_ERR,
                        "[*] sudo path '%s' could not stat()/not executable?",
                        optarg);
                    clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
                }
                break;
            case 't':
                opts->test = 1;
                break;
            case 'U':
                opts->enable_udp_server = 1;
                break;
            /* Verbosity level */
            case 'v':
                opts->verbose++;
                break;
            case SYSLOG_ENABLE:
                opts->syslog_enable = 1;
                break;
            default:
                usage();
                clean_exit(opts, NO_FW_CLEANUP, EXIT_FAILURE);
        }
    }

    if(opts->cli_mode == CLI_MODE_ERROR_CODES)
    {
        dump_server_errors();
        clean_exit(opts, NO_FW_CLEANUP, EXIT_SUCCESS);
    }

    /* Validate the effective configuration for the selected operation. */
    validate_options(opts);
#if USE_FILE_CACHE && !defined(NO_DIGEST_CACHE)
    if(store)
    {
        const char *path = replay_store_path(opts);
        opts->rotate_digest_cache = 0;
        if(strcmp(path, opts->config[CONF_DIGEST_FILE]) ||
                strncasecmp(opts->config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y", 1))
        {
            log_msg(LOG_WARNING, "Ignoring digest path or disable request on reload");
            set_config_entry(opts, CONF_DIGEST_FILE, path);
            set_config_entry(opts, CONF_ENABLE_DIGEST_PERSISTENCE, "Y");
        }
    }
#endif

    return;
}

/* Dump the configuration
*/
void
dump_config(const fko_srv_options_t *opts)
{
    int i;

    fprintf(stdout, "Current fwknopd config settings:\n");

    for(i=0; i<NUMBER_OF_CONFIG_ENTRIES; i++)
        fprintf(stdout, "%3i. %-28s =  '%s'\n",
            i,
            config_map[i],
            (opts->config[i] == NULL) ? "<not set>" : opts->config[i]
        );

    fprintf(stdout, "\n");
    fflush(stdout);
}

/* Print usage message.
*/
void
usage(void)
{
    fprintf(stdout, "%s server version %s\n%s\nhttp://www.cipherdyne.org/fwknop/\n\n",
            MY_NAME, MY_VERSION, MY_DESC);
    fputs(
      "Usage: fwknopd [options]\n\n"
      "Select one primary operation; conflicting modes or invalid arguments\n"
      "are rejected. Configuration dump includes configuration validation.\n\n",
      stdout);

    fputs(
      "General:\n"
      "  -h, --help                          Show this help and exit.\n"
      "  -V, --version                       Print the version and exit.\n"
      "\n",
      stdout);

    fputs(
      "Configuration and paths:\n"
      "  -c, --config-file FILE              Use an alternate configuration file.\n"
      "  -a, --access-file FILE              Use an alternate access.conf file.\n"
      "      --access-folder DIR             Process all .conf files in this\n"
      "                                      directory.\n"
      "  -O, --override-config FILE          Override fwknopd.conf entries from FILE.\n"
      "  -r, --run-dir DIR                   Set the local runtime state directory.\n"
      "  -p, --pid-file FILE                 Use an alternate fwknopd.pid file.\n"
      "  -d, --digest-file FILE              Use an alternate digest.cache file.\n"
      "  -l, --locale LOCALE                 Use a locale other than the system\n"
      "                                      default.\n"
      "      --gpg-home-dir DIR              Set the GPG home directory (normally set\n"
      "                                      in access.conf).\n"
      "      --gpg-exe PATH                  Set the GPG executable (normally set in\n"
      "                                      access.conf).\n"
      "      --sudo-exe PATH                 Set the sudo executable (default:\n"
      "                                      /usr/bin/sudo).\n"
      "\n",
      stdout);

    fputs(
      "Daemon and service control:\n"
      "  -f, --foreground                    Run in the foreground instead of as a\n"
      "                                      background daemon.\n"
      "  -S, --status                        Report the status of the running fwknopd.\n"
      "  -R, --restart                       Request a configuration reload. Success\n"
      "                                      does not confirm reload completion.\n"
      "  -K, --kill                          Stop the running fwknopd.\n"
      "  -v, --verbose                       Enable verbose logging.\n"
      "      --syslog-enable                 Allow syslog messages in foreground mode.\n"
      "\n",
      stdout);

    fputs(
      "Packet capture:\n"
      "  -i, --interface IFACE               Select the interface for incoming SPA\n"
      "                                      packets.\n"
      "  -P, --pcap-filter FILTER            Override the PCAP_FILTER configuration\n"
      "                                      value.\n"
      "  -C, --packet-limit N                Exit after processing N candidate SPA\n"
      "                                      packets.\n"
      "      --pcap-file FILE                Read potential SPA packets from a pcap\n"
      "                                      file.\n"
      "      --pcap-any-direction            Also process packets originating from the\n"
      "                                      capture interface (e.g. forwarding).\n"
      "  -U, --udp-server                    Use UDP server mode.\n"
#if USE_LIBNETFILTER_QUEUE
      "  -n, --nfq-capture                   Use libnetfilter_queue for packet\n"
      "                                      capture.\n"
#endif
      "\n",
      stdout);

    fputs(
      "Configuration and cache diagnostics:\n"
      "  -D, --dump-config                   Validate and display the configuration.\n"
      "      --exit-parse-config             Parse configuration files and exit.\n"
      "      --exit-parse-digest-cache       Parse and validate the digest cache;\n"
      "                                      exit.\n"
      "\n",
      stdout);

    fputs(
      "Digest cache maintenance:\n"
      "      --migrate-digest-cache PATH     Export v1 to a new bound DC2 file and\n"
      "                                      exit.\n"
      "      --export-digest-cache-v1 PATH   Export complete DC2 history before\n"
      "                                      pruning.\n"
      "      --rotate-digest-cache           Rotate the digest cache at startup by\n"
      "                                      renaming it with the -old suffix.\n"
      "\n",
      stdout);

    fputs(
      "Key generation:\n"
      "      --key-gen                       Generate keys and exit.\n"
      "      --key-gen-file PATH             Generate keys to one regular file and\n"
      "                                      exit (Linux only; no links or special\n"
      "                                      files).\n"
      "      --key-len N                     Key length for key generation.\n"
      "      --hmac-key-len N                HMAC key length for key generation.\n"
      "      --hmac-digest-type TYPE         HMAC digest for key generation.\n"
      "\n",
      stdout);

    fputs(
      "Firewall operations:\n"
      "      --fw-list                       List firewall rules created by fwknop and\n"
      "                                      exit.\n"
      "      --fw-list-all                   List the complete firewall policy and\n"
      "                                      exit.\n"
      "      --fw-flush                      Flush firewall rules created by fwknop.\n"
      "      --no-firewd-check-support       Disable the 'firewall-cmd ... -C' support\n"
      "                                      check.\n"
      "      --no-ipt-check-support          Disable the 'iptables -C' support check.\n"
      "\n",
      stdout);

    fputs(
      "Testing and development:\n"
      "  -t, --test                          Process SPA packets without modifying\n"
      "                                      firewall rules.\n"
      "  -A, --afl-fuzzing                   Run in American Fuzzy Lop (AFL) fuzzing\n"
      "                                      mode; accept plaintext SPA packets via\n"
      "                                      stdin.\n"
      "      --dump-serv-err-codes           List server error codes (test suite\n"
      "                                      only).\n"
      "      --fault-injection-tag TAG       Enable a fault injection tag (test suite\n"
      "                                      only).\n"
      "\n",
      stdout);

    return;
}

/***EOF***/
