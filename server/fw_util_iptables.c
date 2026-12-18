/**
 * \file server/fw_util_iptables.c
 *
 * \brief Fwknop routines for managing iptables firewall rules.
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

#ifdef FIREWALL_IPTABLES

#include "fw_util.h"
#include "utils.h"
#include "log_msg.h"
#include "extcmd.h"
#include "access.h"
#include "fwk_clock.h"
#include <limits.h>
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdint.h>

#if HAVE_SYS_WAIT_H
#include <sys/wait.h>
#endif

static struct fw_config fwc;
static char   cmd_buf[CMD_BUFSIZE];
static char   err_buf[CMD_BUFSIZE];
static char   cmd_out[STANDARD_CMD_OUT_BUFSIZE];

/* Preserve the pre-initialization default for explicit command modes.
 * Reset on every initialization; publish only a verified capability. */
static int have_ipt_chk_support = 1;

static void
zero_cmd_buffers(void)
{
    memset(cmd_buf, 0x0, CMD_BUFSIZE);
    memset(err_buf, 0x0, CMD_BUFSIZE);
    memset(cmd_out, 0x0, STANDARD_CMD_OUT_BUFSIZE);
}

static int pid_status = 0;

/* M06: parse only the side-effect-free grammar emitted for our rules.
 * Unknown extensions, escaping, inversion, duplicates and incomplete output
 * are not evidence of absence. Never interpret listing text as a command. */
struct iptables_rule {
    char src[32], dst[32], proto[8], sport[8], dport[8];
    char target[CMD_BUFSIZE], comment[CMD_BUFSIZE];
    char nat[CMD_BUFSIZE], nat_kind[24];
    int transport, has_comment;
};

static int iptables_format(char *, size_t, const char *, ...)
    __attribute__((format(printf, 3, 4)));

static int
iptables_format(char *buf, size_t cap, const char *fmt, ...)
{
    int n;
    va_list ap;
    va_start(ap, fmt);
    n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n >= 0 && (size_t)n < cap;
}

/* A restricted tokenizer: quotes are accepted around a whole token only.
 * Backslash escapes and control characters are deliberately unsupported. */
static int
iptables_token(char **cursor, char **token)
{
    char *p = *cursor, *start;
    int quoted;
    while(*p == ' ' || *p == '\t') p++;
    if(*p == '\0') { *cursor = p; return 0; }
    quoted = (*p == '"');
    if(quoted) p++;
    start = p;
    while(*p && (quoted ? *p != '"' : (*p != ' ' && *p != '\t')))
    {
        if(*p == '\\' || *p == '"' || (unsigned char)*p < 32 ||
                (unsigned char)*p >= 127) return -1;
        p++;
    }
    if(quoted)
    {
        if(*p != '"' || (p[1] && p[1] != ' ' && p[1] != '\t')) return -1;
        *p++ = '\0';
    }
    else if(*p) *p++ = '\0';
    *cursor = p;
    *token = start;
    return 1;
}

static int
iptables_number(const char *s, unsigned int max, unsigned int *value)
{
    unsigned int n = 0, digit;
    if(!*s) return 0;
    for(; *s; s++)
    {
        if(*s < '0' || *s > '9') return 0;
        digit = (unsigned int)(*s - '0');
        if(digit > max || n > (max - digit) / 10) return 0;
        n = n * 10 + digit;
    }
    *value = n;
    return 1;
}

static int
iptables_address(char *out, size_t cap, const char *value)
{
    char ip[INET_ADDRSTRLEN], canonical[INET_ADDRSTRLEN];
    const char *slash = strchr(value, '/');
    size_t len = slash ? (size_t)(slash - value) : strlen(value);
    unsigned int prefix = 32;
    struct in_addr addr;
    uint32_t mask;
    if(len == 0 || len >= sizeof(ip) ||
            (slash && !iptables_number(slash + 1, 32, &prefix))) return 0;
    memcpy(ip, value, len); ip[len] = '\0';
    if(inet_pton(AF_INET, ip, &addr) != 1) return 0;
    mask = prefix == 0 ? 0 : UINT32_MAX << (32 - prefix);
    addr.s_addr = htonl(ntohl(addr.s_addr) & mask);
    return inet_ntop(AF_INET, &addr, canonical, sizeof(canonical)) != NULL &&
        iptables_format(out, cap, "%s/%u", canonical, prefix);
}

static int
iptables_name(const char *s)
{
    if(!*s) return 0;
    for(; *s; s++)
        if(!isalnum((unsigned char)*s) && *s != '_' && *s != '-') return 0;
    return 1;
}

static int
iptables_nat(char *out, size_t cap, const char *kind, char *value)
{
    char ip[32];
    char *colon;
    unsigned int port;
    if(strcmp(kind, "--to-ports") == 0)
        return iptables_number(value, 65535, &port) && iptables_format(out, cap, "%u", port);
    colon = strchr(value, ':');
    if(colon) *colon++ = '\0';
    if(strchr(value, '/') || !iptables_address(ip, sizeof(ip), value)) return 0;
    if(colon)
        return iptables_number(colon, 65535, &port) && iptables_format(out, cap, "%s:%u", ip, port);
    return iptables_format(out, cap, "%s", ip);
}

static int
iptables_parse_rule(char *text, const char *table, struct iptables_rule *r)
{
    char *key, *value;
    unsigned int n;
    unsigned int seen = 0, bit;
    int rc;
    memset(r, 0, sizeof(*r));
    strcpy(r->src, "0.0.0.0/0"); strcpy(r->dst, "0.0.0.0/0");
    strcpy(r->proto, "0");
    while((rc = iptables_token(&text, &key)) == 1)
    {
        if(iptables_token(&text, &value) != 1) return 0;
        bit = 0;
        if(strcmp(key, "-t") == 0 && table != NULL)
        {
            bit = 1U << 0;
            if(strcmp(value, table)) return 0;
        }
        else if(strcmp(key, "-s") == 0)
        {
            bit = 1U << 1;
            if(!iptables_address(r->src, sizeof(r->src), value)) return 0;
        }
        else if(strcmp(key, "-d") == 0)
        {
            bit = 1U << 2;
            if(!iptables_address(r->dst, sizeof(r->dst), value)) return 0;
        }
        else if(strcmp(key, "-p") == 0)
        {
            bit = 1U << 3;
            if(!strcmp(value, "tcp")) n = 6;
            else if(!strcmp(value, "udp")) n = 17;
            else if(!strcmp(value, "icmp")) n = 1;
            else if(!strcmp(value, "all")) n = 0;
            else if(!iptables_number(value, 255, &n)) return 0;
            if(!iptables_format(r->proto, sizeof(r->proto), "%u", n)) return 0;
        }
        else if(strcmp(key, "-m") == 0)
        {
            if(!strcmp(value, "tcp") || !strcmp(value, "udp"))
            {
                bit = 1U << 4;
                r->transport = !strcmp(value, "tcp") ? 6 : 17;
            }
            else if(!strcmp(value, "comment"))
            { bit = 1U << 5; r->has_comment = 1; }
            else return 0;
        }
        else if(!strcmp(key, "--sport") || !strcmp(key, "--dport"))
        {
            int source = !strcmp(key, "--sport");
            bit = 1U << (source ? 6 : 7);
            if(!iptables_number(value, 65535, &n) ||
                    !iptables_format(source ? r->sport : r->dport, sizeof(r->sport), "%u", n)) return 0;
        }
        else if(!strcmp(key, "--comment"))
        {
            bit = 1U << 8;
            if(!iptables_format(r->comment, sizeof(r->comment), "%s", value)) return 0;
        }
        else if(!strcmp(key, "-j"))
        {
            bit = 1U << 9;
            if(!iptables_name(value) || !iptables_format(r->target, sizeof(r->target), "%s", value)) return 0;
        }
        else if(!strcmp(key, "--to-source") || !strcmp(key, "--to-destination") || !strcmp(key, "--to-ports"))
        {
            bit = 1U << 10;
            if(!iptables_format(r->nat_kind, sizeof(r->nat_kind), "%s", key) ||
                    !iptables_nat(r->nat, sizeof(r->nat), key, value)) return 0;
        }
        else return 0;
        if(seen & bit) return 0;
        seen |= bit;
    }
    if(rc < 0 || !r->target[0] || (table != NULL && !(seen & 1U)) ||
            r->has_comment != !!(seen & (1U << 8))) return 0;
    if(r->sport[0] || r->dport[0])
    {
        n = !strcmp(r->proto, "6") ? 6 : (!strcmp(r->proto, "17") ? 17 : 0);
        if(n == 0 || (r->transport && (unsigned int)r->transport != n) ||
                (table == NULL && !r->transport)) return 0;
        r->transport = (int)n;
    }
    if(r->transport && ((r->transport == 6 && strcmp(r->proto, "6")) ||
                (r->transport == 17 && strcmp(r->proto, "17")))) return 0;
    if((!strcmp(r->target, "SNAT") || !strcmp(r->target, "DNAT")) && !r->nat_kind[0]) return 0;
    if(r->nat_kind[0] &&
            ((!strcmp(r->nat_kind, "--to-source") && strcmp(r->target, "SNAT")) ||
             (!strcmp(r->nat_kind, "--to-destination") && strcmp(r->target, "DNAT")) ||
             (!strcmp(r->nat_kind, "--to-ports") && strcmp(r->target, "MASQUERADE")))) return 0;
    return 1;
}

static int
iptables_same_rule(const struct iptables_rule *a, const struct iptables_rule *b)
{
    return !strcmp(a->src,b->src) && !strcmp(a->dst,b->dst) &&
        !strcmp(a->proto,b->proto) && !strcmp(a->sport,b->sport) &&
        !strcmp(a->dport,b->dport) && !strcmp(a->target,b->target) &&
        !strcmp(a->comment,b->comment) && !strcmp(a->nat,b->nat) &&
        !strcmp(a->nat_kind,b->nat_kind) && a->transport == b->transport &&
        a->has_comment == b->has_comment;
}

/* A successful -S <chain> must contain one matching declaration, then
 * complete records for that chain. Merged stderr is parsed too; unexpected
 * text makes the result unknown. A known exact match is not inferred from
 * a prefix. A full listing that contains unknown records is conservative. */
static int
iptables_listing(char *listing, const char *chain, const struct iptables_rule *expected,
        int user_only, int *count)
{
    char *line = listing, *end, *op, *name, *policy, *extra;
    struct iptables_rule actual;
    int found = 0, header = 0, unknown = 0;
    *count = 0;
    while(*line)
    {
        end = strchr(line, '\n');
        if(!end) return -1;
        *end = '\0';
        if(iptables_token(&line, &op) != 1 || iptables_token(&line, &name) != 1 || strcmp(name, chain)) return -1;
        if(!header)
        {
            if(!strcmp(op, "-N")) { if(iptables_token(&line, &extra) != 0) return -1; }
            else if(!user_only && !strcmp(op, "-P"))
            {
                if(iptables_token(&line, &policy) != 1 ||
                        (strcmp(policy,"ACCEPT") && strcmp(policy,"DROP")) ||
                        iptables_token(&line, &extra) != 0) return -1;
            }
            else return -1;
            header = 1;
        }
        else
        {
            if(strcmp(op, "-A")) return -1;
            ++*count;
            if(expected == NULL)
            {
                /* Identity-only validation for explicitly configured pre-init
                 * flush: check record framing, not rule equivalence. */
                if(iptables_token(&line, &extra) != 1) return -1;
            }
            else if(!iptables_parse_rule(line, NULL, &actual)) unknown = 1;
            else if(iptables_same_rule(&actual, expected)) found = 1;
        }
        line = end + 1;
    }
    if(!header || unknown) return -1;
    return found;
}

static int
iptables_list_search(const fko_srv_options_t *opts, const char *table,
        const char *chain, const char *rule, int user_only, int *count)
{
    struct iptables_rule expected;
    char copy[CMD_BUFSIZE];
    int res;
    if(rule && (!iptables_format(copy, sizeof(copy), "%s", rule) ||
                !iptables_parse_rule(copy, table, &expected))) goto unknown;
    zero_cmd_buffers();
    if(!iptables_format(cmd_buf, CMD_BUFSIZE-1, "%s -t %s -S %s",
                opts->fw_config->fw_command, table, chain)) goto unknown;
    res = run_extcmd(cmd_buf, cmd_out, sizeof(cmd_out), WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(!EXTCMD_NOERROR(res,pid_status)) goto unknown;
    res = iptables_listing(cmd_out, chain, rule ? &expected : NULL, user_only, count);
    if(res >= 0) return res;
unknown:
    log_msg(LOG_ERR, "iptables rule search unconfirmed in %s/%s", table, chain);
    return EXTCMD_SEARCH_ERROR;
}

/* Legacy iptables diagnostic classification. Exact output and exit status
 * are necessary; the missing-rule diagnostic alone can also mean a missing
 * chain. Recheck chain existence before treating it as absence. This is not
 * an atomic check/add transaction. */
static int
ipt_expected_failure(int result, int status, const char *output,
        const char *expected)
{
    return result == EXTCMD_EXECUTION_ERROR && status >= 0 &&
        WIFEXITED(status) && WEXITSTATUS(status) == 1 &&
        strcmp(output, expected) == 0;
}

/* The listing's contents are not consumed here. A capacity-only truncation
 * does not invalidate a successful chain-existence query. All other errors
 * remain unknown. */
static int
ipt_chain_status(const fko_srv_options_t * const opts,
        const char * const table, const char * const chain)
{
    int n, res;
    zero_cmd_buffers();
    n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_CHAIN_EXISTS_ARGS,
            opts->fw_config->fw_command, table, chain);
    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
        return EXTCMD_SEARCH_ERROR;
    res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE,
            WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(pid_status == 0 && (res == EXTCMD_SUCCESS_ALL_OUTPUT ||
            res == EXTCMD_SUCCESS_PARTIAL_STDOUT))
        return 1;
    if(ipt_expected_failure(res, pid_status, err_buf,
            "iptables: No chain/target/match by that name.\n"))
        return 0;
    return EXTCMD_SEARCH_ERROR;
}

static int
rule_exists_chk_support(const fko_srv_options_t * const opts,
        const char * const table, const char * const chain,
        const char * const rule)
{
    int n, res;
    zero_cmd_buffers();
    n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_CHK_RULE_ARGS,
            opts->fw_config->fw_command, chain, rule);
    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
        return EXTCMD_SEARCH_ERROR;
    res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE,
            WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(EXTCMD_IS_SUCCESS(res) && pid_status == 0 && err_buf[0] == '\0')
        return 1;
    if(ipt_expected_failure(res, pid_status, err_buf,
            "iptables: Bad rule (does a matching rule exist in that chain?).\n") &&
            ipt_chain_status(opts, table, chain) == 1)
        return 0;
    log_msg(LOG_ERR, "Rule check outcome is not confirmed");
    return EXTCMD_SEARCH_ERROR;
}

static int
rule_exists(const fko_srv_options_t * const opts,
        const struct fw_chain * const fwc,
        const char * const rule,
        const unsigned int proto,
        const char * const srcip,
        const char * const dstip,
        const unsigned int port,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int exp_ts)
{
    int rule_exists = 0, count;
    /* The complete generated rule is authoritative, including SNAT fields. */
    (void)proto; (void)srcip; (void)dstip; (void)port;
    (void)nat_ip; (void)nat_port; (void)exp_ts;

    if(have_ipt_chk_support == 1)
        rule_exists = rule_exists_chk_support(opts, fwc->table, fwc->to_chain, rule);
    else
    {
#if CODE_COVERAGE
        /* Preserve the historical coverage-only external write exercise. */
        if(run_extcmd_write("/bin/grep -v test", "/bin/echo test", &pid_status, opts) == 0)
            log_msg(LOG_WARNING, "[ignore] Code coverage: Executed command");
#endif
        rule_exists = iptables_list_search(opts, fwc->table, fwc->to_chain, rule, 1, &count);
    }

    if(rule_exists < 0)
        return rule_exists;
    if(rule_exists == 1)
        log_msg(LOG_DEBUG, "rule_exists() Rule : '%s' in %s already exists",
                rule, fwc->to_chain);
    else
        log_msg(LOG_DEBUG, "rule_exists() Rule : '%s' in %s does not exist",
                rule, fwc->to_chain);

    return(rule_exists);
}

enum iptables_capability { IPTABLES_CAP_UNKNOWN, IPTABLES_CAP_SUPPORTED, IPTABLES_CAP_UNSUPPORTED, IPTABLES_CAP_FAILED };

static int
iptables_quiet_command(const fko_srv_options_t *opts, const char *command, int failure_level)
{
    int res;
    memset(err_buf, 0, sizeof(err_buf));
    res = run_extcmd(command, err_buf, sizeof(err_buf), WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(EXTCMD_NOERROR(res, pid_status) && !err_buf[0]) return 1;
    log_msg(failure_level, "iptables command outcome unconfirmed: %s (result=%d status=%d): %s",
            command, res, pid_status, err_buf);
    return 0;
}

static enum iptables_capability
iptables_probe(const fko_srv_options_t *opts, int comment)
{
    unsigned char random[8];
    FILE *fp;
    char chain[24], rule[CMD_BUFSIZE];
    char create[CMD_BUFSIZE], add[CMD_BUFSIZE], check[CMD_BUFSIZE];
    char del[CMD_BUFSIZE], remove[CMD_BUFSIZE], list[CMD_BUFSIZE], absent[CMD_BUFSIZE];
    const char *spec = comment ? "-m comment --comment __TMPCOMMENT__ -j RETURN" : "-j RETURN";
    const char *fw = opts->fw_config->fw_command;
    struct iptables_rule expected;
    char copy[CMD_BUFSIZE];
    int count, result, verified = 0, rc;
    fp = fopen("/dev/urandom", "rb");
    if(!fp)
    {
        log_msg(LOG_ERR, "iptables capability probe: random source unavailable");
        return IPTABLES_CAP_FAILED;
    }
    count = (fread(random, 1, sizeof(random), fp) == sizeof(random));
    if(fclose(fp) != 0 || !count)
    {
        log_msg(LOG_ERR, "iptables capability probe: random source read/close failed");
        return IPTABLES_CAP_FAILED;
    }
    if(!iptables_format(chain,sizeof(chain),"FKP_%02x%02x%02x%02x%02x%02x%02x%02x",
                (unsigned int)random[0],(unsigned int)random[1],(unsigned int)random[2],(unsigned int)random[3],
                (unsigned int)random[4],(unsigned int)random[5],(unsigned int)random[6],(unsigned int)random[7]) ||
       !iptables_format(rule,sizeof(rule),"-t filter %s",spec) ||
       !iptables_format(copy,sizeof(copy),"%s",rule) || !iptables_parse_rule(copy,"filter",&expected) ||
       !iptables_format(create,CMD_BUFSIZE-1,"%s -t filter -N %s",fw,chain) ||
       !iptables_format(add,CMD_BUFSIZE-1,"%s -t filter -A %s %s",fw,chain,spec) ||
       !iptables_format(check,CMD_BUFSIZE-1,"%s -t filter -C %s %s",fw,chain,spec) ||
       !iptables_format(del,CMD_BUFSIZE-1,"%s -t filter -D %s %s",fw,chain,spec) ||
       !iptables_format(remove,CMD_BUFSIZE-1,"%s -t filter -X %s",fw,chain) ||
       !iptables_format(list,CMD_BUFSIZE-1,"%s -t filter -S %s",fw,chain) ||
       !iptables_format(absent,CMD_BUFSIZE-1,"%s -t filter -L %s -n",fw,chain)) return IPTABLES_CAP_FAILED;
    /* No adoption on collision or uncertain create; no positional deletion,
     * flush or jump. A successful create only establishes limited ownership. */
    if(!iptables_quiet_command(opts, create, LOG_DEBUG))
    {
        log_msg(LOG_ERR,"iptables capability probe: ownership not established for filter/%s; no cleanup attempted",chain);
        return IPTABLES_CAP_UNKNOWN;
    }
    if(!iptables_quiet_command(opts, add, LOG_DEBUG)) goto unresolved;
    /* -C is the capability under test, not a prerequisite for comment.
     * Use -S to independently confirm the exact owned rule for both probes. */
    if(!comment) verified = iptables_quiet_command(opts, check, LOG_DEBUG);
    else verified = 1;
    memset(cmd_out,0,sizeof(cmd_out));
    rc = run_extcmd(list,cmd_out,sizeof(cmd_out),WANT_STDERR,NO_TIMEOUT,&pid_status,opts);
    if(!EXTCMD_NOERROR(rc,pid_status)) goto unresolved;
    result = iptables_listing(cmd_out,chain,&expected,1,&count);
    if(result != 1 || count != 1) goto unresolved;
    if(!iptables_quiet_command(opts, del, LOG_DEBUG)) goto unresolved;
    /* -X cannot remove a nonempty or referenced chain. Never flush it. */
    if(!iptables_quiet_command(opts, remove, LOG_DEBUG)) goto unresolved;
    memset(err_buf,0,sizeof(err_buf));
    rc = run_extcmd(absent,err_buf,sizeof(err_buf),WANT_STDERR,NO_TIMEOUT,&pid_status,opts);
    if(!ipt_expected_failure(rc,pid_status,err_buf,
                "iptables: No chain/target/match by that name.\n")) goto unresolved;
    return verified ? IPTABLES_CAP_SUPPORTED : IPTABLES_CAP_UNKNOWN;
unresolved:
    log_msg(LOG_ERR,"iptables capability probe: unresolved scratch chain filter/%s; no broad cleanup",chain);
    return IPTABLES_CAP_FAILED;
}

static int
add_jump_rule(const fko_srv_options_t * const opts, const int chain_num)
{
    int res = 0, rv = 0, n;

    zero_cmd_buffers();

    n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_ADD_JUMP_RULE_ARGS,
        fwc.fw_command,
        fwc.chain[chain_num].table,
        fwc.chain[chain_num].from_chain,
        fwc.chain[chain_num].jump_rule_pos,
        fwc.chain[chain_num].to_chain
    );

    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
    {
        log_msg(LOG_ERR, "Incomplete firewall command");
        return 0;
    }
    res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE,
            WANT_STDERR, NO_TIMEOUT, &pid_status, opts);

    log_msg(LOG_DEBUG, "add_jump_rule() CMD: '%s' (res: %d, err: %s)",
        cmd_buf, res, err_buf);

    if(EXTCMD_NOERROR(res,pid_status) && !err_buf[0])
    {
        log_msg(LOG_INFO, "Added jump rule from chain: %s to chain: %s",
            fwc.chain[chain_num].from_chain,
            fwc.chain[chain_num].to_chain);
        rv = 1;
    }
    else
        log_msg(LOG_ERR, "add_jump_rule() Error %i from cmd:'%s': %s",
                res, cmd_buf, err_buf);

    return rv;
}

static int
chain_exists(const fko_srv_options_t * const opts, const int chain_num)
{
    return ipt_chain_status(opts, fwc.chain[chain_num].table,
            fwc.chain[chain_num].to_chain);
}

static int
jump_rule_exists_chk_support(const fko_srv_options_t * const opts, const int chain_num)
{
    int exists, n, res;
    const struct fw_chain * const chain = &fwc.chain[chain_num];
    char rule_buf[CMD_BUFSIZE] = {0};

    n = snprintf(rule_buf, CMD_BUFSIZE-1, IPT_CHK_JUMP_RULE_ARGS,
            chain->table, chain->to_chain);
    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
        return EXTCMD_SEARCH_ERROR;

    zero_cmd_buffers();
    n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_CHK_RULE_ARGS,
            opts->fw_config->fw_command, chain->from_chain, rule_buf);
    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
        return EXTCMD_SEARCH_ERROR;
    res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE,
            WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(EXTCMD_IS_SUCCESS(res) && pid_status == 0 && err_buf[0] == '\0')
        exists = 1;
    /* Legacy libiptc may report a missing jump using the generic ENOENT
     * diagnostic. Only accept either exact diagnostic for this fixed
     * jump query, after confirming both endpoint chains. Not atomic. */
    else if((ipt_expected_failure(res, pid_status, err_buf,
            "iptables: No chain/target/match by that name.\n") ||
            ipt_expected_failure(res, pid_status, err_buf,
            "iptables: Bad rule (does a matching rule exist in that chain?).\n")) &&
            ipt_chain_status(opts, chain->table, chain->from_chain) == 1 &&
            ipt_chain_status(opts, chain->table, chain->to_chain) == 1)
        exists = 0;
    else
        exists = EXTCMD_SEARCH_ERROR;
    if(exists < 0)
        return exists;
    if(exists == 1)
    {
        log_msg(LOG_DEBUG, "jump_rule_exists_chk_support() jump rule found");
        exists = 1;
    }
    else
        log_msg(LOG_DEBUG, "jump_rule_exists_chk_support() jump rule not found");

    return exists;
}

static int
jump_rule_exists_no_chk_support(const fko_srv_options_t * const opts,
        const int chain_num)
{
    const struct fw_chain *chain = &fwc.chain[chain_num];
    char rule[CMD_BUFSIZE];
    int count;
    if(!iptables_format(rule,CMD_BUFSIZE-1,"-t %s -j %s",chain->table,chain->to_chain)) return -1;
    return iptables_list_search(opts,chain->table,chain->from_chain,rule,0,&count);
}

static int
jump_rule_exists(const fko_srv_options_t * const opts, const int chain_num)
{
    int    exists = 0;

    if(have_ipt_chk_support == 1)
        exists = jump_rule_exists_chk_support(opts, chain_num);
    else
        exists = jump_rule_exists_no_chk_support(opts, chain_num);

    return exists;
}

/* Print all firewall rules currently instantiated by the running fwknopd
 * daemon to stdout.
*/
int
fw_dump_rules(const fko_srv_options_t * const opts)
{
    int     i, res, got_err = 0;

    struct fw_chain *ch = opts->fw_config->chain;

    if (opts->fw_list_all == 1)
    {
        fprintf(stdout, "Listing all iptables rules in applicable tables...\n");
        fflush(stdout);

        for(i=0; i < NUM_FWKNOP_ACCESS_TYPES; i++)
        {
            if(fwc.chain[i].target[0] == '\0')
                continue;

            zero_cmd_buffers();

            /* Create the list command
            */
            if (!iptables_format(cmd_buf, sizeof(cmd_buf), "%s " IPT_LIST_ALL_RULES_ARGS,
                opts->fw_config->fw_command,
                ch[i].table
            ))
            {
                log_msg(LOG_ERR, "Incomplete iptables command");
                ++got_err;
                continue;
            }

            res = run_extcmd(cmd_buf, NULL, 0, NO_STDERR,
                        NO_TIMEOUT, &pid_status, opts);

            log_msg(LOG_DEBUG, "fw_dump_rules() CMD: '%s' (res: %d)",
                cmd_buf, res);

            /* Expect full success on this */
            if(! EXTCMD_IS_SUCCESS(res))
            {
                log_msg(LOG_ERR, "fw_dump_rules() Error %i from cmd:'%s': %s",
                        res, cmd_buf, err_buf);
                got_err++;
            }
        }
    }
    else
    {
        fprintf(stdout, "Listing rules in fwknopd iptables chains...\n");
        fflush(stdout);

        for(i=0; i < NUM_FWKNOP_ACCESS_TYPES; i++)
        {
            if(fwc.chain[i].target[0] == '\0')
                continue;

            zero_cmd_buffers();

            /* Create the list command
            */
            if (!iptables_format(cmd_buf, sizeof(cmd_buf), "%s " IPT_LIST_RULES_ARGS,
                opts->fw_config->fw_command,
                ch[i].table,
                ch[i].to_chain
            ))
            {
                log_msg(LOG_ERR, "Incomplete iptables command");
                ++got_err;
                continue;
            }

            fprintf(stdout, "\n");
            fflush(stdout);

            res = run_extcmd(cmd_buf, NULL, 0, NO_STDERR,
                        NO_TIMEOUT, &pid_status, opts);

            log_msg(LOG_DEBUG, "fw_dump_rules() CMD: '%s' (res: %d)",
                cmd_buf, res);

            /* Expect full success on this */
            if(! EXTCMD_IS_SUCCESS(res))
            {
                log_msg(LOG_ERR, "fw_dump_rules() Error %i from cmd:'%s': %s",
                        res, cmd_buf, err_buf);
                got_err++;
            }
        }
    }

    return(got_err);
}

/* Quietly flush and delete all fwknop custom chains.
*/
#if USE_LIBNETFILTER_QUEUE
static void
delete_all_chains(const fko_srv_options_t * const opts)
{
    int     i, res, cmd_ctr = 0;

    for(i=0; i < NUM_FWKNOP_ACCESS_TYPES; i++)
    {
        if(fwc.chain[i].target[0] == '\0')
            continue;

        /* First look for a jump rule to this chain and remove it if it
         * is there.
        */
        cmd_ctr = 0;
        while(cmd_ctr < CMD_LOOP_TRIES && (jump_rule_exists(opts, i) == 1))
        {
            zero_cmd_buffers();

            snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_DEL_JUMP_RULE_ARGS,
                fwc.fw_command,
                fwc.chain[i].table,
                fwc.chain[i].from_chain,
                fwc.chain[i].to_chain
            );

            res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE,
                    WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
            chop_newline(err_buf);

            log_msg(LOG_DEBUG, "delete_all_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

            /* Expect full success on this */
            if(! EXTCMD_IS_SUCCESS(res))
                log_msg(LOG_ERR, "delete_all_chains() Error %i from cmd:'%s': %s",
                        res, cmd_buf, err_buf);

            cmd_ctr++;
        }

        zero_cmd_buffers();

        /* Now flush and remove the chain.
        */
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_FLUSH_CHAIN_ARGS,
            fwc.fw_command,
            fwc.chain[i].table,
            fwc.chain[i].to_chain
        );

        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);
        chop_newline(err_buf);

        log_msg(LOG_DEBUG, "delete_all_chains() CMD: '%s' (res: %d, err: %s)",
            cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
            log_msg(LOG_ERR, "delete_all_chains() Error %i from cmd:'%s': %s",
                    res, cmd_buf, err_buf);

        zero_cmd_buffers();

        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_DEL_CHAIN_ARGS,
            fwc.fw_command,
            fwc.chain[i].table,
            fwc.chain[i].to_chain
        );

        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);
        chop_newline(err_buf);

        log_msg(LOG_DEBUG, "delete_all_chains() CMD: '%s' (res: %d, err: %s)",
            cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
            log_msg(LOG_ERR, "delete_all_chains() Error %i from cmd:'%s': %s",
                    res, cmd_buf, err_buf);
    }

#if USE_LIBNETFILTER_QUEUE
    if(opts->enable_nfq_capture)
    {
        zero_cmd_buffers();

        /* Delete the rule to direct traffic to the NFQ chain.
        */
        if (!iptables_format(cmd_buf, sizeof(cmd_buf), "%s " IPT_DEL_JUMP_RULE_ARGS,
            fwc.fw_command,
            opts->config[CONF_NFQ_TABLE],
            "INPUT",
            opts->config[CONF_NFQ_CHAIN]
        )) return;
        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);

        if (opts->verbose)
            log_msg(LOG_INFO, "delete_all_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
            log_msg(LOG_ERR, "Error %i from cmd:'%s': %s", res, cmd_buf, err_buf);

        zero_cmd_buffers();

        /* Flush the NFQ chain
        */
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_FLUSH_CHAIN_ARGS,
            fwc.fw_command,
            opts->config[CONF_NFQ_TABLE],
            opts->config[CONF_NFQ_CHAIN]
        );
        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);

        if (opts->verbose)
            log_msg(LOG_INFO, "delete_all_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
            log_msg(LOG_ERR, "Error %i from cmd:'%s': %s", res, cmd_buf, err_buf);

        zero_cmd_buffers();

        /* Delete the NF_QUEUE chains and rules
        */
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_DEL_CHAIN_ARGS,
            fwc.fw_command,
            opts->config[CONF_NFQ_TABLE],
            opts->config[CONF_NFQ_CHAIN]
        );
        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);

        if (opts->verbose)
            log_msg(LOG_INFO, "delete_all_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
            log_msg(LOG_ERR, "Error %i from cmd:'%s': %s", res, cmd_buf, err_buf);
    }
#endif
    return;
}

#endif

/* Explicit cleanup of configured access chains. */
static int
iptables_cleanup_configured_chains(const fko_srv_options_t *opts)
{
    int i, target, jump, tries;
    char del[CMD_BUFSIZE], flush[CMD_BUFSIZE], remove[CMD_BUFSIZE];
    for(i=0; i<NUM_FWKNOP_ACCESS_TYPES; i++)
    {
        const struct fw_chain *c = &fwc.chain[i];
        if(!c->target[0]) continue;
        if(!iptables_format(del,CMD_BUFSIZE-1,"%s " IPT_DEL_JUMP_RULE_ARGS,fwc.fw_command,c->table,c->from_chain,c->to_chain) ||
           !iptables_format(flush,CMD_BUFSIZE-1,"%s " IPT_FLUSH_CHAIN_ARGS,fwc.fw_command,c->table,c->to_chain) ||
           !iptables_format(remove,CMD_BUFSIZE-1,"%s " IPT_DEL_CHAIN_ARGS,fwc.fw_command,c->table,c->to_chain)) return 0;
        if(ipt_chain_status(opts,c->table,c->from_chain) != 1) return 0;
        target = chain_exists(opts,i);
        if(target < 0) return 0;
        if(target == 0) continue;
        /* Confirm a user-defined destination and complete listing framing
         * before any destructive step. Rule equivalence is irrelevant to an
         * explicitly requested flush of this configured chain. */
        {
            int count;
            if(!strcmp(c->from_chain,c->to_chain) ||
                    iptables_list_search(opts,c->table,c->to_chain,NULL,1,&count) != 0) return 0;
        }
        for(tries=0; tries<CMD_LOOP_TRIES; tries++)
        {
            jump = jump_rule_exists(opts,i);
            if(jump < 0) return 0;
            if(jump == 0) break;
            if(!iptables_quiet_command(opts, del, LOG_ERR)) return 0;
        }
        if(jump_rule_exists(opts,i) != 0) return 0;
        if(!iptables_quiet_command(opts, flush, LOG_ERR) || !iptables_quiet_command(opts, remove, LOG_ERR) ||
                chain_exists(opts,i) != 0) return 0;
    }
    return 1;
}

static int
create_chain(const fko_srv_options_t * const opts, const int chain_num)
{
    int res = 0, rv = 0, n;

    zero_cmd_buffers();

    /* Create the custom chain.
    */
    n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_NEW_CHAIN_ARGS,
        fwc.fw_command,
        fwc.chain[chain_num].table,
        fwc.chain[chain_num].to_chain
    );

    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
    {
        log_msg(LOG_ERR, "Incomplete firewall command");
        return 0;
    }
    res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);

    log_msg(LOG_DEBUG, "create_chain() CMD: '%s' (res: %d, err: %s)",
        cmd_buf, res, err_buf);

    /* Expect full success on this */
    if(EXTCMD_NOERROR(res,pid_status) && !err_buf[0])
        rv = 1;
    else
        log_msg(LOG_ERR, "create_chain() Error %i from cmd:'%s': %s",
                res, cmd_buf, err_buf);

    return rv;
}

static int
mk_chain(const fko_srv_options_t * const opts, const int chain_num)
{
    int chain_result, jump_result;
    const struct fw_chain *c = &fwc.chain[chain_num];
    if(!strcmp(c->from_chain,c->to_chain) ||
            ipt_chain_status(opts,c->table,c->from_chain) != 1) return 1;
    chain_result = chain_exists(opts, chain_num);

    if(chain_result < 0)
        return 1;
    if(chain_result == 0 && !create_chain(opts, chain_num))
        return 1;
    jump_result = jump_rule_exists(opts, chain_num);
    if(jump_result < 0)
        return 1;
    if(jump_result == 0 && !add_jump_rule(opts, chain_num))
        return 1;
    return 0;
}

/* Create the fwknop custom chains (at least those that are configured).
*/
static int
create_fw_chains(const fko_srv_options_t * const opts)
{
    int     i, got_err = 0;
#if USE_LIBNETFILTER_QUEUE
    int     res = 0;
#endif

    for(i=0; i < NUM_FWKNOP_ACCESS_TYPES; i++)
    {
        if(fwc.chain[i].target[0] == '\0')
            continue;

        if(mk_chain(opts, i) != 0)
            return 1;
    }

#if USE_LIBNETFILTER_QUEUE
    if(opts->enable_nfq_capture)
    {
        zero_cmd_buffers();

        /* Create the NF_QUEUE chains and rules
        */
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_NEW_CHAIN_ARGS,
            fwc.fw_command,
            opts->config[CONF_NFQ_TABLE],
            opts->config[CONF_NFQ_CHAIN]
        );
        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                         NO_TIMEOUT, &pid_status, opts);

        if (opts->verbose)
            log_msg(LOG_INFO, "create_fw_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
        {
            log_msg(LOG_ERR, "Error %i from cmd:'%s': %s", res, cmd_buf, err_buf);
            got_err++;
        }

        zero_cmd_buffers();

        /* Create the rule to direct traffic to the NFQ chain.
        */
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_ADD_JUMP_RULE_ARGS,
            fwc.fw_command,
            opts->config[CONF_NFQ_TABLE],
            "INPUT",
            1,
            opts->config[CONF_NFQ_CHAIN]
        );
        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                         NO_TIMEOUT, &pid_status, opts);

        if (opts->verbose)
            log_msg(LOG_INFO, "create_fw_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
        {
            log_msg(LOG_ERR, "Error %i from cmd:'%s': %s", res, cmd_buf, err_buf);
            got_err++;
        }

        zero_cmd_buffers();

        /* Create the rule to direct SPA packets to the queue.
         * If an interface is specified use the "_WITH_IF" version
         * of the command.
        */
        if(strlen(opts->config[CONF_NFQ_INTERFACE]) > 0)
        {
            snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_NFQ_ADD_ARGS_WITH_IF,
                fwc.fw_command,
                opts->config[CONF_NFQ_TABLE],
                opts->config[CONF_NFQ_CHAIN],
                opts->config[CONF_NFQ_INTERFACE],
                opts->config[CONF_NFQ_PORT],
                opts->config[CONF_NFQ_QUEUE_NUMBER]
            );
        }
        else
        {
            snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_NFQ_ADD_ARGS,
                fwc.fw_command,
                opts->config[CONF_NFQ_TABLE],
                opts->config[CONF_NFQ_CHAIN],
                opts->config[CONF_NFQ_PORT],
                opts->config[CONF_NFQ_QUEUE_NUMBER]
            );
        }

        res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);

        if (opts->verbose)
            log_msg(LOG_INFO, "create_fw_chains() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

        /* Expect full success on this */
        if(! EXTCMD_IS_SUCCESS(res))
        {
            log_msg(LOG_ERR, "Error %i from cmd:'%s': %s", res, cmd_buf, err_buf);
            got_err++;
        }
    }
#endif
    return(got_err);
}

static int
set_fw_chain_conf(const int type, const char * const conf_str)
{
    size_t i;
    int j, is_err;
    char tbuf[MAX_LINE_LEN]  = {0};
    const char *ndx          = conf_str;

    char *chain_fields[FW_NUM_CHAIN_FIELDS];

    struct fw_chain candidate = fwc.chain[type];
    struct fw_chain *chain = &candidate;

    if(conf_str == NULL)
    {
        log_msg(LOG_ERR, "[*] NULL conf_str");
        return 0;
    }

    chain->type = type;

    chain_fields[0] = tbuf;

    i = 0;
    j = 1;
    while(*ndx != '\0')
    {
        if(*ndx != ' ')
        {
            if(i >= sizeof(tbuf) - 1)
                goto invalid_capacity;
            if(*ndx == ',')
            {
                if(j >= FW_NUM_CHAIN_FIELDS)
                    goto invalid_capacity;
                tbuf[i] = '\0';
                chain_fields[j++] = &(tbuf[++i]);
            }
            else
                tbuf[i++] = *ndx;
        }
        if(*ndx != '\0'
                && *ndx != ' '
                && *ndx != ','
                && *ndx != '_'
                && isalnum((unsigned char)*ndx) == 0)
        {
            log_msg(LOG_ERR, "[*] Custom chain config parse error: "
                "invalid character '%c' for chain type %i, "
                "line: %s", *ndx, type, conf_str);
            return 0;
        }
        ndx++;
    }

    /* Sanity check - j should be the number of chain fields
     * (excluding the type).
    */
    if(j != FW_NUM_CHAIN_FIELDS)
    {
        log_msg(LOG_ERR, "[*] Custom chain config parse error: "
            "wrong number of fields for chain type %i, "
            "line: %s", type, conf_str);
        return 0;
    }

    /* Pull and set Target */
    if(!config_value_copy(chain->target, sizeof(chain->target), chain_fields[0]))
        goto invalid_capacity;

    /* Pull and set Table */
    if(!config_value_copy(chain->table, sizeof(chain->table), chain_fields[1]))
        goto invalid_capacity;

    /* Pull and set From_chain */
    if(!config_value_copy(chain->from_chain, sizeof(chain->from_chain), chain_fields[2]))
        goto invalid_capacity;

    /* Pull and set Jump_rule_position */
    chain->jump_rule_pos = strtol_wrapper(chain_fields[3],
            0, RCHK_MAX_IPT_RULE_NUM, NO_EXIT_UPON_ERR, &is_err);
    if(is_err != FKO_SUCCESS)
    {
        log_msg(LOG_ERR, "[*] invalid jump rule position in Line: %s",
            conf_str);
        return 0;
    }

    /* Pull and set To_chain */
    if(!config_value_copy(chain->to_chain, sizeof(chain->to_chain), chain_fields[4]))
        goto invalid_capacity;

    /* Pull and set to_chain rule position */
    chain->rule_pos = strtol_wrapper(chain_fields[5],
            0, RCHK_MAX_IPT_RULE_NUM, NO_EXIT_UPON_ERR, &is_err);
    if(is_err != FKO_SUCCESS)
    {
        log_msg(LOG_ERR, "[*] invalid to_chain rule position in Line: %s",
            conf_str);
        return 0;
    }
    fwc.chain[type] = candidate;
    return 1;

invalid_capacity:
    log_msg(LOG_ERR, "[*] Custom chain config exceeds field count or capacity for type %i", type);
    return 0;
}

int
fw_config_init(fko_srv_options_t * const opts)
{
    memset(&fwc, 0x0, sizeof(struct fw_config));

    /* Set our firewall exe command path (iptables in most cases).
    */
    if(!config_value_copy(fwc.fw_command, sizeof(fwc.fw_command),
            opts->config[CONF_FIREWALL_EXE]))
    {
        log_msg(LOG_ERR, "[*] Firewall executable path exceeds capacity");
        return 0;
    }

#if HAVE_LIBFIU
    fiu_return_on("fw_config_init", 0);
#endif

    /* Pull the fwknop chain config info and setup our internal
     * config struct.  The IPT_INPUT is the only one that is
     * required. The rest are optional.
    */
    if(set_fw_chain_conf(IPT_INPUT_ACCESS, opts->config[CONF_IPT_INPUT_ACCESS]) != 1)
        return 0;

    /* The FWKNOP_OUTPUT_ACCESS requires ENABLE_IPT_OUTPUT_ACCESS == Y
    */
    if(strncasecmp(opts->config[CONF_ENABLE_IPT_OUTPUT], "Y", 1)==0)
        if(set_fw_chain_conf(IPT_OUTPUT_ACCESS, opts->config[CONF_IPT_OUTPUT_ACCESS]) != 1)
            return 0;

    /* The remaining access chains require ENABLE_IPT_FORWARDING = Y
    */
    if(strncasecmp(opts->config[CONF_ENABLE_IPT_FORWARDING], "Y", 1)==0
            || strncasecmp(opts->config[CONF_ENABLE_IPT_LOCAL_NAT], "Y", 1)==0)

    {
        if(set_fw_chain_conf(IPT_FORWARD_ACCESS, opts->config[CONF_IPT_FORWARD_ACCESS]) != 1)
            return 0;

        if(set_fw_chain_conf(IPT_DNAT_ACCESS, opts->config[CONF_IPT_DNAT_ACCESS]) != 1)
            return 0;

        /* Requires ENABLE_IPT_SNAT = Y
        */
        if(strncasecmp(opts->config[CONF_ENABLE_IPT_SNAT], "Y", 1)==0)
        {
            /* Support both SNAT and MASQUERADE - this will be controlled
             * via the access.conf configuration for individual rules
            */
            if(set_fw_chain_conf(IPT_MASQUERADE_ACCESS,
                        opts->config[CONF_IPT_MASQUERADE_ACCESS]) != 1)
                return 0;

            if(set_fw_chain_conf(IPT_SNAT_ACCESS,
                        opts->config[CONF_IPT_SNAT_ACCESS]) != 1)
                return 0;
        }
    }

    if(strncasecmp(opts->config[CONF_ENABLE_DESTINATION_RULE], "Y", 1)==0)
    {
        fwc.use_destination = 1;
    }

    /* Let us find it via our opts struct as well.
    */
    opts->fw_config = &fwc;

    return 1;
}

int
fw_initialize(const fko_srv_options_t * const opts)
{
    int i;
    have_ipt_chk_support = 0;
    if(!opts->ipt_disable_check_support)
    {
        if(iptables_probe(opts,0) != IPTABLES_CAP_SUPPORTED) goto failed;
        have_ipt_chk_support = 1;
    }
    if(strncasecmp(opts->config[CONF_ENABLE_IPT_COMMENT_CHECK],"Y",1) == 0)
    {
        if(iptables_probe(opts,1) != IPTABLES_CAP_SUPPORTED) goto failed;
        log_msg(LOG_INFO, "iptables 'comment' match is available");
    }
    if(strncasecmp(opts->config[CONF_FLUSH_IPT_AT_INIT],"Y",1) == 0)
    {
#if USE_LIBNETFILTER_QUEUE
        if(opts->enable_nfq_capture ||
                strncasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE],"Y",1) == 0)
            delete_all_chains(opts); /* deferred profile */
        else
#endif
        if(!iptables_cleanup_configured_chains(opts)) goto failed;
    }
    if(create_fw_chains(opts) != 0) goto failed;
    for(i=0; i<NUM_FWKNOP_ACCESS_TYPES; i++)
    {
        if(!fwc.chain[i].target[0]) continue;
        if(ipt_chain_status(opts,fwc.chain[i].table,fwc.chain[i].from_chain) != 1 ||
                chain_exists(opts,i) != 1 || jump_rule_exists(opts,i) != 1) goto failed;
    }
    return 1;
failed:
    have_ipt_chk_support = 0;
    log_msg(LOG_ERR,"iptables firewall initialization not confirmed; state may be partially changed; inspect before retry");
    return 0;
}

int
fw_cleanup(const fko_srv_options_t * const opts)
{
    if(strncasecmp(opts->config[CONF_FLUSH_IPT_AT_EXIT], "N", 1) == 0
            && opts->fw_flush == 0)
        return(0);

#if USE_LIBNETFILTER_QUEUE
    if (opts->enable_nfq_capture || strncasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE], "Y", 1) == 0) {
        delete_all_chains(opts);
        return 0;
    }
#endif
    if (!iptables_cleanup_configured_chains(opts)) {
        log_msg(LOG_ERR, "Firewall cleanup incomplete; inspect configured chains");
        return -1;
    }
    return 0;
}

static int
create_rule(const fko_srv_options_t * const opts,
        const char * const fw_chain, const char * const fw_rule)
{
    int res = 0, n;

    zero_cmd_buffers();

    if (strncasecmp(opts->config[CONF_ENABLE_RULE_PREPEND], "Y", 1) == 0) {
        n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s -I %s %s",
                opts->fw_config->fw_command, fw_chain, fw_rule);
    } else {
        n = snprintf(cmd_buf, CMD_BUFSIZE-1, "%s -A %s %s",
                opts->fw_config->fw_command, fw_chain, fw_rule);
    }
    if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
    {
        log_msg(LOG_ERR, "Incomplete firewall command");
        return 0;
    }
    res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE, WANT_STDERR,
                NO_TIMEOUT, &pid_status, opts);
    chop_newline(err_buf);

    log_msg(LOG_DEBUG, "create_rule() CMD: '%s' (res: %d, err: %s)",
        cmd_buf, res, err_buf);

    if(EXTCMD_IS_SUCCESS(res))
    {
        log_msg(LOG_DEBUG, "create_rule() Rule: '%s' added to %s",
                fw_rule, fw_chain);
        return 1;
    }
    else
        log_msg(LOG_ERR, "create_rule() Error %i from cmd:'%s': %s",
                res, cmd_buf, err_buf);

    return 0;
}

static int
ipt_rule(const fko_srv_options_t * const opts,
        const char * const complete_rule_buf,
        int outgoing,
        const char * const srcip,
        const char * const dstip,
        const unsigned int proto,
        const unsigned int port,
        const char * const nat_ip,
        const unsigned int nat_port,
        struct fw_chain * const chain,
        const unsigned int exp_ts,
        const time_t now,
        int validate_only,
        const char * const msg,
        const char * const access_msg)
{
    char rule_buf[CMD_BUFSIZE] = {0};
    int n, exists;

    if(complete_rule_buf != NULL && complete_rule_buf[0] != 0x0)
    {
        if(strlcpy(rule_buf, complete_rule_buf, CMD_BUFSIZE-1) >= CMD_BUFSIZE-1)
            return 0;
    }
    else
    {
        memset(rule_buf, 0, CMD_BUFSIZE);

        n = snprintf(rule_buf, CMD_BUFSIZE-1, outgoing ? IPT_OUT_RULE_ARGS : IPT_RULE_ARGS,
            chain->table,
            proto,
            srcip,
            dstip,
            port,
            exp_ts,
            chain->target
        );
        if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
            return 0;
    }

    if (validate_only) {
        char command[CMD_BUFSIZE];
        return iptables_format(command, CMD_BUFSIZE-1, "%s -%c %s %s",
                opts->fw_config->fw_command,
                strncasecmp(opts->config[CONF_ENABLE_RULE_PREPEND], "Y", 1) == 0 ? 'I' : 'A',
                chain->to_chain, rule_buf);
    }

    /* Check to make sure that the chain and jump rule exist
    */
    if(mk_chain(opts, chain->type) != 0)
    {
        log_msg(LOG_ERR, "Firewall chain readiness not confirmed");
        return 0;
    }

    exists = rule_exists(opts, chain, rule_buf, proto, srcip,
                dstip, port, nat_ip, nat_port, exp_ts);
    if(exists < 0) return 0;
    if(exists == 0)
    {
        if (chain->active_rules < 0 || chain->active_rules == INT_MAX) return 0;
        if(create_rule(opts, chain->to_chain, rule_buf))
        {
            log_msg(LOG_INFO, "Added %s rule to %s for %s -> %s %s, expires at %u",
                msg, chain->to_chain, srcip, (dstip == NULL) ? IPT_ANY_IP : dstip,
                access_msg, exp_ts
            );

            chain->active_rules++;

            /* Reset the next expected expire time for this chain if it
            * is warranted.
            */
            if(chain->next_expire < now || exp_ts < chain->next_expire)
                chain->next_expire = exp_ts;
        }
        else return 0;
    }

    return 1;
}

static int forward_access_rule(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc,
        struct fw_chain * const fwd_chain,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int fst_proto,
        spa_data_t * const spadat,
        const unsigned int exp_ts,
        const time_t now, int validate_only)
{
    char   rule_buf[CMD_BUFSIZE] = {0};

    log_msg(LOG_DEBUG,
            "forward_access_rule() forward_all: %d, nat_ip: %s, nat_port: %d",
            acc->forward_all, nat_ip, nat_port);

    memset(rule_buf, 0, CMD_BUFSIZE);
    if(acc->forward_all)
    {

        if (!iptables_format(rule_buf, sizeof(rule_buf), IPT_FWD_ALL_RULE_ARGS,
            fwd_chain->table,
            spadat->use_src_ip,
            exp_ts,
            fwd_chain->target
        ))
            return 0;

        /* Make a global ACCEPT rule for all ports/protocols
        */
        return ipt_rule(opts, rule_buf, 0, spadat->use_src_ip,
            NULL, ANY_PROTO, ANY_PORT, NULL, NAT_ANY_PORT,
            fwd_chain, exp_ts, now, validate_only, "FORWARD ALL", "*/*");
    }
    else
    {
        if (!iptables_format(rule_buf, sizeof(rule_buf), IPT_FWD_RULE_ARGS,
            fwd_chain->table,
            fst_proto,
            spadat->use_src_ip,
            nat_port,
            exp_ts,
            fwd_chain->target
        ))
            return 0;
        /* Make the FORWARD access rule
        */
        return ipt_rule(opts, rule_buf, 0, spadat->use_src_ip,
            NULL, fst_proto, nat_port, NULL, NAT_ANY_PORT,
            fwd_chain, exp_ts, now, validate_only, "FORWARD", spadat->spa_message_remain);
    }
}

static int dnat_rule(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc,
        struct fw_chain * const dnat_chain,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int fst_proto,
        const unsigned int fst_port,
        spa_data_t * const spadat,
        const unsigned int exp_ts,
        const time_t now, int validate_only)
{
    char   rule_buf[CMD_BUFSIZE] = {0};

    log_msg(LOG_DEBUG, "dnat_rule() forward_all: %d, nat_ip: %s, nat_port: %d",
            acc->forward_all, nat_ip, nat_port);

    if(acc->forward_all)
    {
        memset(rule_buf, 0, CMD_BUFSIZE);

        if (!iptables_format(rule_buf, sizeof(rule_buf), IPT_DNAT_ALL_RULE_ARGS,
            dnat_chain->table,
            spadat->use_src_ip,
            (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
            exp_ts,
            dnat_chain->target,
            nat_ip
        ))
            return 0;

        /* Make a global DNAT rule for all ports/protocols
        */
        return ipt_rule(opts, rule_buf, 0, spadat->use_src_ip,
            NULL, ANY_PROTO, ANY_PORT, NULL, NAT_ANY_PORT,
            dnat_chain, exp_ts, now, validate_only, "DNAT ALL", "*/*");
    }
    else
    {
        memset(rule_buf, 0, CMD_BUFSIZE);

        if (!iptables_format(rule_buf, sizeof(rule_buf), IPT_DNAT_RULE_ARGS,
            dnat_chain->table,
            fst_proto,
            spadat->use_src_ip,
            (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
            fst_port,
            exp_ts,
            dnat_chain->target,
            nat_ip,
            nat_port
        ))
            return 0;

        return ipt_rule(opts, rule_buf, 0, spadat->use_src_ip,
            (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
            fst_proto, fst_port, nat_ip, nat_port, dnat_chain, exp_ts, now, validate_only,
            "DNAT", spadat->spa_message_remain);
    }
}

static int snat_rule(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int fst_proto,
        const unsigned int fst_port,
        spa_data_t * const spadat,
        const unsigned int exp_ts,
        const time_t now, int validate_only)
{
    char     rule_buf[CMD_BUFSIZE] = {0};
    char     snat_target[SNAT_TARGET_BUFSIZE] = {0};
    struct   fw_chain *snat_chain = NULL;

    log_msg(LOG_DEBUG,
            "snat_rule() forward_all: %d, nat_ip: %s, nat_port: %d, force_snat: %d, force_snat_ip: %s, force_masq: %d",
            acc->forward_all, nat_ip, nat_port, acc->force_snat,
            (acc->force_snat_ip == NULL) ? "(NONE)" : acc->force_snat_ip,
            acc->force_masquerade);

    if(acc->forward_all)
    {
        /* Default to MASQUERADE */
        snat_chain = &(opts->fw_config->chain[IPT_MASQUERADE_ACCESS]);
        if (!iptables_format(snat_target, sizeof(snat_target), " "))
            return 0;

        /* Add SNAT or MASQUERADE rules.
        */
        if(acc->force_snat && acc->force_snat_ip != NULL && is_valid_ipv4_addr(acc->force_snat_ip, strlen(acc->force_snat_ip)))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            if (!iptables_format(snat_target, sizeof(snat_target),
                "--to-source %s", acc->force_snat_ip))
                return 0;
        }
        else if((opts->config[CONF_SNAT_TRANSLATE_IP] != NULL)
            && is_valid_ipv4_addr(opts->config[CONF_SNAT_TRANSLATE_IP], strlen(opts->config[CONF_SNAT_TRANSLATE_IP])))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            if (!iptables_format(snat_target, sizeof(snat_target),
                "--to-source %s", opts->config[CONF_SNAT_TRANSLATE_IP]))
                return 0;
        }

        memset(rule_buf, 0, CMD_BUFSIZE);

        if (!iptables_format(rule_buf, sizeof(rule_buf), IPT_SNAT_ALL_RULE_ARGS,
            snat_chain->table,
            spadat->use_src_ip,
            exp_ts,
            snat_chain->target,
            snat_target
        ))
            return 0;

        return ipt_rule(opts, rule_buf, 0, spadat->use_src_ip,
            NULL, ANY_PROTO, ANY_PORT, NULL, NAT_ANY_PORT,
            snat_chain, exp_ts, now, validate_only, "SNAT ALL", "*/*");
    }
    else
    {
        /* Add SNAT or MASQUERADE rules.
        */
        if(acc->force_snat && acc->force_snat_ip != NULL && is_valid_ipv4_addr(acc->force_snat_ip, strlen(acc->force_snat_ip)))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            if (!iptables_format(snat_target, sizeof(snat_target),
                "--to-source %s", acc->force_snat_ip))
                return 0;
        }
        else if(acc->force_snat && acc->force_masquerade)
        {
            /* Using MASQUERADE */
            snat_chain = &(opts->fw_config->chain[IPT_MASQUERADE_ACCESS]);
            if (!iptables_format(snat_target, sizeof(snat_target),
                "--to-ports %i", fst_port))
                return 0;
        }
        else if((opts->config[CONF_SNAT_TRANSLATE_IP] != NULL)
            && is_valid_ipv4_addr(opts->config[CONF_SNAT_TRANSLATE_IP], strlen(opts->config[CONF_SNAT_TRANSLATE_IP])))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            if (!iptables_format(snat_target, sizeof(snat_target),
                "--to-source %s", opts->config[CONF_SNAT_TRANSLATE_IP]))
                return 0;
        }
        else
        {
            /* Using MASQUERADE */
            snat_chain = &(opts->fw_config->chain[IPT_MASQUERADE_ACCESS]);
            if (!iptables_format(snat_target, sizeof(snat_target),
                "--to-ports %i", fst_port))
                return 0;
        }

        memset(rule_buf, 0, CMD_BUFSIZE);

        if (!iptables_format(rule_buf, sizeof(rule_buf), IPT_SNAT_RULE_ARGS,
            snat_chain->table,
            fst_proto,
            nat_ip,
            nat_port,
            exp_ts,
            snat_chain->target,
            snat_target
        ))
            return 0;

        return ipt_rule(opts, rule_buf, 0, spadat->use_src_ip,
                NULL, fst_proto, nat_port, nat_ip, nat_port,
                snat_chain, exp_ts, now, validate_only, "SNAT",
                spadat->spa_message_remain);
    }
}

/****************************************************************************/

/* Rule Processing - Create an access request...
*/
int
process_spa_request(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc, spa_data_t * const spadat)
{
    char            nat_ip[MAX_IPV4_STR_LEN] = {0};
    char            nat_dst[MAX_HOSTNAME_LEN] = {0};

    unsigned int    nat_port = 0;
    unsigned int    fst_proto;
    unsigned int    fst_port;

    struct fw_chain * const in_chain   = &(opts->fw_config->chain[IPT_INPUT_ACCESS]);
    struct fw_chain * const out_chain  = &(opts->fw_config->chain[IPT_OUTPUT_ACCESS]);
    struct fw_chain * const fwd_chain  = &(opts->fw_config->chain[IPT_FORWARD_ACCESS]);
    struct fw_chain * const dnat_chain = &(opts->fw_config->chain[IPT_DNAT_ACCESS]);

    acc_port_list_t *port_list = NULL;
    acc_port_list_t *ple = NULL;

    char            *ndx = NULL;
    int             is_err;
    size_t          str_len;
    time_t          now;
    unsigned int    exp_ts;

    /* Parse and expand our access message.
    */
    if(expand_acc_port_list(&port_list, spadat->spa_message_remain) != 1 || port_list == NULL)
    {
        /* technically we would already have exited with an error if there were
         * any memory allocation errors (see the add_port_list() function), but
         * for completeness...
        */
        free_acc_port_list(port_list);
        return -1;
    }

    /* Start at the top of the proto-port list...
    */
    ple = port_list;

    /* Remember the first proto/port combo in case we need them
     * for NAT access requests.
    */
    fst_proto = ple->proto;
    fst_port  = ple->port;

    /* Set our expire time value.
    */
    int64_t seconds;
    uint32_t expiration;
    if (!fwk_time_to_nonnegative_i64(time(&now), &seconds) ||
        !fwk_expiration(seconds, spadat->fw_access_timeout, &expiration)) {
        log_msg(LOG_ERR, "Invalid access expiration");
        free_acc_port_list(port_list);
        return -1;
    }
    exp_ts = expiration;

    /* deal with SPA packets that themselves request a NAT operation
    */
    int nat_request = (spadat->message_type == FKO_LOCAL_NAT_ACCESS_MSG
      || spadat->message_type == FKO_CLIENT_TIMEOUT_LOCAL_NAT_ACCESS_MSG
      || spadat->message_type == FKO_NAT_ACCESS_MSG
      || spadat->message_type == FKO_CLIENT_TIMEOUT_NAT_ACCESS_MSG
      || acc->force_nat);
    if (nat_request)
    {
        if(acc->force_nat)
        {
            strlcpy(nat_ip, acc->force_nat_ip, sizeof(nat_ip));
            nat_port = acc->force_nat_port;
        }
        else
        {
            ndx = strchr(spadat->nat_access, ',');
            str_len = strcspn(spadat->nat_access, ",");
            if((ndx != NULL) && (str_len > 0) && (str_len < sizeof(nat_dst)))
            {
                memcpy(nat_dst, spadat->nat_access, str_len);
                nat_dst[str_len] = '\0';
                if(! is_valid_ipv4_addr(nat_dst, (int)str_len))
                {
                    if(strncasecmp(opts->config[CONF_ENABLE_NAT_DNS], "Y", 1) == 0)
                    {
                        if (!is_valid_hostname(nat_dst, (int)str_len))
                        {
                            log_msg(LOG_INFO, "Invalid Hostname in NAT SPA message");
                            free_acc_port_list(port_list);
                            return -1;
                        }
                        if (ipv4_resolve(nat_dst, nat_ip) == 0)
                        {
                            log_msg(LOG_INFO, "Resolved NAT IP in SPA message");
                        }
                        else
                        {
                            log_msg(LOG_INFO, "Unable to resolve Hostname in NAT SPA message");
                            free_acc_port_list(port_list);
                            return -1;
                        }
                    }
                    else
                    {
                        log_msg(LOG_INFO, "Received Hostname in NAT SPA message, but hostname is disabled.");
                        free_acc_port_list(port_list);
                        return -1;

                    }
                }
                else
                {
                    strlcpy(nat_ip, nat_dst, MAX_IPV4_STR_LEN);
                }

                nat_port = strtol_wrapper(ndx+1, 0, MAX_PORT,
                        NO_EXIT_UPON_ERR, &is_err);
                if(is_err != FKO_SUCCESS)
                {
                    log_msg(LOG_INFO, "Invalid NAT port in SPA message");
                    free_acc_port_list(port_list);
                    return is_err;
                }
            }
            else
            {
                log_msg(LOG_INFO, "Invalid NAT IP in SPA message");
                free_acc_port_list(port_list);
                return -1;
            }
        }

    }

    /* Render every rule before the first firewall operation. */
    for (int pass = 0; pass < 2; ++pass) {
        int validate_only = pass == 0;
        ple = port_list;
        if (nat_request)
        {
            if(spadat->message_type == FKO_LOCAL_NAT_ACCESS_MSG
                    || spadat->message_type == FKO_CLIENT_TIMEOUT_LOCAL_NAT_ACCESS_MSG)
            {
                if (!ipt_rule(opts, NULL, 0, spadat->use_src_ip,
                    (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
                    fst_proto, nat_port, nat_ip, nat_port, in_chain, exp_ts,
                    now, validate_only, "local NAT", spadat->spa_message_remain))
                    goto incomplete;
            }
            else if(strlen(fwd_chain->to_chain))
            {
                /* FORWARD access rule
                */
                if (!forward_access_rule(opts, acc, fwd_chain, nat_ip,
                        nat_port, fst_proto, spadat, exp_ts, now, validate_only))
                    goto incomplete;
            }

            /* DNAT rule
            */
            if(strlen(dnat_chain->to_chain) && !acc->disable_dnat)
                if (!dnat_rule(opts, acc, dnat_chain, nat_ip,
                        nat_port, fst_proto, fst_port, spadat, exp_ts, now, validate_only))
                    goto incomplete;

            /* SNAT rule
            */
            if(acc->force_snat || strncasecmp(opts->config[CONF_ENABLE_IPT_SNAT], "Y", 1) == 0)
                if (!snat_rule(opts, acc, nat_ip, nat_port,
                        fst_proto, fst_port, spadat, exp_ts, now, validate_only))
                    goto incomplete;
        }
        else /* Non-NAT request - this is the typical case. */
        {
            /* Create an access command for each proto/port for the source ip.
            */
            while(ple != NULL)
            {
                if (!ipt_rule(opts, NULL, 0, spadat->use_src_ip,
                    (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
                    ple->proto, ple->port, NULL, NAT_ANY_PORT,
                    in_chain, exp_ts, now, validate_only, "access", spadat->spa_message_remain))
                    goto incomplete;

                /* We need to make a corresponding OUTPUT rule if out_chain target
                 * is not NULL.
                */
                if(strlen(out_chain->to_chain))
                {
                    if (!ipt_rule(opts, NULL, 1, spadat->use_src_ip,
                        (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
                        ple->proto, ple->port, NULL, NAT_ANY_PORT,
                        out_chain, exp_ts, now, validate_only, "OUTPUT", spadat->spa_message_remain))
                        goto incomplete;
                }
                ple = ple->next;
            }
        }

    }

    /* Done with the port list for access rules.
    */
    free_acc_port_list(port_list);

    return 0;

incomplete:
    log_msg(LOG_ERR, "Firewall request incomplete; inspect configured chains");
    free_acc_port_list(port_list);
    return -1;
}

/* Each write uses only the exact option tokens from a complete -S record.
 * The semantic parser validates a separate copy (it normalizes NAT fields). */
#define EXPIRY_LIST_BYTES (256U * 1024U)
#define EXPIRY_SPEC_BYTES 1024
#define EXPIRY_BATCH_LIMIT 8
#define EXPIRY_COMMAND_MS 15000

struct expiry_snapshot {
    char candidate[EXPIRY_SPEC_BYTES];
    int count;
    time_t earliest;
};

static enum expiry_status
read_expiry_snapshot(char *listing, const struct fw_chain *chain, time_t now,
        const char *previous, struct expiry_snapshot *snapshot)
{
    char *line = listing;
    int header = 0;
    memset(snapshot, 0, sizeof(*snapshot));
    while (*line) {
        char *end = strchr(line, '\n'), *op, *name, *extra;
        if (!end) return EXPIRY_INVALID_LIST;
        *end = '\0';
        if (iptables_token(&line, &op) != 1 || iptables_token(&line, &name) != 1 ||
                strcmp(name, chain->to_chain)) return EXPIRY_INVALID_LIST;
        if (!header) {
            if (strcmp(op, "-N") || iptables_token(&line, &extra) != 0) return EXPIRY_INVALID_LIST;
            header = 1;
        } else {
            if (strcmp(op, "-A") || !*line) return EXPIRY_INVALID_LIST;
            if (strstr(line, EXPIRE_COMMENT_PREFIX)) {
                struct iptables_rule rule;
                char copy[EXPIRY_SPEC_BYTES];
                unsigned int seconds;
                size_t prefix = strlen(EXPIRE_COMMENT_PREFIX);
                if (!iptables_format(copy, sizeof(copy), "%s", line))
                    return EXPIRY_SPEC_TOO_LONG;
                if (!iptables_parse_rule(copy, NULL, &rule)) return EXPIRY_INVALID_RULE;
                if (!strncmp(rule.comment, EXPIRE_COMMENT_PREFIX, prefix) &&
                        !strcmp(rule.target, chain->target)) {
                    if (!iptables_number(rule.comment + prefix, UINT32_MAX, &seconds) ||
                            seconds == 0 ||
                            (uint64_t)(time_t)seconds != seconds) return EXPIRY_INVALID_RULE;
                    /* Identical rules have no distinguishable instance ID. */
                    if (!strcmp(line, previous)) return EXPIRY_STILL_PRESENT;
                    if (!strcmp(line, snapshot->candidate)) return EXPIRY_DUPLICATE;
                    ++snapshot->count;
                    if ((time_t)seconds <= now && !snapshot->candidate[0])
                        strcpy(snapshot->candidate, line);
                    if (!snapshot->earliest || (time_t)seconds < snapshot->earliest)
                        snapshot->earliest = (time_t)seconds;
                }
            }
        }
        line = end + 1;
    }
    return header ? EXPIRY_COMPLETE : EXPIRY_INVALID_LIST;
}

static enum expiry_status
expire_chain(const fko_srv_options_t *opts, struct fw_chain *chain, time_t now)
{
    char previous[EXPIRY_SPEC_BYTES] = "";
    char *listing = malloc(EXPIRY_LIST_BYTES);
    enum expiry_status status;
    int delete_succeeded = 0;
    if (!listing) return EXPIRY_NO_MEMORY;
    for (unsigned int writes = 0; ; ++writes) {
        struct expiry_snapshot snapshot;
        char *argv[64] = {opts->fw_config->fw_command, "-w", "10",
            "-t", chain->table, "-S", chain->to_chain, NULL};
        if (!run_expiry_command(argv, listing, EXPIRY_LIST_BYTES, EXPIRY_COMMAND_MS)) {
            status = EXPIRY_LIST_UNAVAILABLE;
            break;
        }
        status = read_expiry_snapshot(listing, chain, now, previous, &snapshot);
        if (status != EXPIRY_COMPLETE) break;
        if (delete_succeeded)
            log_msg(LOG_INFO, "Removed expired rule from %s/%s: %s",
                    chain->table, chain->to_chain, previous);
        if (!snapshot.candidate[0] || writes == EXPIRY_BATCH_LIMIT) {
            chain->active_rules = snapshot.count;
            chain->next_expire = snapshot.earliest;
            if (snapshot.candidate[0]) status = EXPIRY_BATCH_PENDING;
            break;
        }
        strcpy(previous, snapshot.candidate);
        char *cursor = snapshot.candidate, *token;
        size_t argc = 7;
        int rc;
        argv[5] = "-D";
        while ((rc = iptables_token(&cursor, &token)) == 1) {
            if (argc + 1 >= sizeof(argv) / sizeof(argv[0])) break;
            argv[argc++] = token;
        }
        if (rc != 0) {
            status = EXPIRY_INVALID_ARGS;
            break;
        }
        argv[argc] = NULL;
        delete_succeeded = run_expiry_command(argv, listing, EXPIRY_LIST_BYTES, EXPIRY_COMMAND_MS);
        if (!delete_succeeded)
            log_msg(LOG_DEBUG, "Checking outcome of expired rule removal in %s/%s",
                    chain->table, chain->to_chain);
        /* Re-read after every attempt. A failed write followed by confirmed
         * absence is resolved. An unreadable chain or unchanged spec is not. */
    }
    free(listing);
    return status;
}

void
check_firewall_rules(const fko_srv_options_t * const opts, const int chk_rm_all)
{
    time_t now = time(NULL);
    if (now == (time_t)-1) return;
    for (int i = 0; i < NUM_FWKNOP_ACCESS_TYPES; ++i) {
        struct fw_chain *chain = &opts->fw_config->chain[i];
        if (!chain->table[0] || !chain->to_chain[0]) continue;
        if (!chk_rm_all && !chain->expiry_retry &&
                (chain->active_rules == 0 || chain->next_expire > now)) continue;
        enum expiry_status status = expire_chain(opts, chain, now);
        if (status != EXPIRY_COMPLETE && status != chain->expiry_retry) {
            static const char *const reason[] = {
                [EXPIRY_BATCH_PENDING] = "batch limit reached",
                [EXPIRY_NO_MEMORY] = "cannot allocate chain listing buffer",
                [EXPIRY_LIST_UNAVAILABLE] = "could not obtain a complete chain listing",
                [EXPIRY_INVALID_LIST] = "incomplete or malformed chain listing",
                [EXPIRY_SPEC_TOO_LONG] = "marked rule exceeds the specification buffer",
                [EXPIRY_INVALID_RULE] = "invalid marked rule or expiration timestamp",
                [EXPIRY_DUPLICATE] = "duplicate expired rule specification",
                [EXPIRY_STILL_PRESENT] = "rule still present after removal attempt",
                [EXPIRY_INVALID_ARGS] = "cannot build exact removal arguments"
            };
            log_msg(status == EXPIRY_BATCH_PENDING ? LOG_DEBUG : LOG_WARNING,
                    "Expiration pending in %s/%s: %s", chain->table, chain->to_chain,
                    reason[status]);
            if (status != EXPIRY_BATCH_PENDING)
                chain->expiry_warning_active = 1;
        } else if (status == EXPIRY_COMPLETE && chain->expiry_warning_active) {
            log_msg(LOG_INFO, "Expiration check recovered in %s/%s",
                    chain->table, chain->to_chain);
            chain->expiry_warning_active = 0;
        }
        chain->expiry_retry = status;
    }
}


int
validate_ipt_chain_conf(const char * const chain_str)
{
    int         j, rv  = 1;
    const char   *ndx  = chain_str;

    j = 1;
    while(*ndx != '\0')
    {
        if(*ndx == ',')
            j++;

        if(*ndx != '\0'
                && *ndx != ' '
                && *ndx != ','
                && *ndx != '_'
                && isalnum(*ndx) == 0)
        {
            rv = 0;
            break;
        }
        ndx++;
    }

    /* Sanity check - j should be the number of chain fields
     * (excluding the type).
    */
    if(j != FW_NUM_CHAIN_FIELDS)
        rv = 0;

    return rv;
}

#endif /* FIREWALL_IPTABLES */

/***EOF***/
