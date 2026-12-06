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
struct m06_rule {
    char src[32], dst[32], proto[8], sport[8], dport[8];
    char target[CMD_BUFSIZE], comment[CMD_BUFSIZE];
    char nat[CMD_BUFSIZE], nat_kind[24];
    int transport, has_comment;
};

static int m06_format(char *, size_t, const char *, ...)
    __attribute__((format(printf, 3, 4)));

static int
m06_format(char *buf, size_t cap, const char *fmt, ...)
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
m06_token(char **cursor, char **token)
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
m06_number(const char *s, unsigned int max, unsigned int *value)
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
m06_address(char *out, size_t cap, const char *value)
{
    char ip[INET_ADDRSTRLEN], canonical[INET_ADDRSTRLEN];
    const char *slash = strchr(value, '/');
    size_t len = slash ? (size_t)(slash - value) : strlen(value);
    unsigned int prefix = 32;
    struct in_addr addr;
    uint32_t mask;
    if(len == 0 || len >= sizeof(ip) ||
            (slash && !m06_number(slash + 1, 32, &prefix))) return 0;
    memcpy(ip, value, len); ip[len] = '\0';
    if(inet_pton(AF_INET, ip, &addr) != 1) return 0;
    mask = prefix == 0 ? 0 : UINT32_MAX << (32 - prefix);
    addr.s_addr = htonl(ntohl(addr.s_addr) & mask);
    return inet_ntop(AF_INET, &addr, canonical, sizeof(canonical)) != NULL &&
        m06_format(out, cap, "%s/%u", canonical, prefix);
}

static int
m06_name(const char *s)
{
    if(!*s) return 0;
    for(; *s; s++)
        if(!isalnum((unsigned char)*s) && *s != '_' && *s != '-') return 0;
    return 1;
}

static int
m06_nat(char *out, size_t cap, const char *kind, char *value)
{
    char ip[32];
    char *colon;
    unsigned int port;
    if(strcmp(kind, "--to-ports") == 0)
        return m06_number(value, 65535, &port) && m06_format(out, cap, "%u", port);
    colon = strchr(value, ':');
    if(colon) *colon++ = '\0';
    if(strchr(value, '/') || !m06_address(ip, sizeof(ip), value)) return 0;
    if(colon)
        return m06_number(colon, 65535, &port) && m06_format(out, cap, "%s:%u", ip, port);
    return m06_format(out, cap, "%s", ip);
}

static int
m06_parse_rule(char *text, const char *table, struct m06_rule *r)
{
    char *key, *value;
    unsigned int n;
    unsigned int seen = 0, bit;
    int rc;
    memset(r, 0, sizeof(*r));
    strcpy(r->src, "0.0.0.0/0"); strcpy(r->dst, "0.0.0.0/0");
    strcpy(r->proto, "0");
    while((rc = m06_token(&text, &key)) == 1)
    {
        if(m06_token(&text, &value) != 1) return 0;
        bit = 0;
        if(strcmp(key, "-t") == 0 && table != NULL)
        {
            bit = 1U << 0;
            if(strcmp(value, table)) return 0;
        }
        else if(strcmp(key, "-s") == 0)
        {
            bit = 1U << 1;
            if(!m06_address(r->src, sizeof(r->src), value)) return 0;
        }
        else if(strcmp(key, "-d") == 0)
        {
            bit = 1U << 2;
            if(!m06_address(r->dst, sizeof(r->dst), value)) return 0;
        }
        else if(strcmp(key, "-p") == 0)
        {
            bit = 1U << 3;
            if(!strcmp(value, "tcp")) n = 6;
            else if(!strcmp(value, "udp")) n = 17;
            else if(!strcmp(value, "icmp")) n = 1;
            else if(!strcmp(value, "all")) n = 0;
            else if(!m06_number(value, 255, &n)) return 0;
            if(!m06_format(r->proto, sizeof(r->proto), "%u", n)) return 0;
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
            if(!m06_number(value, 65535, &n) ||
                    !m06_format(source ? r->sport : r->dport, sizeof(r->sport), "%u", n)) return 0;
        }
        else if(!strcmp(key, "--comment"))
        {
            bit = 1U << 8;
            if(!m06_format(r->comment, sizeof(r->comment), "%s", value)) return 0;
        }
        else if(!strcmp(key, "-j"))
        {
            bit = 1U << 9;
            if(!m06_name(value) || !m06_format(r->target, sizeof(r->target), "%s", value)) return 0;
        }
        else if(!strcmp(key, "--to-source") || !strcmp(key, "--to-destination") || !strcmp(key, "--to-ports"))
        {
            bit = 1U << 10;
            if(!m06_format(r->nat_kind, sizeof(r->nat_kind), "%s", key) ||
                    !m06_nat(r->nat, sizeof(r->nat), key, value)) return 0;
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
m06_same_rule(const struct m06_rule *a, const struct m06_rule *b)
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
m06_listing(char *listing, const char *chain, const struct m06_rule *expected,
        int user_only, int *count)
{
    char *line = listing, *end, *op, *name, *policy, *extra;
    struct m06_rule actual;
    int found = 0, header = 0, unknown = 0;
    *count = 0;
    while(*line)
    {
        end = strchr(line, '\n');
        if(!end) return -1;
        *end = '\0';
        if(m06_token(&line, &op) != 1 || m06_token(&line, &name) != 1 || strcmp(name, chain)) return -1;
        if(!header)
        {
            if(!strcmp(op, "-N")) { if(m06_token(&line, &extra) != 0) return -1; }
            else if(!user_only && !strcmp(op, "-P"))
            {
                if(m06_token(&line, &policy) != 1 ||
                        (strcmp(policy,"ACCEPT") && strcmp(policy,"DROP")) ||
                        m06_token(&line, &extra) != 0) return -1;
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
                if(m06_token(&line, &extra) != 1) return -1;
            }
            else if(!m06_parse_rule(line, NULL, &actual)) unknown = 1;
            else if(m06_same_rule(&actual, expected)) found = 1;
        }
        line = end + 1;
    }
    if(!header || unknown) return -1;
    return found;
}

static int
m06_list_search(const fko_srv_options_t *opts, const char *table,
        const char *chain, const char *rule, int user_only, int *count)
{
    struct m06_rule expected;
    char copy[CMD_BUFSIZE];
    int res;
    if(rule && (!m06_format(copy, sizeof(copy), "%s", rule) ||
                !m06_parse_rule(copy, table, &expected))) goto unknown;
    zero_cmd_buffers();
    if(!m06_format(cmd_buf, CMD_BUFSIZE-1, "%s -t %s -S %s",
                opts->fw_config->fw_command, table, chain)) goto unknown;
    res = run_extcmd(cmd_buf, cmd_out, sizeof(cmd_out), WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(!EXTCMD_NOERROR(res,pid_status)) goto unknown;
    res = m06_listing(cmd_out, chain, rule ? &expected : NULL, user_only, count);
    if(res >= 0) return res;
unknown:
    log_msg(LOG_ERR, "M06 rule search unconfirmed in %s/%s", table, chain);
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
        rule_exists = m06_list_search(opts, fwc->table, fwc->to_chain, rule, 1, &count);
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

enum m06_capability { M06_UNKNOWN, M06_SUPPORTED, M06_UNSUPPORTED, M06_FAILED };

static int
m06_quiet_command(const fko_srv_options_t *opts, const char *command)
{
    int res;
    memset(err_buf, 0, sizeof(err_buf));
    res = run_extcmd(command, err_buf, sizeof(err_buf), WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
    if(EXTCMD_NOERROR(res, pid_status) && !err_buf[0]) return 1;
    log_msg(LOG_ERR, "M06 command outcome unconfirmed: %s (result=%d status=%d): %s",
            command, res, pid_status, err_buf);
    return 0;
}

static enum m06_capability
m06_probe(const fko_srv_options_t *opts, int comment)
{
    unsigned char random[8];
    FILE *fp;
    char chain[24], rule[CMD_BUFSIZE];
    char create[CMD_BUFSIZE], add[CMD_BUFSIZE], check[CMD_BUFSIZE];
    char del[CMD_BUFSIZE], remove[CMD_BUFSIZE], list[CMD_BUFSIZE], absent[CMD_BUFSIZE];
    const char *spec = comment ? "-m comment --comment __TMPCOMMENT__ -j RETURN" : "-j RETURN";
    const char *fw = opts->fw_config->fw_command;
    struct m06_rule expected;
    char copy[CMD_BUFSIZE];
    int count, result, verified = 0, rc;
    fp = fopen("/dev/urandom", "rb");
    if(!fp)
    {
        log_msg(LOG_ERR, "M06 probe: random source unavailable");
        return M06_FAILED;
    }
    count = (fread(random, 1, sizeof(random), fp) == sizeof(random));
    if(fclose(fp) != 0 || !count)
    {
        log_msg(LOG_ERR, "M06 probe: random source read/close failed");
        return M06_FAILED;
    }
    if(!m06_format(chain,sizeof(chain),"FKP_%02x%02x%02x%02x%02x%02x%02x%02x",
                (unsigned int)random[0],(unsigned int)random[1],(unsigned int)random[2],(unsigned int)random[3],
                (unsigned int)random[4],(unsigned int)random[5],(unsigned int)random[6],(unsigned int)random[7]) ||
       !m06_format(rule,sizeof(rule),"-t filter %s",spec) ||
       !m06_format(copy,sizeof(copy),"%s",rule) || !m06_parse_rule(copy,"filter",&expected) ||
       !m06_format(create,CMD_BUFSIZE-1,"%s -t filter -N %s",fw,chain) ||
       !m06_format(add,CMD_BUFSIZE-1,"%s -t filter -A %s %s",fw,chain,spec) ||
       !m06_format(check,CMD_BUFSIZE-1,"%s -t filter -C %s %s",fw,chain,spec) ||
       !m06_format(del,CMD_BUFSIZE-1,"%s -t filter -D %s %s",fw,chain,spec) ||
       !m06_format(remove,CMD_BUFSIZE-1,"%s -t filter -X %s",fw,chain) ||
       !m06_format(list,CMD_BUFSIZE-1,"%s -t filter -S %s",fw,chain) ||
       !m06_format(absent,CMD_BUFSIZE-1,"%s -t filter -L %s -n",fw,chain)) return M06_FAILED;
    /* No adoption on collision or uncertain create; no positional deletion,
     * flush or jump. A successful create only establishes limited ownership. */
    if(!m06_quiet_command(opts,create))
    {
        log_msg(LOG_ERR,"M06 probe: ownership not established for filter/%s; no cleanup attempted",chain);
        return M06_UNKNOWN;
    }
    if(!m06_quiet_command(opts,add)) goto unresolved;
    /* -C is the capability under test, not a prerequisite for comment.
     * Use -S to independently confirm the exact owned rule for both probes. */
    if(!comment) verified = m06_quiet_command(opts,check);
    else verified = 1;
    memset(cmd_out,0,sizeof(cmd_out));
    rc = run_extcmd(list,cmd_out,sizeof(cmd_out),WANT_STDERR,NO_TIMEOUT,&pid_status,opts);
    if(!EXTCMD_NOERROR(rc,pid_status)) goto unresolved;
    result = m06_listing(cmd_out,chain,&expected,1,&count);
    if(result != 1 || count != 1) goto unresolved;
    if(!m06_quiet_command(opts,del)) goto unresolved;
    /* -X cannot remove a nonempty or referenced chain. Never flush it. */
    if(!m06_quiet_command(opts,remove)) goto unresolved;
    memset(err_buf,0,sizeof(err_buf));
    rc = run_extcmd(absent,err_buf,sizeof(err_buf),WANT_STDERR,NO_TIMEOUT,&pid_status,opts);
    if(!ipt_expected_failure(rc,pid_status,err_buf,
                "iptables: No chain/target/match by that name.\n")) goto unresolved;
    return verified ? M06_SUPPORTED : M06_UNKNOWN;
unresolved:
    log_msg(LOG_ERR,"M06 probe: unresolved scratch chain filter/%s; no broad cleanup",chain);
    return M06_FAILED;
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
    if(!m06_format(rule,CMD_BUFSIZE-1,"-t %s -j %s",chain->table,chain->to_chain)) return -1;
    return m06_list_search(opts,chain->table,chain->from_chain,rule,0,&count);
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
            snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_LIST_ALL_RULES_ARGS,
                opts->fw_config->fw_command,
                ch[i].table
            );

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
            snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_LIST_RULES_ARGS,
                opts->fw_config->fw_command,
                ch[i].table,
                ch[i].to_chain
            );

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
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_DEL_RULE_ARGS,
            fwc.fw_command,
            opts->config[CONF_NFQ_TABLE],
            "INPUT",
            1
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

/* Configured pre-init cleanup only; shutdown cleanup remains M07. */
static int
m06_preinit_cleanup(const fko_srv_options_t *opts)
{
    int i, target, jump, tries;
    char del[CMD_BUFSIZE], flush[CMD_BUFSIZE], remove[CMD_BUFSIZE];
    for(i=0; i<NUM_FWKNOP_ACCESS_TYPES; i++)
    {
        const struct fw_chain *c = &fwc.chain[i];
        if(!c->target[0]) continue;
        if(!m06_format(del,CMD_BUFSIZE-1,"%s " IPT_DEL_JUMP_RULE_ARGS,fwc.fw_command,c->table,c->from_chain,c->to_chain) ||
           !m06_format(flush,CMD_BUFSIZE-1,"%s " IPT_FLUSH_CHAIN_ARGS,fwc.fw_command,c->table,c->to_chain) ||
           !m06_format(remove,CMD_BUFSIZE-1,"%s " IPT_DEL_CHAIN_ARGS,fwc.fw_command,c->table,c->to_chain)) return 0;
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
                    m06_list_search(opts,c->table,c->to_chain,NULL,1,&count) != 0) return 0;
        }
        for(tries=0; tries<CMD_LOOP_TRIES; tries++)
        {
            jump = jump_rule_exists(opts,i);
            if(jump < 0) return 0;
            if(jump == 0) break;
            if(!m06_quiet_command(opts,del)) return 0;
        }
        if(jump_rule_exists(opts,i) != 0) return 0;
        if(!m06_quiet_command(opts,flush) || !m06_quiet_command(opts,remove) ||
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

    if(ndx != NULL)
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
        if(m06_probe(opts,0) != M06_SUPPORTED) goto failed;
        have_ipt_chk_support = 1;
    }
    if(strncasecmp(opts->config[CONF_ENABLE_IPT_COMMENT_CHECK],"Y",1) == 0 &&
            m06_probe(opts,1) != M06_SUPPORTED) goto failed;
    if(strncasecmp(opts->config[CONF_FLUSH_IPT_AT_INIT],"Y",1) == 0)
    {
#if USE_LIBNETFILTER_QUEUE
        if(opts->enable_nfq_capture ||
                strncasecmp(opts->config[CONF_ENABLE_NFQ_CAPTURE],"Y",1) == 0)
            delete_all_chains(opts); /* deferred profile */
        else
#endif
        if(!m06_preinit_cleanup(opts)) goto failed;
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
    log_msg(LOG_ERR,"M06 firewall initialization not confirmed; state may be partially changed; inspect before retry");
    return 0;
}

int
fw_cleanup(const fko_srv_options_t * const opts)
{
    if(strncasecmp(opts->config[CONF_FLUSH_IPT_AT_EXIT], "N", 1) == 0
            && opts->fw_flush == 0)
        return(0);

    delete_all_chains(opts);
    return(0);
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

static void
ipt_rule(const fko_srv_options_t * const opts,
        const char * const complete_rule_buf,
        const char * const fw_rule_macro,
        const char * const srcip,
        const char * const dstip,
        const unsigned int proto,
        const unsigned int port,
        const char * const nat_ip,
        const unsigned int nat_port,
        struct fw_chain * const chain,
        const unsigned int exp_ts,
        const time_t now,
        const char * const msg,
        const char * const access_msg)
{
    char rule_buf[CMD_BUFSIZE] = {0};
    int n;

    if(complete_rule_buf != NULL && complete_rule_buf[0] != 0x0)
    {
        if(strlcpy(rule_buf, complete_rule_buf, CMD_BUFSIZE-1) >= CMD_BUFSIZE-1)
            return;
    }
    else
    {
        memset(rule_buf, 0, CMD_BUFSIZE);

        n = snprintf(rule_buf, CMD_BUFSIZE-1, fw_rule_macro,
            chain->table,
            proto,
            srcip,
            dstip,
            port,
            exp_ts,
            chain->target
        );
        if(n < 0 || (size_t)n >= CMD_BUFSIZE-1)
            return;
    }

    /* Check to make sure that the chain and jump rule exist
    */
    if(mk_chain(opts, chain->type) != 0)
    {
        log_msg(LOG_ERR, "Firewall chain readiness not confirmed");
        return;
    }

    if(rule_exists(opts, chain, rule_buf, proto, srcip,
                dstip, port, nat_ip, nat_port, exp_ts) == 0)
    {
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
    }

    return;
}

static void forward_access_rule(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc,
        struct fw_chain * const fwd_chain,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int fst_proto,
        const unsigned int fst_port,
        spa_data_t * const spadat,
        const unsigned int exp_ts,
        const time_t now)
{
    char   rule_buf[CMD_BUFSIZE] = {0};

    log_msg(LOG_DEBUG,
            "forward_access_rule() forward_all: %d, nat_ip: %s, nat_port: %d",
            acc->forward_all, nat_ip, nat_port);

    memset(rule_buf, 0, CMD_BUFSIZE);
    if(acc->forward_all)
    {

        snprintf(rule_buf, CMD_BUFSIZE-1, IPT_FWD_ALL_RULE_ARGS,
            fwd_chain->table,
            spadat->use_src_ip,
            exp_ts,
            fwd_chain->target
        );

        /* Make a global ACCEPT rule for all ports/protocols
        */
        ipt_rule(opts, rule_buf, NULL, spadat->use_src_ip,
            NULL, ANY_PROTO, ANY_PORT, NULL, NAT_ANY_PORT,
            fwd_chain, exp_ts, now, "FORWARD ALL", "*/*");
    }
    else
    {
        snprintf(rule_buf, CMD_BUFSIZE-1, IPT_FWD_RULE_ARGS,
            fwd_chain->table,
            fst_proto,
            spadat->use_src_ip,
            nat_port,
            exp_ts,
            fwd_chain->target
        );
        /* Make the FORWARD access rule
        */
        ipt_rule(opts, rule_buf, NULL, spadat->use_src_ip,
            NULL, fst_proto, nat_port, NULL, NAT_ANY_PORT,
            fwd_chain, exp_ts, now, "FORWARD", spadat->spa_message_remain);
    }
    return;
}

static void dnat_rule(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc,
        struct fw_chain * const dnat_chain,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int fst_proto,
        const unsigned int fst_port,
        spa_data_t * const spadat,
        const unsigned int exp_ts,
        const time_t now)
{
    char   rule_buf[CMD_BUFSIZE] = {0};

    log_msg(LOG_DEBUG, "dnat_rule() forward_all: %d, nat_ip: %s, nat_port: %d",
            acc->forward_all, nat_ip, nat_port);

    if(acc->forward_all)
    {
        memset(rule_buf, 0, CMD_BUFSIZE);

        snprintf(rule_buf, CMD_BUFSIZE-1, IPT_DNAT_ALL_RULE_ARGS,
            dnat_chain->table,
            spadat->use_src_ip,
            (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
            exp_ts,
            dnat_chain->target,
            nat_ip
        );

        /* Make a global DNAT rule for all ports/protocols
        */
        ipt_rule(opts, rule_buf, NULL, spadat->use_src_ip,
            NULL, ANY_PROTO, ANY_PORT, NULL, NAT_ANY_PORT,
            dnat_chain, exp_ts, now, "DNAT ALL", "*/*");
    }
    else
    {
        memset(rule_buf, 0, CMD_BUFSIZE);

        snprintf(rule_buf, CMD_BUFSIZE-1, IPT_DNAT_RULE_ARGS,
            dnat_chain->table,
            fst_proto,
            spadat->use_src_ip,
            (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
            fst_port,
            exp_ts,
            dnat_chain->target,
            nat_ip,
            nat_port
        );

        ipt_rule(opts, rule_buf, NULL, spadat->use_src_ip,
            (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
            fst_proto, fst_port, nat_ip, nat_port, dnat_chain, exp_ts, now,
            "DNAT", spadat->spa_message_remain);
    }
    return;
}

static void snat_rule(const fko_srv_options_t * const opts,
        const acc_stanza_t * const acc,
        const char * const nat_ip,
        const unsigned int nat_port,
        const unsigned int fst_proto,
        const unsigned int fst_port,
        spa_data_t * const spadat,
        const unsigned int exp_ts,
        const time_t now)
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
        snprintf(snat_target, SNAT_TARGET_BUFSIZE-1, " ");

        /* Add SNAT or MASQUERADE rules.
        */
        if(acc->force_snat && acc->force_snat_ip != NULL && is_valid_ipv4_addr(acc->force_snat_ip, strlen(acc->force_snat_ip)))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            snprintf(snat_target, SNAT_TARGET_BUFSIZE-1,
                "--to-source %s", acc->force_snat_ip);
        }
        else if((opts->config[CONF_SNAT_TRANSLATE_IP] != NULL)
            && is_valid_ipv4_addr(opts->config[CONF_SNAT_TRANSLATE_IP], strlen(opts->config[CONF_SNAT_TRANSLATE_IP])))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            snprintf(snat_target, SNAT_TARGET_BUFSIZE-1,
                "--to-source %s", opts->config[CONF_SNAT_TRANSLATE_IP]);
        }

        memset(rule_buf, 0, CMD_BUFSIZE);

        snprintf(rule_buf, CMD_BUFSIZE-1, IPT_SNAT_ALL_RULE_ARGS,
            snat_chain->table,
            spadat->use_src_ip,
            exp_ts,
            snat_chain->target,
            snat_target
        );

        ipt_rule(opts, rule_buf, NULL, spadat->use_src_ip,
            NULL, ANY_PROTO, ANY_PORT, NULL, NAT_ANY_PORT,
            snat_chain, exp_ts, now, "SNAT ALL", "*/*");
    }
    else
    {
        /* Add SNAT or MASQUERADE rules.
        */
        if(acc->force_snat && acc->force_snat_ip != NULL && is_valid_ipv4_addr(acc->force_snat_ip, strlen(acc->force_snat_ip)))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            snprintf(snat_target, SNAT_TARGET_BUFSIZE-1,
                "--to-source %s", acc->force_snat_ip);
        }
        else if(acc->force_snat && acc->force_masquerade)
        {
            /* Using MASQUERADE */
            snat_chain = &(opts->fw_config->chain[IPT_MASQUERADE_ACCESS]);
            snprintf(snat_target, SNAT_TARGET_BUFSIZE-1,
                "--to-ports %i", fst_port);
        }
        else if((opts->config[CONF_SNAT_TRANSLATE_IP] != NULL)
            && is_valid_ipv4_addr(opts->config[CONF_SNAT_TRANSLATE_IP], strlen(opts->config[CONF_SNAT_TRANSLATE_IP])))
        {
            /* Using static SNAT */
            snat_chain = &(opts->fw_config->chain[IPT_SNAT_ACCESS]);
            snprintf(snat_target, SNAT_TARGET_BUFSIZE-1,
                "--to-source %s", opts->config[CONF_SNAT_TRANSLATE_IP]);
        }
        else
        {
            /* Using MASQUERADE */
            snat_chain = &(opts->fw_config->chain[IPT_MASQUERADE_ACCESS]);
            snprintf(snat_target, SNAT_TARGET_BUFSIZE-1,
                "--to-ports %i", fst_port);
        }

        memset(rule_buf, 0, CMD_BUFSIZE);

        snprintf(rule_buf, CMD_BUFSIZE-1, IPT_SNAT_RULE_ARGS,
            snat_chain->table,
            fst_proto,
            nat_ip,
            nat_port,
            exp_ts,
            snat_chain->target,
            snat_target
        );

        ipt_rule(opts, rule_buf, NULL, spadat->use_src_ip,
                NULL, fst_proto, nat_port, nat_ip, nat_port,
                snat_chain, exp_ts, now, "SNAT",
                spadat->spa_message_remain);
    }
    return;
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
    int             res = 0, is_err;
    size_t          str_len;
    time_t          now;
    unsigned int    exp_ts;

    /* Parse and expand our access message.
    */
    if(expand_acc_port_list(&port_list, spadat->spa_message_remain) != 1)
    {
        /* technically we would already have exited with an error if there were
         * any memory allocation errors (see the add_port_list() function), but
         * for completeness...
        */
        free_acc_port_list(port_list);
        return res;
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
    time(&now);
    exp_ts = now + spadat->fw_access_timeout;

    /* deal with SPA packets that themselves request a NAT operation
    */
    if(spadat->message_type == FKO_LOCAL_NAT_ACCESS_MSG
      || spadat->message_type == FKO_CLIENT_TIMEOUT_LOCAL_NAT_ACCESS_MSG
      || spadat->message_type == FKO_NAT_ACCESS_MSG
      || spadat->message_type == FKO_CLIENT_TIMEOUT_NAT_ACCESS_MSG
      || acc->force_nat)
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
                            return res;
                        }
                        if (ipv4_resolve(nat_dst, nat_ip) == 0)
                        {
                            log_msg(LOG_INFO, "Resolved NAT IP in SPA message");
                        }
                        else
                        {
                            log_msg(LOG_INFO, "Unable to resolve Hostname in NAT SPA message");
                            free_acc_port_list(port_list);
                            return res;
                        }
                    }
                    else
                    {
                        log_msg(LOG_INFO, "Received Hostname in NAT SPA message, but hostname is disabled.");
                        free_acc_port_list(port_list);
                        return res;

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
                    res = is_err;
                    return res;
                }
            }
            else
            {
                log_msg(LOG_INFO, "Invalid NAT IP in SPA message");
                free_acc_port_list(port_list);
                return res;
            }
        }

        if(spadat->message_type == FKO_LOCAL_NAT_ACCESS_MSG
                || spadat->message_type == FKO_CLIENT_TIMEOUT_LOCAL_NAT_ACCESS_MSG)
        {
            ipt_rule(opts, NULL, IPT_RULE_ARGS, spadat->use_src_ip,
                (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
                fst_proto, nat_port, nat_ip, nat_port, in_chain, exp_ts,
                now, "local NAT", spadat->spa_message_remain);
        }
        else if(strlen(fwd_chain->to_chain))
        {
            /* FORWARD access rule
            */
            forward_access_rule(opts, acc, fwd_chain, nat_ip,
                    nat_port, fst_proto, fst_port, spadat, exp_ts, now);
        }

        /* DNAT rule
        */
        if(strlen(dnat_chain->to_chain) && !acc->disable_dnat)
            dnat_rule(opts, acc, dnat_chain, nat_ip,
                    nat_port, fst_proto, fst_port, spadat, exp_ts, now);

        /* SNAT rule
        */
        if(acc->force_snat || strncasecmp(opts->config[CONF_ENABLE_IPT_SNAT], "Y", 1) == 0)
            snat_rule(opts, acc, nat_ip, nat_port,
                    fst_proto, fst_port, spadat, exp_ts, now);
    }
    else /* Non-NAT request - this is the typical case. */
    {
        /* Create an access command for each proto/port for the source ip.
        */
        while(ple != NULL)
        {
            ipt_rule(opts, NULL, IPT_RULE_ARGS, spadat->use_src_ip,
                (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
                ple->proto, ple->port, NULL, NAT_ANY_PORT,
                in_chain, exp_ts, now, "access", spadat->spa_message_remain);

            /* We need to make a corresponding OUTPUT rule if out_chain target
             * is not NULL.
            */
            if(strlen(out_chain->to_chain))
            {
                ipt_rule(opts, NULL, IPT_OUT_RULE_ARGS, spadat->use_src_ip,
                    (fwc.use_destination ? spadat->pkt_destination_ip : IPT_ANY_IP),
                    ple->proto, ple->port, NULL, NAT_ANY_PORT,
                    out_chain, exp_ts, now, "OUTPUT", spadat->spa_message_remain);
            }
            ple = ple->next;
        }
    }

    /* Done with the port list for access rules.
    */
    free_acc_port_list(port_list);

    return(res);
}

static void
rm_expired_rules(const fko_srv_options_t * const opts,
        const char * const ipt_output_buf,
        char *ndx, struct fw_chain *ch, int cpos, time_t now)
{
    char        exp_str[12]     = {0};
    char        rule_num_str[6] = {0};
    char        *rn_start, *rn_end, *tmp_mark;
    size_t      rule_num_len;

    int         res, is_err, rn_offset=0, rule_num;
    time_t      rule_exp, min_exp = 0;

    /* walk the list and process rules as needed.
    */
    while (ndx != NULL) {
        /* Jump forward and extract the timestamp
        */
        ndx += strlen(EXPIRE_COMMENT_PREFIX);

        /* remember this spot for when we look for the next
         * rule.
        */
        tmp_mark = ndx;

        strlcpy(exp_str, ndx, sizeof(exp_str));
        if (strchr(exp_str, '*') != NULL)
            strchr(exp_str, '*')[0] = '\0';

        chop_spaces(exp_str);
        if(!is_digits(exp_str))
        {
            /* go to the next rule if it exists
            */
            ndx = strstr(tmp_mark, EXPIRE_COMMENT_PREFIX);
            continue;
        }

        rule_exp = (time_t)atoll(exp_str);

        if(rule_exp <= now)
        {
            /* Backtrack and get the rule number and delete it.
            */
            rn_start = ndx;
            while(rn_start > ipt_output_buf)
            {
                rn_start--;
                if(*rn_start == '\n')
                    break;
            }

            if(*rn_start != '\n')
            {
                log_msg(LOG_ERR,
                    "Rule parse error while finding rule line start in chain %i",
                    cpos);
                /* No deletion was confirmed; keep accounting and retry time. */
                return;
            }
            rn_start++;

            rn_end = strchr(rn_start, ' ');
            if(rn_end == NULL || rn_end <= rn_start || rn_end >= ndx
                    || (size_t)(rn_end - rn_start) >= sizeof(rule_num_str)
                    || memchr(rn_start, '\n', (size_t)(rn_end - rn_start)) != NULL)
            {
                log_msg(LOG_ERR,
                    "Rule parse error while finding rule number in chain %i",
                    cpos);
                return;
            }

            rule_num_len = (size_t)(rn_end - rn_start);
            memcpy(rule_num_str, rn_start, rule_num_len);
            rule_num_str[rule_num_len] = '\0';

            rule_num = strtol_wrapper(rule_num_str, rn_offset, RCHK_MAX_IPT_RULE_NUM,
                    NO_EXIT_UPON_ERR, &is_err);
            if(is_err != FKO_SUCCESS)
            {
                log_msg(LOG_ERR,
                    "Rule parse error while finding rule number in chain %i",
                    cpos);
                return;
            }

            zero_cmd_buffers();

            snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_DEL_RULE_ARGS,
                opts->fw_config->fw_command,
                ch[cpos].table,
                ch[cpos].to_chain,
                rule_num - rn_offset /* account for position of previously
                                        deleted rule with rn_offset */
            );

            res = run_extcmd(cmd_buf, err_buf, CMD_BUFSIZE,
                    WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
            chop_newline(err_buf);

            log_msg(LOG_DEBUG, "rm_expired_rules() CMD: '%s' (res: %d, err: %s)",
                cmd_buf, res, err_buf);

            if(EXTCMD_IS_SUCCESS(res))
            {
                log_msg(LOG_INFO, "Removed rule %s from %s with expire time of %u",
                    rule_num_str, ch[cpos].to_chain, rule_exp
                );

                rn_offset++;

                if (ch[cpos].active_rules > 0)
                    ch[cpos].active_rules--;
            }
            else
                log_msg(LOG_ERR, "rm_expired_rules() Error %i from cmd:'%s': %s",
                        res, cmd_buf, err_buf);

        }
        else
        {
            /* Track the minimum future rule expire time.
            */
            min_exp = (min_exp < rule_exp) ? min_exp : rule_exp;
        }

        /* Push our tracking index forward beyond (just processed) _exp_
         * string so we can continue to the next rule in the list.
        */
        ndx = strstr(tmp_mark, EXPIRE_COMMENT_PREFIX);
    }

    /* Set the next pending expire time accordingly. 0 if there are no
     * more rules, or whatever the next expected (min_exp) time will be.
    */
    if(ch[cpos].active_rules < 1)
        ch[cpos].next_expire = 0;
    else if(min_exp)
        ch[cpos].next_expire = min_exp;

    return;
}

/* Iterate over the configure firewall access chains and purge expired
 * firewall rules.
*/
void
check_firewall_rules(const fko_srv_options_t * const opts,
        const int chk_rm_all)
{
    char            *ndx;
    char            ipt_output_buf[STANDARD_CMD_OUT_BUFSIZE] = {0};

    int             i, res;
    time_t          now;

    struct fw_chain *ch = opts->fw_config->chain;

    time(&now);

    /* Iterate over each chain and look for active rules to delete.
    */
    for(i=0; i < NUM_FWKNOP_ACCESS_TYPES; i++)
    {
        /* If there are no active rules or we have not yet
         * reached our expected next expire time, continue.
        */
        if(!chk_rm_all && (ch[i].active_rules == 0 || ch[i].next_expire > now))
            continue;

        if(ch[i].table[0] == '\0' || ch[i].to_chain[i] == '\0')
            continue;

        zero_cmd_buffers();
        memset(ipt_output_buf, 0x0, STANDARD_CMD_OUT_BUFSIZE);

        /* Get the current list of rules for this chain and delete
         * any that have expired. Note that chk_rm_all puts us in
         * garbage collection mode, and allows any rules that have
         * been manually added (potentially by a program separate
         * from fwknopd) to take advantage of fwknopd's timeout
         * mechanism.
        */
        snprintf(cmd_buf, CMD_BUFSIZE-1, "%s " IPT_LIST_RULES_ARGS,
            opts->fw_config->fw_command,
            ch[i].table,
            ch[i].to_chain
        );

        res = run_extcmd(cmd_buf, ipt_output_buf, STANDARD_CMD_OUT_BUFSIZE,
                WANT_STDERR, NO_TIMEOUT, &pid_status, opts);
        chop_newline(ipt_output_buf);

        log_msg(LOG_DEBUG,
            "check_firewall_rules() CMD: '%s' (res: %d, ipt_output_buf: %s)",
            cmd_buf, res, ipt_output_buf);

        if(!EXTCMD_IS_SUCCESS(res))
        {
            log_msg(LOG_ERR,
                    "check_firewall_rules() Error %i from cmd:'%s': %s",
                    res, cmd_buf, ipt_output_buf);
            continue;
        }

        log_msg(LOG_DEBUG, "RES=%i, CMD_BUF: %s\nRULES LIST: %s",
                res, cmd_buf, ipt_output_buf);

        ndx = strstr(ipt_output_buf, EXPIRE_COMMENT_PREFIX);
        if(ndx == NULL)
        {
            /* we did not find a candidate rule to expire
            */
            log_msg(LOG_DEBUG,
                "Did not find expire comment in rules list %i", i);

            if (ch[i].active_rules > 0)
                ch[i].active_rules--;

            continue;
        }

        rm_expired_rules(opts, ipt_output_buf, ndx, ch, i, now);
    }

    return;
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
