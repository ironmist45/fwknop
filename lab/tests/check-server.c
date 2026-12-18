#include <assert.h>
#include "../../server/fw_util_iptables.c"
static int commands, result;
void log_msg(int level, char *message, ...) { (void)level; (void)message; }
int run_extcmd(const char *cmd, char *output, size_t size, int stderr_flag,
        int timeout, int *status, const fko_srv_options_t *opts)
{
    (void)cmd; (void)output; (void)size; (void)stderr_flag; (void)timeout; (void)opts;
    ++commands;
    *status = 0;
    return result;
}
int main(void)
{
    fko_srv_options_t options = {0};
    struct fw_chain *chain = &fwc.chain[0];
    char tiny[4];
    char oversized[CMD_BUFSIZE + 1];
    options.fw_config = &fwc;
    strcpy(fwc.fw_command, "iptables");
    strcpy(chain->target, "ACCEPT");
    strcpy(chain->table, "filter");
    strcpy(chain->to_chain, "fixture");
    options.config[CONF_ENABLE_RULE_PREPEND] = "N";
    assert(iptables_format(tiny, sizeof(tiny), "%s", "abc"));
    assert(!iptables_format(tiny, sizeof(tiny), "%s", "abcd"));
    assert(ipt_rule(&options, NULL, 0, "192.0.2.1", IPT_ANY_IP, 6, 443,
            NULL, 0, chain, 123, 10, 1, "access", "tcp/443"));
    memset(oversized, 'x', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = 0;
    assert(!ipt_rule(&options, oversized, 0, NULL, NULL, 0, 0, NULL, 0,
            chain, 123, 10, 1, "access", "tcp/443"));
    assert(commands == 0);
    result = EXTCMD_EXECUTION_ERROR;
    assert(fw_dump_rules(&options) != 0 && commands == 1);
    options.config[CONF_FLUSH_IPT_AT_EXIT] = "N";
    assert(fw_cleanup(&options) == 0 && commands == 1);
    options.config[CONF_FLUSH_IPT_AT_EXIT] = "Y";
    assert(fw_cleanup(&options) != 0);
    puts("PASS listing, construction bounds, and cleanup");
    return 0;
}
