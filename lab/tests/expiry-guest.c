#include <stdarg.h>
#include "../../server/fw_util_iptables.c"
void log_msg(int level, char *message, ...)
{
    (void)level;
    va_list ap;
    va_start(ap, message);
    vfprintf(stderr, message, ap);
    va_end(ap);
    fputc('\n', stderr);
}
int main(int argc, char **argv)
{
    fko_srv_options_t opts = {0};
    struct fw_chain *chain = &fwc.chain[0];
    if (argc != 2 || !iptables_format(fwc.fw_command, sizeof(fwc.fw_command), "%s", argv[1]))
        return 2;
    opts.fw_config = &fwc;
    strcpy(chain->target, "ACCEPT");
    strcpy(chain->to_chain, "FWK_EXPIRY_TEST");
    strcpy(chain->table, "filter");
    return !(expire_chain(&opts, chain, 30) == EXPIRY_COMPLETE &&
            chain->active_rules == 1 && chain->next_expire == 60);
}
