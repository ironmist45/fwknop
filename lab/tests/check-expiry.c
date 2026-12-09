#include <assert.h>
#include "../../server/fw_util_iptables.c"

#define SPEC(ip, ts) "-s " ip "/32 -p tcp -m tcp --dport 443 -m comment --comment \"_exp_" ts "\" -j ACCEPT"
#define EXPIRED SPEC("192.0.2.1","20")
#define NEIGHBOR SPEC("192.0.2.2","60")
#define RULE(s) "-A fixture " s "\n"
#define HEADER "-N fixture\n"
enum scenario { INSERT, GONE, STILL_PRESENT, BAD_READ, UNVERIFIED_SUCCESS, DUPLICATE, MALFORMED, NAT, BURST };
static enum scenario mode;
static unsigned reads, writes;
static const char **expected_tokens;
static const char *table;
static unsigned removals_logged;
void log_msg(int level, char *message, ...)
{
    if (level != LOG_INFO) return;
    char line[2048];
    va_list args;
    va_start(args, message);
    vsnprintf(line, sizeof(line), message, args);
    va_end(args);
    char prefix[128];
    snprintf(prefix, sizeof(prefix), "Removed expired rule from %s/fixture: ", table);
    assert(strncmp(line, prefix, strlen(prefix)) == 0);
    if (mode == INSERT) assert(strcmp(line + strlen(prefix), EXPIRED) == 0);
    ++removals_logged;
}

int run_expiry_command(char *const argv[], char *output, size_t capacity, int timeout)
{
    assert(!strcmp(argv[1], "-w") && !strcmp(argv[2], "10") && !strcmp(argv[3], "-t"));
    assert(!strcmp(argv[4], table) && !strcmp(argv[6], "fixture") && timeout == 15000);
    if (mode == BURST) {
        if (!strcmp(argv[5], "-D")) {
            char ip[24];
            snprintf(ip, sizeof(ip), "192.0.2.%u/32", writes + 1);
            assert(!strcmp(argv[7], "-s") && !strcmp(argv[8], ip));
            ++writes;
        } else {
            assert(!strcmp(argv[5], "-S"));
            size_t used = (size_t)snprintf(output, capacity, "%s", HEADER);
            for (unsigned i = writes + 1; i <= EXPIRY_BATCH_LIMIT + 1; ++i) {
                int n = snprintf(output + used, capacity - used,
                        "-A fixture -s 192.0.2.%u/32 -m comment --comment _exp_20 -j ACCEPT\n", i);
                assert(n > 0 && (size_t)n < capacity - used);
                used += (size_t)n;
            }
        }
        return 1;
    }
    if (!strcmp(argv[5], "-D")) {
        assert(reads == 1 && writes++ == 0);
        size_t i = 0;
        for (; expected_tokens[i]; ++i) assert(!strcmp(argv[7+i], expected_tokens[i]));
        assert(argv[7+i] == NULL);
        /* A writer inserted an unmarked rule at the former index, or already
         * removed the victim. Only the complete argv above selects the victim. */
        return mode == INSERT || mode == NAT || mode == UNVERIFIED_SUCCESS;
    }
    assert(!strcmp(argv[5], "-S") && argv[7] == NULL);
    ++reads;
    const char *text = HEADER RULE(EXPIRED) RULE(NEIGHBOR);
    if (mode == NAT) text = writes ? HEADER :
        HEADER RULE("-p tcp -m tcp --dport 443 -m comment --comment _exp_20 -j DNAT --to-destination 192.0.2.1:8080");
    if (mode == DUPLICATE) text = HEADER RULE(EXPIRED) RULE(EXPIRED);
    if (mode == MALFORMED) text = HEADER RULE(EXPIRED) "-A fixture -j DROP";
    if (writes && (mode == BAD_READ || mode == UNVERIFIED_SUCCESS)) return 0;
    if (writes && (mode == INSERT || mode == GONE))
        text = HEADER RULE("-j DROP") RULE(NEIGHBOR);
    assert(snprintf(output, capacity, "%s", text) < (int)capacity);
    return 1;
}

int main(void)
{
    const char *access[] = {"-s","192.0.2.1/32","-p","tcp","-m","tcp","--dport","443",
        "-m","comment","--comment","_exp_20","-j","ACCEPT",NULL};
    const char *dnat[] = {"-p","tcp","-m","tcp","--dport","443","-m","comment",
        "--comment","_exp_20","-j","DNAT","--to-destination","192.0.2.1:8080",NULL};
    fko_srv_options_t opts = {0};
    opts.fw_config = &fwc;
    struct fw_chain *chain = &fwc.chain[0];
    strcpy(chain->to_chain, "fixture");
    for (mode = INSERT; mode <= NAT; ++mode) {
        reads = writes = removals_logged = 0;
        table = mode == NAT ? "nat" : "filter";
        expected_tokens = mode == NAT ? dnat : access;
        strcpy(chain->table, table);
        strcpy(chain->target, mode == NAT ? "DNAT" : "ACCEPT");
        chain->active_rules = 2;
        chain->next_expire = 20;
        int ok = expire_chain(&opts, chain, 30);
        assert(ok == (mode == INSERT || mode == GONE || mode == NAT));
        assert(writes == (mode != DUPLICATE && mode != MALFORMED));
        assert(reads == writes + 1);
        assert(removals_logged == (mode == INSERT || mode == NAT));
        assert(chain->active_rules == (mode == NAT ? 0 : ok ? 1 : 2));
        assert(chain->next_expire == (mode == NAT ? 0 : ok ? 60 : 20));
    }
    struct expiry_snapshot snap;
    strcpy(chain->target, "ACCEPT");
    char same_time[] = HEADER RULE(EXPIRED) RULE(SPEC("192.0.2.2","20"));
    assert(read_expiry_snapshot(same_time, chain, 30, "", &snap));
    assert(snap.count == 2 && !strcmp(snap.candidate, EXPIRED));
    char other_target[] = HEADER RULE("-m comment --comment _exp_20 -j DROP");
    assert(read_expiry_snapshot(other_target, chain, 30, "", &snap) && snap.count == 0);
    table = "filter";
    strcpy(chain->table, table);
    writes = 0;
    removals_logged = 0;
    mode = BURST;
    check_firewall_rules(&opts, 1);
    assert(writes == EXPIRY_BATCH_LIMIT && chain->active_rules == 1 && chain->expiry_retry);
    check_firewall_rules(&opts, 0);
    assert(writes == EXPIRY_BATCH_LIMIT + 1 && !chain->active_rules && !chain->expiry_retry);
    assert(removals_logged == writes);
    puts("PASS expiry selection, peer insertion/removal, unknown outcomes, duplicates, framing, same timestamp and exact NAT argv");
}
