/* Exercise only the pure CLI resolver. No daemon operation, key generation,
 * process control, filesystem access or firewall administration is invoked.
 */
#include "../server/config_init.c"
#include <assert.h>

static void check(enum fwknopd_cli_mode expected, const char *args[],
        size_t count)
{
    char *argv[16];
    enum fwknopd_cli_mode mode = CLI_MODE_RUN;
    const char *error;
    size_t i;
    const int old_opterr = opterr;

    assert(count < sizeof(argv)/sizeof(argv[0]));
    for(i = 0; i < count; i++)
        argv[i] = (char *)args[i];
    argv[count] = NULL;
    error = resolve_cli_mode((int)count, argv, &mode);
    assert(mode == expected);
    assert((error == NULL) == (expected != CLI_MODE_UNSET));
    assert(optind == 0 && opterr == old_opterr);
}

#define CHECK(mode, ...) do { \
    const char *args[] = {"fwknopd", __VA_ARGS__}; \
    check(mode, args, sizeof(args)/sizeof(args[0])); \
} while(0)

static void pass(int n)
{
    printf("PASS CLI-MODE-LOCAL-%02d\n", n);
}

#if defined(__linux__) && USE_LIBPCAP
static void init_direction_options(fko_srv_options_t *o, char *value)
{
    memset(o, 0, sizeof(*o));
    o->cli_mode = CLI_MODE_RUN;
    o->config[CONF_ENABLE_UDP_SERVER] = "N";
    o->config[CONF_ENABLE_PCAP_ANY_DIRECTION] = value;
}

static void check_pcap_direction(void)
{
    fko_srv_options_t o;
    init_direction_options(&o, NULL);
    assert(normalize_live_pcap_direction(&o) && !o.pcap_any_direction);
    puts("PASS PCAP-INIT-T01");
    init_direction_options(&o, "N");
    assert(normalize_live_pcap_direction(&o) && !o.pcap_any_direction);
    puts("PASS PCAP-INIT-T02");
    init_direction_options(&o, "Y");
    assert(normalize_live_pcap_direction(&o) && o.pcap_any_direction);
    puts("PASS PCAP-INIT-T03");
    init_direction_options(&o, "y");
    assert(normalize_live_pcap_direction(&o) && o.pcap_any_direction);
    init_direction_options(&o, "n");
    assert(normalize_live_pcap_direction(&o) && !o.pcap_any_direction);
    puts("PASS PCAP-INIT-T04");
    CHECK(CLI_MODE_RUN, "--pcap-any-direction");
    init_direction_options(&o, "N");
    o.pcap_any_direction = 1;
    assert(normalize_live_pcap_direction(&o) && o.pcap_any_direction);
    init_direction_options(&o, "invalid");
    o.pcap_any_direction = 1;
    assert(normalize_live_pcap_direction(&o) && o.pcap_any_direction);
    puts("PASS PCAP-INIT-T05");
    init_direction_options(&o, "");
    assert(!normalize_live_pcap_direction(&o));
    init_direction_options(&o, "Yes");
    assert(!normalize_live_pcap_direction(&o));
    init_direction_options(&o, "invalid");
    assert(!normalize_live_pcap_direction(&o) && !o.pcap_any_direction);
    puts("PASS PCAP-INIT-T06");
    init_direction_options(&o, "Y");
    assert(normalize_live_pcap_direction(&o) && o.pcap_any_direction);
    init_direction_options(&o, "N");
    assert(normalize_live_pcap_direction(&o) && !o.pcap_any_direction);
    puts("PASS PCAP-INIT-T07");
    init_direction_options(&o, "invalid");
    o.config[CONF_PCAP_FILE] = "inert.pcap";
    assert(normalize_live_pcap_direction(&o));
    init_direction_options(&o, "invalid");
    o.enable_udp_server = 1;
    assert(normalize_live_pcap_direction(&o));
    init_direction_options(&o, "invalid");
    o.config[CONF_ENABLE_UDP_SERVER] = "Y";
    assert(normalize_live_pcap_direction(&o));
    init_direction_options(&o, "invalid");
    o.enable_nfq_capture = 1;
    assert(normalize_live_pcap_direction(&o));
    init_direction_options(&o, "invalid");
    o.cli_mode = CLI_MODE_PID_STATUS;
    assert(normalize_live_pcap_direction(&o));
    init_direction_options(&o, "invalid");
    o.afl_fuzzing = 1;
    assert(normalize_live_pcap_direction(&o));
    puts("PASS PCAP-INIT-T08");
}
#endif

int main(void)
{
    const char *empty[] = {"fwknopd"};
    check(CLI_MODE_RUN, empty, 1);
    CHECK(CLI_MODE_RUN, "--foreground");
    pass(1);
    CHECK(CLI_MODE_HELP, "--help");
    CHECK(CLI_MODE_HELP, "-h");
    pass(2);
    CHECK(CLI_MODE_VERSION, "--version");
    CHECK(CLI_MODE_VERSION, "-V");
    pass(3);
    CHECK(CLI_MODE_KEY_GEN, "--key-gen");
    CHECK(CLI_MODE_KEY_GEN, "--key-len", "32", "--key-gen");
    CHECK(CLI_MODE_KEY_GEN, "--key-gen-file", "unused-fixture");
    CHECK(CLI_MODE_KEY_GEN, "--key-gen", "--key-gen-file", "unused-fixture");
    CHECK(CLI_MODE_UNSET, "--key-gen-file", "");
    CHECK(CLI_MODE_UNSET, "--key-gen-file", "first", "--key-gen-file", "second");
    pass(4);
    CHECK(CLI_MODE_ERROR_CODES, "--dump-serv-err-codes");
    pass(5);
    CHECK(CLI_MODE_DUMP_CONFIG, "-D");
    CHECK(CLI_MODE_DUMP_CONFIG, "--dump-config");
    pass(6);
    CHECK(CLI_MODE_VALIDATE_CONFIG, "--exit-parse-config");
    CHECK(CLI_MODE_VALIDATE_CONFIG, "--test", "--exit-parse-config");
    pass(7);
    CHECK(CLI_MODE_VALIDATE_CACHE, "--exit-parse-digest-cache");
    pass(8);
    CHECK(CLI_MODE_PID_STOP, "-K");
    pass(9);
    CHECK(CLI_MODE_PID_RESTART, "-R");
    pass(10);
    CHECK(CLI_MODE_PID_STATUS, "-S");
    pass(11);
    CHECK(CLI_MODE_FW_LIST, "--fw-list");
    pass(12);
    CHECK(CLI_MODE_FW_LIST, "--fw-list-all", "--fw-list");
    CHECK(CLI_MODE_FW_LIST, "--fw-list", "--fw-list-all");
    pass(13);
    CHECK(CLI_MODE_FW_FLUSH, "--fw-flush");
    pass(14);
    CHECK(CLI_MODE_CACHE_MIGRATE, "--migrate-digest-cache", "/fixture");
    pass(15);
    CHECK(CLI_MODE_CACHE_EXPORT, "--export-digest-cache-v1", "/fixture");
    pass(16);
    CHECK(CLI_MODE_UNSET, "--help", "--version");
    CHECK(CLI_MODE_UNSET, "--exit-parse-config", "--exit-parse-digest-cache");
    pass(17);
    CHECK(CLI_MODE_UNSET, "--key-len", "32");
    CHECK(CLI_MODE_UNSET, "--help", "-c", "unused-fixture");
    pass(18);
    CHECK(CLI_MODE_UNSET, "--no-such-option");
    CHECK(CLI_MODE_UNSET, "-c");
    CHECK(CLI_MODE_UNSET, "unexpected");
    pass(19);
    CHECK(CLI_MODE_DUMP_CONFIG, "-D", "--exit-parse-config");
    CHECK(CLI_MODE_DUMP_CONFIG, "--exit-parse-config", "-D");
    pass(20);
    CHECK(CLI_MODE_HELP, "--help", "-h");
    CHECK(CLI_MODE_VALIDATE_CONFIG, "--exit-parse-config", "--exit-parse-config");
    pass(21);
    /* Classification fails closed: the caller has no dispatchable mode. */
    CHECK(CLI_MODE_UNSET, "--help", "--no-such-option");
    CHECK(CLI_MODE_UNSET, "--no-such-option", "--help");
    pass(22);
    CHECK(CLI_MODE_UNSET, "--exit-parse-digest-cache", "--rotate-digest-cache");
    pass(23);
    /* Repeated parse resets the getopt state, as required on HUP. */
    CHECK(CLI_MODE_RUN, "-c", "unused-fixture", "-f", "-v");
    CHECK(CLI_MODE_RUN, "-c", "unused-fixture", "-f", "-v");
    CHECK(CLI_MODE_RUN, "--rotate-digest-cache");
    pass(24);
#if defined(__linux__) && USE_LIBPCAP
    check_pcap_direction();
#endif
    return 0;
}
