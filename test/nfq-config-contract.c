/* GPL-2.0-or-later. Numeric configuration and CLI contract in isolation.
 * Only temporary configuration fixtures are read. No daemon or backend
 * operation, packet traffic, process control or real NFQ API is invoked. */
#include "common.h"
#if defined(NFQ_CFG_MODEL_ENABLED)
  #undef USE_LIBNETFILTER_QUEUE
  #define USE_LIBNETFILTER_QUEUE 1
#elif defined(NFQ_CFG_MODEL_DISABLED)
  #undef USE_LIBNETFILTER_QUEUE
  #define USE_LIBNETFILTER_QUEUE 0
#endif
#include "../server/config_init.c"
#include <assert.h>
#include <setjmp.h>
#include <stdarg.h>

#if USE_LIBNETFILTER_QUEUE
static fko_srv_options_t options;
static jmp_buf failure;
static int expect_exit;
static char diagnostic[512];

void log_msg(int level, char *format, ...)
{
    va_list ap;
    (void)level;
    va_start(ap,format);
    vsnprintf(diagnostic,sizeof(diagnostic),format,ap);
    va_end(ap);
}
void clean_exit(fko_srv_options_t *opts,unsigned int cleanup,unsigned int status)
{
    assert(expect_exit && opts==&options && cleanup==NO_FW_CLEANUP && status==EXIT_FAILURE);
    longjmp(failure,1);
}
int verify_file_perms_ownership(const char *file,int fd)
{
    assert(file && *file);
    (void)fd;
    return 1;
}

static void clear(void)
{
    size_t i;
    for(i=0;i<NUMBER_OF_CONFIG_ENTRIES;++i)
        free(options.config[i]);
    memset(&options,0,sizeof(options));
    options.cli_mode=CLI_MODE_RUN;
    diagnostic[0]='\0';
}
static void defaults(void)
{
    /* The actual centralized validator also checks these established values. */
    set_config_entry(&options,CONF_PCAP_LOOP_SLEEP,DEF_PCAP_LOOP_SLEEP);
    set_config_entry(&options,CONF_PCAP_DISPATCH_COUNT,DEF_PCAP_DISPATCH_COUNT);
    set_config_entry(&options,CONF_MAX_SPA_PACKET_AGE,DEF_MAX_SPA_PACKET_AGE);
    set_config_entry(&options,CONF_MAX_SNIFF_BYTES,DEF_MAX_SNIFF_BYTES);
    set_config_entry(&options,CONF_RULES_CHECK_THRESHOLD,DEF_RULES_CHECK_THRESHOLD);
    set_config_entry(&options,CONF_TCPSERV_PORT,DEF_TCPSERV_PORT);
    set_config_entry(&options,CONF_UDPSERV_PORT,DEF_UDPSERV_PORT);
    set_config_entry(&options,CONF_UDPSERV_SELECT_TIMEOUT,DEF_UDPSERV_SELECT_TIMEOUT);
    set_nfq_numeric_defaults(&options);
}
static void pair(const char *q,const char *s)
{
    clear();
    defaults();
    set_config_entry(&options,CONF_NFQ_QUEUE_NUMBER,q);
    set_config_entry(&options,CONF_NFQ_LOOP_SLEEP,s);
}
static void good(uint16_t q,uint32_t s,const char *canonical)
{
    validate_int_var_ranges(&options);
    assert(options.nfq_queue_number==q && options.nfq_loop_sleep_us==s);
    assert(strcmp(options.config[CONF_NFQ_QUEUE_NUMBER],canonical)==0);
}
static void bad(const char *name)
{
    expect_exit=1;
    if(setjmp(failure)==0)
    {
        validate_int_var_ranges(&options);
        assert(0);
    }
    expect_exit=0;
    assert(strstr(diagnostic,name));
    assert(options.nfq_queue_number==0 && options.nfq_loop_sleep_us==0);
}
static void parse(const char *contents,int reject)
{
    char path[]="/tmp/fwknop-nfq-config.XXXXXXXX";
    int fd=mkstemp(path);
    FILE *fp;
    assert(fd>=0);
    fp=fdopen(fd,"w");
    assert(fp && fputs(contents,fp)>=0 && fclose(fp)==0);
    expect_exit=reject;
    if(setjmp(failure)==0)
    {
        parse_config_file(&options,path);
        assert(!reject);
    }
    else
        assert(reject);
    expect_exit=0;
    assert(unlink(path)==0);
}
static void pass(int n) {printf("PASS NFQ-CFG-T%02d\n",n);}
int main(void)
{
    clear(); defaults(); good(1,500000,"1"); pass(1); pass(2);
    pair("0","500000"); good(0,500000,"0"); pass(3);
    pair("65535","500000"); good(65535,500000,"65535"); pass(4);
    pair("65536","1"); bad("NFQ_QUEUE_NUMBER"); pass(5);
    pair("1","1"); good(1,1,"1"); pass(6);
    pair("1","8388608"); good(1,8388608,"1"); pass(7);
    pair("1","0"); bad("NFQ_LOOP_SLEEP");
    pair("1","8388609"); bad("NFQ_LOOP_SLEEP"); pass(8);
    pair("17","123456"); good(17,123456,"17"); pass(9);
    pair("00017","000123"); good(17,123,"17"); pass(10);
    pair(" \t17\t"," \t123 \t"); good(17,123,"17"); pass(11);
    pair("not-a-number","1"); bad("NFQ_QUEUE_NUMBER");
    pair("1","not-a-number"); bad("NFQ_LOOP_SLEEP");
    pair("+1","1"); bad("NFQ_QUEUE_NUMBER");
    pair("1","+1"); bad("NFQ_LOOP_SLEEP"); pass(12);
    clear(); defaults();
    parse("NFQ_QUEUE_NUMBER\n",1);
    assert(strstr(diagnostic,"NFQ_QUEUE_NUMBER"));
    clear(); defaults();
    parse("NFQ_LOOP_SLEEP ;\n",1);
    assert(strstr(diagnostic,"NFQ_LOOP_SLEEP")); pass(13);
    clear(); defaults();
    parse("NFQ_QUEUE_NUMBER 1;\nNFQ_LOOP_SLEEP 500000;\n",0);
    parse("NFQ_QUEUE_NUMBER 17;\nNFQ_LOOP_SLEEP 123456;\n",0);
    good(17,123456,"17"); pass(14);
    pair("00017","500000"); good(17,500000,"17"); pass(15);
    /* T16--T18 belong to the capture model, T19/T21 to the reload model. */
    pair("17","1"); good(17,1,"17");
    pair("00017","1"); good(17,1,"17");
    puts("PASS NFQ-CFG-NORMALIZE-EQUIVALENT");
    clear(); defaults(); good(1,500000,"1");
    pair("27","100000"); good(27,100000,"27"); pass(22);
    {
        const enum fwknopd_cli_mode independent[]={
            CLI_MODE_PID_STOP,CLI_MODE_PID_STATUS,CLI_MODE_PID_RESTART,
            CLI_MODE_VALIDATE_CACHE,CLI_MODE_CACHE_MIGRATE,CLI_MODE_CACHE_EXPORT,
            CLI_MODE_HELP,CLI_MODE_VERSION,CLI_MODE_KEY_GEN,CLI_MODE_ERROR_CODES
        };
        const enum fwknopd_cli_mode checked[]={
            CLI_MODE_RUN,CLI_MODE_VALIDATE_CONFIG,CLI_MODE_DUMP_CONFIG,
            CLI_MODE_FW_LIST,CLI_MODE_FW_FLUSH
        };
        size_t i;
        for(i=0;i<sizeof(independent)/sizeof(independent[0]);++i)
        {
            pair(NULL,NULL);
            options.cli_mode=independent[i];
            validate_int_var_ranges(&options);
            assert(!nfq_numeric_config_required(options.cli_mode));
        }
        for(i=0;i<sizeof(checked)/sizeof(checked[0]);++i)
        {
            pair("1","0");
            options.cli_mode=checked[i];
            assert(nfq_numeric_config_required(options.cli_mode));
            bad("NFQ_LOOP_SLEEP");
        }
        pair("1","1"); options.cli_mode=CLI_MODE_PID_STATUS;
        parse("NFQ_QUEUE_NUMBER\n",0);
        validate_int_var_ranges(&options);
        assert(options.nfq_queue_number==0 && options.nfq_loop_sleep_us==0);
    }
    pass(23);
    clear();
    return 0;
}
#else
int main(void)
{
    /* A real NFQ-disabled compile of the same production config TU. */
    size_t i;
    for(i=0;i<NUMBER_OF_CONFIG_ENTRIES;++i)
        assert(strcmp(config_map[i],"NFQ_QUEUE_NUMBER")!=0 &&
               strcmp(config_map[i],"NFQ_LOOP_SLEEP")!=0);
    puts("PASS NFQ-CFG-DISABLED-BUILD");
    return 0;
}
#endif
