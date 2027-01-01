/* GPL-2.0-or-later. PCAP termination contracts with inert library doubles,
 * plus empty-file-only native libpcap checks. No live capture is performed.
 */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include "common.h"
#ifndef USE_LIBPCAP
#define USE_LIBPCAP 1
#endif
#include "../server/pcap_capture.c"
#include "../server/capture_maintenance.c"

static int stopping, readied, serviced, slept, maintained, processed;
static int expect_tcp, child_pending, readiness_failure, stop_in_service;
static int firewall_checks, cycle_checks, deep_checks;
static char diagnostic[256];
static int diagnostic_level, direction_skipped;
static int graceful_messages, event_loop_started;

void log_msg(int level, char *format, ...)
{
    va_list ap;
    diagnostic_level=level;
    va_start(ap,format);
    vsnprintf(diagnostic,sizeof(diagnostic),format,ap);
    va_end(ap);
    if(strcmp(diagnostic,"Starting fwknopd main event loop.")==0)
        event_loop_started=1;
    if(strcmp(diagnostic,"Gracefully leaving the fwknopd event loop.")==0)
    {
        assert(level==LOG_INFO && event_loop_started);
        ++graceful_messages;
    }
    if(strstr(diagnostic,"PCAP incoming direction not applied"))
        ++direction_skipped;
}
void process_packet(unsigned char *o, const struct pcap_pkthdr *h,
        const unsigned char *packet)
{
    assert(o && h && packet);
    ++processed;
}
void replay_maintenance(fko_srv_options_t *o) {assert(o); ++maintained;}
void check_firewall_rules(const fko_srv_options_t * const o, const int all)
{assert(o);deep_checks+=all;++firewall_checks;}
void cmd_cycle_close(fko_srv_options_t *o) {assert(o);++cycle_checks;}
int sig_do_stop(void) {return stopping;}
int __wrap_usleep(useconds_t delay) {(void)delay;++slept;return 0;}
int readiness_pending(const struct readiness *r)
{return r && r->state == RDY_STARTING;}
int readiness_requires_tcp(const struct readiness *r) {assert(r);return expect_tcp;}
int readiness_capture(struct readiness *r,enum rdy_capture mode,int stop)
{
    assert(r && mode==RDY_PCAP);
    ++readied;
    if(readiness_failure || stop)
        return -1;
    r->state=RDY_READY;
    return 1;
}
struct tcp_child_status tcp_child_observe(fko_srv_options_t *o)
{
    assert(o);
    return (struct tcp_child_status){child_pending?CHLD_PENDING:CHLD_EXITED,0,0};
}
void tcp_child_service(fko_srv_options_t *o,int *error,const int *fds,size_t n)
{
    assert(o && error && fds && n==3);
#ifndef PCAP_TEST_NATIVE_EOF
    assert(fds[0]==7 && fds[1]==8 && fds[2]==-1);
#endif
    ++serviced;
    if(stop_in_service)
        stopping=1;
}
static fko_srv_options_t opts;
static struct readiness ready;
static void reset(int offline)
{
    memset(&opts,0,sizeof(opts));
    memset(&ready,0,sizeof(ready));
    stopping=readied=serviced=slept=maintained=processed=0;
    expect_tcp=readiness_failure=stop_in_service=0;
    child_pending=1;
    firewall_checks=cycle_checks=deep_checks=0;
    diagnostic[0]=0;
    diagnostic_level=direction_skipped=0;
    graceful_messages=event_loop_started=0;
    opts.config[CONF_ENABLE_PCAP_PROMISC]="N";
    opts.config[CONF_PCAP_FILE]=offline?"empty.pcap":NULL;
    opts.offline_pcap=offline;
    opts.foreground=1;
    opts.config[CONF_PCAP_INTF]="inert";
    opts.config[CONF_PCAP_FILTER]="";
    opts.config[CONF_EXIT_AT_INTF_DOWN]="N";
    opts.pcap_dispatch_count=16;
    opts.test=1;
}
static void pass(int n) {printf("PASS PCAP-T%02d\n",n);}

#ifndef PCAP_TEST_NATIVE_EOF
struct pcap {int unused;};
static struct pcap handle;
struct event {int result, error, stop;};
static struct event events[2*MAX_PCAP_ERRORS_BEFORE_BAIL+8];
static size_t count,next;
static int offline_opens, live_opens, closed, direction, nonblock, frees;
static int failure, link_type, nonblock_value;
static void begin(int offline)
{
    reset(offline);
    count=next=0;
    offline_opens=live_opens=closed=direction=nonblock=frees=failure=0;
    link_type=DLT_EN10MB;nonblock_value=-1;
}
static void append(int result, int error, int stop)
{
    assert(count < sizeof(events)/sizeof(events[0]));
    events[count++]=(struct event){result,error,stop};
}
static void errors(int n)
{
    for(int i=0;i<n;++i) append(PCAP_ERROR,EIO,0);
}
pcap_t *pcap_open_offline(const char *name,char *err)
{
    assert(strcmp(name,"empty.pcap")==0 && err[0]=='\0');
    ++offline_opens;return failure==1?NULL:&handle;
}
pcap_t *pcap_open_live(const char *name,int snaplen,int promisc,int ms,char *err)
{
    assert(strcmp(name,"inert")==0 && err[0]=='\0' && snaplen>=0 && promisc==0 && ms==100);
    ++live_opens;return failure==1?NULL:&handle;
}
int pcap_compile(pcap_t *p,struct bpf_program *fp,const char *s,int optimize,bpf_u_int32 mask)
{assert(p==&handle && fp && s && optimize==1 && mask==0);return failure==2?-1:0;}
int pcap_setfilter(pcap_t *p,struct bpf_program *fp)
{assert(p==&handle && fp);return failure==3?-1:0;}
char *pcap_geterr(pcap_t *p) {assert(p==&handle);return "inert pcap diagnostic";}
void pcap_freecode(struct bpf_program *fp) {assert(fp);++frees;}
int pcap_datalink(pcap_t *p) {assert(p==&handle);return link_type;}
int pcap_setdirection(pcap_t *p,pcap_direction_t d)
{assert(p==&handle && d==PCAP_D_IN && !readied);++direction;return failure==5?-1:0;}
int pcap_setnonblock(pcap_t *p,int n,char *err)
{
    assert(p==&handle && err && !readied);
    nonblock_value=n;++nonblock;
    if(failure==4)
    {
        snprintf(err,PCAP_ERRBUF_SIZE,"inert nonblocking diagnostic");
        return -1;
    }
    return 0;
}
FILE *pcap_file(pcap_t *p) {assert(p==&handle);return NULL;}
int pcap_fileno(pcap_t *p) {assert(p==&handle);return 7;}
int pcap_get_selectable_fd(pcap_t *p) {assert(p==&handle);return 8;}
void pcap_close(pcap_t *p) {assert(p==&handle);++closed;}
int pcap_dispatch(pcap_t *p,int requested,pcap_handler cb,unsigned char *arg)
{
    assert(p==&handle && requested==16 && cb && arg && next<count);
    assert(errno==0);
    const struct event e=events[next++];
    struct pcap_pkthdr h={0};
    unsigned char inert=0;
    for(int i=0;i<e.result;++i) cb(arg,&h,&inert);
    if(e.error) errno=e.error;
    if(e.stop) stopping=1;
    return e.result;
}
static void run(int rv,enum pcap_end_reason reason,unsigned int packets)
{
    assert(pcap_capture(&opts)==rv);
    assert(opts.pcap_end==reason && opts.packet_ctr==packets);
    /* Exactly one notice on normal loop exit, never on a fatal path. */
    assert(graceful_messages==(rv==0?1:0));
    assert(next==count);
    assert(closed==(failure!=1));
}
#if defined(__linux__)
static void init_ready(void)
{
    opts.readiness=&ready;
    ready.state=RDY_STARTING;
}

static void check_pcap_initialization(void)
{
    char expected[128];

    begin(0);append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);
    assert(direction==1 && nonblock==1);
    begin(0);link_type=DLT_LINUX_SLL;append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);assert(direction==1);
    puts("PASS PCAP-INIT-T09");

    begin(0);init_ready();failure=5;run(-1,PCAP_END_ERROR,0);
    assert(direction==1 && !nonblock && !readied && !serviced);
    assert(ready.state==RDY_STARTING);
    puts("PASS PCAP-INIT-T10");
    for(int v=0;v<=3;v+=3)
    {
        begin(0);opts.verbose=v;failure=5;run(-1,PCAP_END_ERROR,0);
        assert(diagnostic_level==LOG_ERR);
        assert(strstr(diagnostic,"Error setting PCAP incoming direction"));
        assert(strstr(diagnostic,"inert pcap diagnostic"));
    }
    puts("PASS PCAP-INIT-T11");

    begin(0);opts.pcap_any_direction=1;failure=5;
    append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);
    assert(!direction && nonblock==1);
    puts("PASS PCAP-INIT-T12");

    begin(0);link_type=DLT_NULL;failure=5;
    append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);
    assert(!direction && nonblock==1 && direction_skipped==1);
    assert(opts.data_link_offset==4);
    puts("PASS PCAP-INIT-T13");

    begin(1);failure=5;append(0,0,0);run(0,PCAP_END_EOF,0);
    assert(!direction && !nonblock && !direction_skipped);
    assert(!readied && !serviced);
    puts("PASS PCAP-INIT-T14");

    begin(0);append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);
    assert(nonblock_value==DEF_PCAP_NONBLOCK && DEF_PCAP_NONBLOCK==1);
    puts("PASS PCAP-INIT-T15");

    begin(0);init_ready();failure=4;run(-1,PCAP_END_ERROR,0);
    snprintf(expected,sizeof(expected),"nonblocking to %i:",DEF_PCAP_NONBLOCK);
    assert(strstr(diagnostic,expected) && diagnostic_level==LOG_ERR);
    assert(strstr(diagnostic,"inert nonblocking diagnostic"));
    assert(!readied && !serviced && nonblock_value==DEF_PCAP_NONBLOCK);
    puts("PASS PCAP-INIT-T16");

    begin(0);init_ready();failure=1;run(-1,PCAP_END_ERROR,0);
    assert(!closed && !readied && !direction && !nonblock);
    puts("PASS PCAP-INIT-T17");

    begin(0);init_ready();opts.config[CONF_PCAP_FILTER]="inert";
    failure=2;run(-1,PCAP_END_ERROR,0);
    assert(closed==1 && !frees && !readied && !direction);
    puts("PASS PCAP-INIT-T18");

    begin(0);init_ready();opts.config[CONF_PCAP_FILTER]="inert";
    failure=3;run(-1,PCAP_END_ERROR,0);
    assert(closed==1 && frees==1 && !readied && !direction);
    puts("PASS PCAP-INIT-T19");

    for(int which=4;which<=5;++which)
    {
        begin(0);opts.config[CONF_PCAP_FILTER]="inert";failure=which;
        run(-1,PCAP_END_ERROR,0);assert(closed==1 && frees==1);
    }
    puts("PASS PCAP-INIT-T20");

    begin(0);init_ready();append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);
    assert(readied==1 && ready.state==RDY_READY && direction==1 && nonblock==1);
    puts("PASS PCAP-INIT-T21");

    begin(0);stopping=1;run(0,PCAP_END_SIGNAL,0);
    assert(!serviced && !readied);
    begin(0);init_ready();stopping=1;run(-1,PCAP_END_ERROR,0);
    assert(readied==1 && ready.state==RDY_STARTING && !serviced);
    puts("PASS PCAP-INIT-T22");

    begin(0);failure=5;run(-1,PCAP_END_ERROR,0);
    begin(0);init_ready();append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);assert(readied==1 && direction==1);
    puts("PASS PCAP-INIT-T23");

    begin(1);append(2,0,0);append(0,0,0);run(0,PCAP_END_EOF,2);
    assert(processed==2 && !direction && !nonblock);
    begin(0);opts.packet_ctr_limit=1;append(2,0,0);
    run(0,PCAP_END_LIMIT,2);assert(processed==2);
    puts("PASS PCAP-INIT-T24");
}
#endif

int main(void)
{
    begin(1); append(0,0,0); run(0,PCAP_END_EOF,0);
    assert(offline_opens==1 && live_opens==0 && !direction && !nonblock); pass(1);
    begin(1);opts.readiness=&ready;ready.state=RDY_DISABLED;append(1,0,0);append(0,0,0);
    run(0,PCAP_END_EOF,1);
    assert(!readied && !serviced && !maintained && !firewall_checks && !cycle_checks);
    puts("PASS OFFLINE-PCAP-ISOLATION");
    begin(1);opts.config[CONF_PCAP_FILE]="";
    assert(pcap_capture(&opts)==-1 && opts.pcap_end==PCAP_END_ERROR);
    assert(!offline_opens && !live_opens && !closed);
    assert(!graceful_messages && !event_loop_started);
    puts("PASS OFFLINE-PCAP-NO-FALLBACK");
    begin(1);opts.packet_ctr_limit=1;append(1,0,0);
    run(0,PCAP_END_LIMIT,1);assert(!serviced && !maintained && !slept);
    begin(1);append(1,0,1);run(0,PCAP_END_SIGNAL,1);
    assert(!serviced && !maintained && !slept);
    begin(1);append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);
    assert(!serviced && !maintained && !slept);
    puts("PASS OFFLINE-PCAP-TERMINATION");
    begin(0); append(PCAP_ERROR_BREAK,0,0); run(0,PCAP_END_BREAK,0);
    assert(live_opens==1 && !offline_opens && direction==1 && nonblock==1); pass(2);
    for(int mode=0;mode<2;++mode) {begin(mode);failure=1;run(-1,PCAP_END_ERROR,0);}
    pass(3);
    begin(1);failure=2;opts.config[CONF_PCAP_FILTER]="inert";run(-1,PCAP_END_ERROR,0);
    assert(!frees);pass(4);
    begin(1);failure=3;opts.config[CONF_PCAP_FILTER]="inert";run(-1,PCAP_END_ERROR,0);
    assert(frees==1);pass(5);
    begin(0);append(2,0,0);append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,2);
    assert(processed==2 && slept==1);pass(6);
    begin(1);append(0,0,0);run(0,PCAP_END_EOF,0);assert(!slept);pass(7);
    begin(1);append(3,0,0);append(0,0,0);run(0,PCAP_END_EOF,3);assert(slept==1);pass(8);
    begin(0);append(0,0,0);append(0,0,0);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);assert(slept==2);pass(9);
    begin(1);append(PCAP_ERROR,EIO,0);run(-1,PCAP_END_ERROR,0);assert(!slept && strstr(diagnostic,"Error reading pcap file"));pass(10);
    begin(0);append(PCAP_ERROR,EIO,0);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);assert(slept==1);
    begin(0);opts.config[CONF_EXIT_AT_INTF_DOWN]="Y";append(PCAP_ERROR,ENETDOWN,0);
    run(-1,PCAP_END_ERROR,0);assert(strstr(diagnostic,"Fatal error"));
    begin(0);opts.config[CONF_EXIT_AT_INTF_DOWN]="Y";errno=ENETDOWN;
    append(PCAP_ERROR,0,0);append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);pass(11);
    begin(0);append(PCAP_ERROR_BREAK,0,0);run(0,PCAP_END_BREAK,0);assert(!slept);pass(12);
    begin(0);opts.packet_ctr=UINT_MAX-1;append(3,0,0);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,UINT_MAX);pass(13);
    begin(1);append(4,0,0);append(0,0,0);run(0,PCAP_END_EOF,4);assert(processed==4);pass(14);
    begin(0);opts.packet_ctr=opts.packet_ctr_limit=5;run(0,PCAP_END_LIMIT,5);assert(!serviced);pass(15);
    begin(0);opts.packet_ctr_limit=2;append(3,0,0);run(0,PCAP_END_LIMIT,3);
    assert(processed==3 && !slept);pass(16);
    begin(0);errors(MAX_PCAP_ERRORS_BEFORE_BAIL-1);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);pass(17);
    begin(0);errors(MAX_PCAP_ERRORS_BEFORE_BAIL-1);append(1,0,0);
    errors(MAX_PCAP_ERRORS_BEFORE_BAIL-1);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,1);pass(18);
    begin(0);errors(MAX_PCAP_ERRORS_BEFORE_BAIL-1);append(0,0,0);append(PCAP_ERROR,EIO,0);
    run(-1,PCAP_END_ERROR,0);pass(19);
    begin(0);errors(MAX_PCAP_ERRORS_BEFORE_BAIL);run(-1,PCAP_END_ERROR,0);
    assert(strstr(diagnostic,"consecutive pcap errors"));pass(20);
    begin(0);stopping=1;run(0,PCAP_END_SIGNAL,0);assert(!serviced);
    begin(0);append(3,0,1);run(0,PCAP_END_SIGNAL,3);assert(!slept);pass(21);
    /* A reload request also uses the stop predicate; the common lifecycle
     * resolves the signal and reloads in capture-backend-contract.c. */
    begin(0);stop_in_service=1;run(0,PCAP_END_SIGNAL,0);assert(serviced==1);pass(22);
    begin(1);opts.pcap_end=PCAP_END_ERROR;append(0,0,0);run(0,PCAP_END_EOF,0);
    begin(0);append(-9,0,0);run(-1,PCAP_END_ERROR,0);pass(23);
    begin(0);failure=4;run(-1,PCAP_END_ERROR,0);
    begin(1);append(0,0,0);run(0,PCAP_END_EOF,0);assert(closed==1);pass(24);
    begin(0);opts.readiness=&ready;ready.state=RDY_STARTING;append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);assert(readied==1 && ready.state==RDY_READY);
    begin(0);opts.readiness=&ready;ready.state=RDY_STARTING;readiness_failure=1;
    run(-1,PCAP_END_ERROR,0);assert(readied==1);
    begin(0);opts.readiness=&ready;ready.state=RDY_STARTING;expect_tcp=1;child_pending=0;
    run(-1,PCAP_END_ERROR,0);assert(!readied);pass(25);
    begin(0);opts.test=0;opts.enable_fw=1;append(1,0,0);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,1);
    assert(serviced==2 && maintained==2 && firewall_checks==1 && cycle_checks==1 && slept==1);
    pass(26);
    puts("PASS MAINT-T13");
    puts("PASS MAINT-T25");
    puts("PASS MAINT-T26");
    begin(0);opts.test=0;opts.enable_fw=1;opts.rules_chk_threshold=2;
    append(0,0,0);append(0,0,0);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);
    assert(firewall_checks==2 && cycle_checks==2 && deep_checks==1 && !opts.check_rules_ctr);
    puts("PASS MAINT-T14"); puts("PASS MAINT-PARITY-PCAP");
    begin(0);opts.test=0;opts.enable_fw=1;append(PCAP_ERROR,EIO,0);append(PCAP_ERROR_BREAK,0,0);
    run(0,PCAP_END_BREAK,0);assert(firewall_checks==1 && cycle_checks==1);
    puts("PASS MAINT-T15");
    begin(1);opts.enable_fw=1;append(1,0,0);append(0,0,0);
    run(0,PCAP_END_EOF,1);assert(!serviced && !maintained && !firewall_checks && !cycle_checks);
    begin(0);opts.test=0;opts.enable_fw=1;opts.packet_ctr_limit=1;append(1,0,0);
    run(0,PCAP_END_LIMIT,1);assert(!firewall_checks && !cycle_checks);
    begin(0);opts.test=0;opts.enable_fw=1;stopping=1;
    run(0,PCAP_END_SIGNAL,0);assert(!firewall_checks && !cycle_checks);
    puts("PASS MAINT-T16");
#if defined(__linux__)
    check_pcap_initialization();
#endif
    return 0;
}
#else
int main(int argc,char **argv)
{
    char err[PCAP_ERRBUF_SIZE]={0};
    pcap_t *p;
    pcap_dumper_t *dump;
    assert(argc==2);
    p=pcap_open_dead(DLT_EN10MB,65535);
    assert(p);
    dump=pcap_dump_open(p,argv[1]);
    assert(dump);
    pcap_dump_close(dump);
    pcap_close(p);
    p=pcap_open_offline(argv[1],err);
    assert(p);
    reset(1);
    assert(pcap_dispatch(p,16,process_packet,(unsigned char *)&opts)==0);
    assert(!processed);
    pcap_close(p);
    pass(27);
    reset(1);
    opts.config[CONF_PCAP_FILE]=argv[1];
    assert(pcap_capture(&opts)==0 && opts.pcap_end==PCAP_END_EOF);
    assert(opts.packet_ctr==0 && !processed && !slept);
    assert(graceful_messages==1);
    pass(28);
    return 0;
}
#endif
