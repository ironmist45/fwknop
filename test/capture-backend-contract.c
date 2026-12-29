#ifdef CAP_TEST_UDP
/* Exercise actual UDP resource ownership, using only inert syscall stubs.
 * Reception and processing must never be reached. */
#include <assert.h>
#include <stdio.h>
#include "../server/udp_server.c"
static int phase, close_calls, close_failure;
void log_msg(int level, char *format, ...) {(void)level; (void)format;}
int __wrap_socket(int d,int t,int p)
{(void)d;(void)t;(void)p;return phase==1?-1:7;}
int __wrap_fcntl(int fd,int cmd,...)
{assert(fd==7);return ((phase==2 && cmd==F_GETFL)||(phase==3 && cmd==F_SETFL))?-1:0;}
int __wrap_bind(int fd,const struct sockaddr *a,socklen_t n)
{assert(fd==7 && a && n>0);return phase==4?-1:0;}
int __wrap_close(int fd)
{assert(fd==7);++close_calls;return close_failure?-1:0;}
int __wrap_ppoll(struct pollfd *r,nfds_t n,const struct timespec *tv,const sigset_t *mask)
{assert(n==1 && r && r->fd==7 && r->events==POLLIN && r->revents==0 && tv && !mask);
 assert(phase==5);errno=EIO;return -1;}
ssize_t __wrap_recvfrom(int fd,void *b,size_t l,int f,struct sockaddr *a,socklen_t *n)
{(void)fd;(void)b;(void)l;(void)f;(void)a;(void)n;assert(0);return -1;}
int sig_do_stop(void) {return phase!=5;}
void incoming_spa(fko_srv_options_t *o) {(void)o;assert(0);}
void check_firewall_rules(const fko_srv_options_t * const o,const int all)
{(void)o;(void)all;assert(0);}
void cmd_cycle_close(fko_srv_options_t *o) {(void)o;assert(0);}
int main(void)
{
    fko_srv_options_t o={0};
    o.test=1;
    o.udpserv_select_timeout=1000;
    for(phase=1; phase<=5; ++phase)
    {
        close_calls=0;
        assert(run_udp_server(&o)==-1 && close_calls==(phase!=1));
    }
    puts("PASS CAP-T15 (UDP resource ownership with mocked setup)");
    phase=0; close_calls=0;
    assert(run_udp_server(&o)==0 && close_calls==1);
    close_calls=0; close_failure=1;
    assert(run_udp_server(&o)==-1 && close_calls==1);
    phase=3; close_calls=0;
    assert(run_udp_server(&o)==-1 && close_calls==1);
    puts("PASS CAP-T16 (UDP cleanup single attempt)");
    {
        struct readiness startup = READINESS_INIT;
        o.readiness = &startup;
        assert(readiness_begin(&startup, RDY_UDP, 0, 1, 0, NULL) == 0);
        close_failure = 0; phase = 0; close_calls = 0;
        assert(run_udp_server(&o) == 0 && close_calls == 1 &&
            startup.state == RDY_DISABLED);
    }
    return 0;
}
#else
/* Exercise production selection, dispatch and completion with inert workers.
 * No capture library, socket, daemon, process control or firewall is used. */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#if defined(NFQ_CFG_MODEL_ENABLED)
  #include "common.h"
  #undef USE_LIBNETFILTER_QUEUE
  #define USE_LIBNETFILTER_QUEUE 1
#endif
#define main unused_capture_daemon_main
#include "../server/fwknopd.c"
#undef main

volatile sig_atomic_t got_signal, got_sighup, got_sigint, got_sigterm;
static int calls[4], backend_result, tcp_result, stop_calls;
static enum tcp_stop_result stop_result;
static enum pcap_end_reason worker_end;
static char last_log[256];
static fko_srv_options_t opts;

void log_msg(int level, char *format, ...)
{
    (void)level;
    va_list ap;
    va_start(ap, format);
    vsnprintf(last_log, sizeof(last_log), format, ap);
    va_end(ap);
}
struct tcp_stop_status tcp_child_stop(fko_srv_options_t *o)
{
    assert(o == &opts);
    ++stop_calls;
    return (struct tcp_stop_status){stop_result, 0};
}
static int pcap_worker(fko_srv_options_t *o)
{
    assert(o == &opts);
    ++calls[0];
    assert(o->pcap_end == PCAP_END_NONE);
    o->pcap_end = worker_end;
    return backend_result;
}
static int nfq_worker(fko_srv_options_t *o)
{
    assert(o == &opts);
    ++calls[1];
    return backend_result;
}
static int udp_worker(fko_srv_options_t *o)
{
    assert(o == &opts);
    ++calls[2];
    return backend_result;
}
static int tcp_worker(fko_srv_options_t *o)
{
    assert(o == &opts && calls[0] == 0);
    ++calls[3];
    return tcp_result;
}
static const struct capture_operations workers = {
    pcap_worker, nfq_worker, udp_worker, tcp_worker
};
static void reset(void)
{
    memset(&opts, 0, sizeof(opts));
    memset(calls, 0, sizeof(calls));
    got_signal = got_sighup = got_sigint = got_sigterm = 0;
    backend_result = stop_calls = 0;
    tcp_result = 23;
    worker_end = PCAP_END_NONE;
    last_log[0] = 0;
    stop_result = STOP_CONFIRMED;
}
static void counts(int p, int n, int u, int t)
{
    assert(calls[0] == p && calls[1] == n && calls[2] == u && calls[3] == t);
}
static void pass(int n) { printf("PASS CAP-T%02d\n", n); }
static int dispatch(enum capture_backend mode)
{
    return run_selected_capture(&opts, mode, &workers);
}
int main(void)
{
    int i, j, k;
    enum capture_backend modes[] = {CAPTURE_PCAP, CAPTURE_NFQ, CAPTURE_UDP};
    assert(select_capture_backend(0,0,1,0,1)==CAPTURE_PCAP); pass(1);
    assert(select_capture_backend(0,1,1,0,1)==CAPTURE_UDP); pass(2);
    assert(select_capture_backend(1,0,1,1,0)==CAPTURE_NFQ); pass(3);
    assert(select_capture_backend(1,1,1,1,1)==CAPTURE_NFQ); pass(4);
    assert(select_capture_backend(0,0,1,0,0)==CAPTURE_NONE);
    assert(select_capture_backend(0,0,0,1,1)==CAPTURE_NONE); pass(5);
    assert(select_capture_backend(1,1,1,0,1)==CAPTURE_NONE);
    reset(); opts.config[CONF_ENABLE_UDP_SERVER] = "N";
#if USE_LIBPCAP
    assert(capture_backend_for_config(&opts)==CAPTURE_PCAP);
#else
    assert(capture_backend_for_config(&opts)==CAPTURE_NONE);
#endif
    opts.config[CONF_ENABLE_UDP_SERVER] = "Y";
    assert(capture_backend_for_config(&opts)==CAPTURE_UDP);
#if USE_LIBNETFILTER_QUEUE
    opts.config[CONF_ENABLE_NFQ_CAPTURE] = "Y";
    assert(capture_backend_for_config(&opts)==CAPTURE_NFQ);
#endif
    pass(6);
    reset(); assert(dispatch(CAPTURE_NONE)==-1); counts(0,0,0,0); pass(8);
    reset(); opts.pcap_end = PCAP_END_ERROR; worker_end = PCAP_END_EOF;
    assert(dispatch(CAPTURE_PCAP)==1); counts(1,0,0,0);
    assert(strstr(last_log, "End of pcap file") != NULL);
    assert(dispatch(CAPTURE_UDP)==1 && opts.pcap_end==PCAP_END_NONE);
    reset(); worker_end = PCAP_END_BREAK;
    assert(dispatch(CAPTURE_PCAP)==1);
    assert(strstr(last_log,"PCAP capture interrupted") != NULL);
    pass(9);
    reset(); assert(dispatch(CAPTURE_UDP)==1); counts(0,0,1,0); pass(10);
    {
        struct readiness startup = READINESS_INIT;
        reset(); opts.readiness = &startup;
        assert(readiness_begin(&startup, RDY_UDP, 0, 1, 1, NULL) == 0);
        assert(dispatch(CAPTURE_UDP)==-1 && startup.state==RDY_STARTING);
        counts(0,0,1,0);
        readiness_end(&startup);
    }
    reset(); assert(dispatch(CAPTURE_NFQ)==1); counts(0,1,0,0); pass(11);
    for(i=0; i<3; ++i)
    {
        reset(); got_signal=got_sighup=1; backend_result=-1;
        assert(dispatch(modes[(i==1)?2:(i==2)?1:0])==-1);
        counts(i==0,i==2,i==1,0);
        assert(got_signal==1 && got_sighup==1 && stop_calls==0);
        pass(12+i);
    }
    for(i=0; i<3; ++i)
    {
        reset(); got_signal=got_sighup=1;
        assert(dispatch(modes[i])==0 && stop_calls==1 && !got_signal && !got_sighup);
        counts(i==0,i==1,i==2,0);
    }
    pass(17);
    for(i=0; i<3; ++i)
    {
        reset(); got_signal=got_sigterm=1;
        assert(dispatch(modes[i])==1 && !got_signal && !got_sigterm && !stop_calls);
        reset(); got_signal=got_sigint=1;
        assert(dispatch(modes[i])==1 && !got_signal && !got_sigint && !stop_calls);
    }
    pass(18);
    reset(); got_signal=got_sighup=got_sigterm=1;
    assert(dispatch(CAPTURE_PCAP)==1 && stop_calls==1); pass(19);
    for(i=0; i<3; ++i)
    {
        reset(); opts.packet_ctr=opts.packet_ctr_limit=5;
        assert(dispatch(modes[i])==1 && !stop_calls);
    }
    reset(); worker_end=PCAP_END_EOF; opts.packet_ctr=opts.packet_ctr_limit=5;
    assert(dispatch(CAPTURE_PCAP)==1);
    assert(strstr(last_log,"Packet count limit") != NULL);
    reset(); worker_end=PCAP_END_EOF; got_signal=got_sigterm=1;
    assert(dispatch(CAPTURE_PCAP)==1);
    assert(strstr(last_log,"SIGTERM") != NULL);
    pass(20);
    for(i=0; i<3; ++i)
    {
        reset(); opts.config[CONF_ENABLE_TCP_SERVER]="Y";
        assert(dispatch(modes[i])==1); counts(i==0,i==1,i==2,i==0);
    }
    pass(21);
    reset(); opts.config[CONF_ENABLE_TCP_SERVER]="Y";opts.offline_pcap=1;
    assert(dispatch(CAPTURE_PCAP)==1);counts(1,0,0,0);
    puts("PASS OFFLINE-TCP-ISOLATION");
    reset(); opts.offline_pcap=1;got_signal=got_sighup=1;
    assert(dispatch(CAPTURE_PCAP)==1 && !stop_calls && !got_signal && !got_sighup);
    puts("PASS OFFLINE-HUP-TERMINATES");
    reset(); opts.config[CONF_ENABLE_TCP_SERVER]="Y"; tcp_result=-1;
    assert(dispatch(CAPTURE_PCAP)==-1); counts(0,0,0,1);
    reset(); backend_result=1;
    assert(dispatch(CAPTURE_UDP)==-1); counts(0,0,1,0);
    {
        const struct capture_operations absent={NULL,NULL,NULL,tcp_worker};
        reset(); opts.config[CONF_ENABLE_TCP_SERVER]="Y";
        assert(run_selected_capture(&opts,CAPTURE_PCAP,&absent)==-1);
        counts(0,0,0,0);
    }
    pass(22);
    reset(); got_signal=got_sighup=1; stop_result=STOP_TIMEOUT;
    assert(dispatch(CAPTURE_PCAP)==-1 && stop_calls==1); counts(1,0,0,0);
    reset(); got_signal=got_sighup=1; stop_result=STOP_NOT_TRACKED;
    assert(dispatch(CAPTURE_NFQ)==0 && stop_calls==1); pass(23);
    /* Selection table across build capability combinations. */
    for(i=0; i<2; ++i)
        for(j=0; j<2; ++j)
            for(k=0; k<2; ++k)
            {
                assert(select_capture_backend(0,k,1,i,j)==
                        (k?CAPTURE_UDP:j?CAPTURE_PCAP:CAPTURE_NONE));
                assert(select_capture_backend(1,k,1,i,j)==(i?CAPTURE_NFQ:CAPTURE_NONE));
            }
    pass(25);
#if USE_LIBNETFILTER_QUEUE && FIREWALL_IPTABLES
    /* Production reload comparison, using only normalized in-memory values.
     * restore_backend owns and releases the saved strings. */
    {
        struct fw_config live={0};
        struct backend_reload old={0};

        reset(); opts.fw_config=&live;
        opts.config[CONF_NFQ_QUEUE_NUMBER]=strdup("1");
        assert(opts.config[CONF_NFQ_QUEUE_NUMBER]);
        save_backend(&opts,&old);
        reset(); opts.config[CONF_NFQ_QUEUE_NUMBER]="1";
        assert(restore_backend(&opts,&old) && opts.fw_config==&live);
        puts("PASS NFQ-CFG-T19");

        /* T20 is covered jointly with the actual configuration normalizer:
         * equivalent decimal values arrive here as identical strings. */
        reset(); opts.fw_config=&live;
        opts.config[CONF_NFQ_QUEUE_NUMBER]=strdup("17");
        assert(opts.config[CONF_NFQ_QUEUE_NUMBER]);
        save_backend(&opts,&old);
        reset(); opts.config[CONF_NFQ_QUEUE_NUMBER]="17";
        assert(restore_backend(&opts,&old) && opts.fw_config==&live);
        puts("PASS NFQ-CFG-RELOAD-EQUIVALENT");

        reset(); opts.fw_config=&live;
        opts.config[CONF_NFQ_QUEUE_NUMBER]=strdup("1");
        assert(opts.config[CONF_NFQ_QUEUE_NUMBER]);
        save_backend(&opts,&old);
        reset(); opts.config[CONF_NFQ_QUEUE_NUMBER]="2";
        assert(!restore_backend(&opts,&old) && opts.fw_config==NULL);
        puts("PASS NFQ-CFG-T21");

        /* Delay is not part of the retained firewall identity. */
        reset(); opts.fw_config=&live;
        opts.config[CONF_NFQ_QUEUE_NUMBER]=strdup("1");
        assert(opts.config[CONF_NFQ_QUEUE_NUMBER]);
        save_backend(&opts,&old);
        reset(); opts.config[CONF_NFQ_QUEUE_NUMBER]="1";
        opts.nfq_loop_sleep_us=500000;
        assert(restore_backend(&opts,&old) && opts.nfq_loop_sleep_us==500000);
        puts("PASS NFQ-CFG-RELOAD-DELAY");
    }
#endif
    return 0;
}
#endif
