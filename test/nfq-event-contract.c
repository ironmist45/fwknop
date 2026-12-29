/* GPL-2.0-or-later. Exercise the reviewed NFQ event contract with inert
 * library and syscall doubles. Do not open sockets or process real packets.
 */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include "common.h"
#undef USE_LIBPCAP
#undef USE_LIBNETFILTER_QUEUE
#define USE_LIBNETFILTER_QUEUE 1
#include "../server/nfq_capture.c"
#include "../server/capture_maintenance.c"

struct nfq_handle { int unused; };
struct nfq_q_handle { int unused; };
struct nfnl_handle { int unused; };
struct nfq_data { struct nfqnl_msg_packet_hdr header; unsigned char bytes[8]; };

enum event_kind { IDLE, INTERRUPTED, EMPTY, DATA, DISPATCH_ERROR, RETRY_ERROR, FATAL_ERROR };
struct event { enum event_kind kind; size_t bytes; int packets; };
static struct event events[MAX_NFQ_ERRORS_BEFORE_BAIL+8];
static size_t count, next;
static uint16_t expected_queue, observed_queue;
static useconds_t expected_delay, observed_delay;
static unsigned int sleep_calls;
static struct nfq_handle handle;
static struct nfq_q_handle queue;
static struct nfnl_handle netlink;
static nfq_callback *callback;
static void *callback_arg;
static int open_calls, bind_calls, create_calls, destroy_calls, close_calls;
static int dispatch_calls, processed, verdict_calls, serviced, readied;
static int firewall_checks, cycle_checks, deep_checks;
static int fail_stage, finish, reload, fail_destroy, fail_close;
enum payload_mode { PAYLOAD_PRESENT, PAYLOAD_EMPTY, PAYLOAD_ABSENT,
                    PAYLOAD_INCONSISTENT, PAYLOAD_OUTSIDE_INTERFACE };
static enum payload_mode payload_mode;
static int header_missing, header_calls, payload_calls, verdict_status;
static int callback_status, ignore_callback_status, first_verdict_failure;
static unsigned int test_hook;
static uint32_t expected_id;
static int processed_at_verdict;
static char verdict_diagnostic[256];
static char receive_diagnostic[256], dispatch_diagnostic[256];

void log_msg(int level, char *format, ...)
{
    va_list ap;
    char msg[256];
    (void)level;
    va_start(ap,format);
    vsnprintf(msg,sizeof(msg),format,ap);
    va_end(ap);
    if(strstr(msg,"receive failed:"))
        snprintf(receive_diagnostic,sizeof(receive_diagnostic),"%s",msg);
    if(strstr(msg,"dispatch failed"))
        snprintf(dispatch_diagnostic,sizeof(dispatch_diagnostic),"%s",msg);
    if(strstr(msg,"verdict failed"))
        snprintf(verdict_diagnostic,sizeof(verdict_diagnostic),"%s",msg);
}
struct nfq_handle *nfq_open(void)
{++open_calls;return fail_stage==1?NULL:&handle;}
int nfq_close(struct nfq_handle *h)
{assert(h==&handle);++close_calls;return fail_close?-1:0;}
int nfq_bind_pf(struct nfq_handle *h,uint16_t pf)
{assert(h==&handle && pf==AF_INET);++bind_calls;return fail_stage==2?-1:0;}
int nfq_unbind_pf(struct nfq_handle *h,uint16_t pf)
{assert(h==&handle && pf==AF_INET);return 0;}
struct nfq_q_handle *nfq_create_queue(struct nfq_handle *h,uint16_t num,
        nfq_callback *cb,void *data)
{
    assert(h==&handle && num==expected_queue && cb && data);
    observed_queue=num;
    ++create_calls;
    callback=cb;
    callback_arg=data;
    return fail_stage==3?NULL:&queue;
}
int nfq_destroy_queue(struct nfq_q_handle *q)
{assert(q==&queue);++destroy_calls;return fail_destroy?-1:0;}
int nfq_set_mode(struct nfq_q_handle *q,uint8_t mode,unsigned int len)
{assert(q==&queue && mode==NFQNL_COPY_PACKET && len>0);return fail_stage==4?-1:0;}
struct nfnl_handle *nfq_nfnlh(struct nfq_handle *h)
{assert(h==&handle);return &netlink;}
int nfnl_fd(struct nfnl_handle *n)
{assert(n==&netlink);return 7;}
struct nfqnl_msg_packet_hdr *nfq_get_msg_packet_hdr(struct nfq_data *d)
{
    assert(d);
    ++header_calls;
    return header_missing ? NULL : &d->header;
}
int nfq_get_payload(struct nfq_data *d,unsigned char **bytes)
{
    assert(d && bytes && *bytes==NULL);
    ++payload_calls;
    switch(payload_mode)
    {
        case PAYLOAD_EMPTY: *bytes=d->bytes; return 0;
        case PAYLOAD_ABSENT: return -1;
        case PAYLOAD_INCONSISTENT: return (int)sizeof(d->bytes);
        case PAYLOAD_OUTSIDE_INTERFACE: *bytes=d->bytes; return (int)USHRT_MAX+1;
        default: *bytes=d->bytes; return (int)sizeof(d->bytes);
    }
}
int nfq_set_verdict(struct nfq_q_handle *q,uint32_t id,uint32_t verdict,
        uint32_t len,const unsigned char *buf)
{
    assert(q==&queue && len==0 && buf==NULL);
    assert(id==expected_id);
    assert(verdict==(test_hook==NF_IP_LOCAL_IN ? NF_DROP : NF_ACCEPT));
    ++verdict_calls;
    processed_at_verdict=processed;
    if(first_verdict_failure && verdict_calls==1)
        return -1;
    return verdict_status;
}
int nfq_handle_packet(struct nfq_handle *h,char *buf,int len)
{
    int i;
    const struct event *e;
    assert(h==&handle && buf && len>0 && next>0);
    e=&events[next-1];
    ++dispatch_calls;
    assert((size_t)len==e->bytes);
    if(e->kind==DISPATCH_ERROR)
        return -1;
    assert(e->kind==DATA);
    for(i=0;i<e->packets;++i)
    {
        struct nfq_data data={0};
        expected_id=(uint32_t)(i+1);
        data.header.packet_id=htonl(expected_id);
        data.header.hook=(uint8_t)test_hook;
        callback_status=callback(&queue,NULL,&data,callback_arg);
        if(callback_status<0 && !ignore_callback_status)
            return callback_status;
    }
    return 0;
}
int __wrap_fcntl(int fd,int cmd,...)
{assert(fd==7 && (cmd==F_GETFL || cmd==F_SETFL));return fail_stage==5?-1:0;}
ssize_t __wrap_recv(int fd,void *buf,size_t size,int flags)
{
    const struct event *e;
    assert(fd==7 && buf && flags==0 && next<count);
    e=&events[next++];
    switch(e->kind)
    {
        case IDLE: errno=EAGAIN;return -1;
        case INTERRUPTED: errno=EINTR;return -1;
        case EMPTY: return 0;
        case RETRY_ERROR: errno=ENOBUFS;return -1;
        case FATAL_ERROR: errno=EIO;return -1;
        default:
            assert(e->bytes>0 && e->bytes<=size);
            memset(buf,0,e->bytes);
            return (ssize_t)e->bytes;
    }
}
int __wrap_usleep(useconds_t delay)
{
    assert(delay==expected_delay);
    observed_delay=delay;
    ++sleep_calls;
    return 0;
}
void process_packet(fko_srv_options_t *o,unsigned short len,const unsigned char *buf)
{
    assert(callback_arg && o==((struct nfq_callback_context *)callback_arg)->opts);
    assert(len==8 && buf);
    ++processed;
}
void tcp_child_service(fko_srv_options_t *o,int *error,const int *fds,size_t n)
{assert(o && error && fds && n==1 && fds[0]==7);++serviced;}
void check_firewall_rules(const fko_srv_options_t * const o,const int all)
{assert(o && !o->test && o->enable_fw);deep_checks+=all;++firewall_checks;}
void cmd_cycle_close(fko_srv_options_t *o) {assert(o && !o->test);++cycle_checks;}
int sig_do_stop(void) {return finish || reload || next>=count;}
int readiness_pending(const struct readiness *r)
{return r && r->state==RDY_STARTING;}
int readiness_capture(struct readiness *r,enum rdy_capture mode,int stopping)
{
    assert(r && mode==RDY_NFQ && create_calls==1 && !destroy_calls);
    ++readied;
    if(stopping || fail_stage==6)
        return -1;
    r->state=RDY_READY;
    return 1;
}

static fko_srv_options_t reset(void)
{
    fko_srv_options_t o={0};
    o.nfq_queue_number=expected_queue=1;
    o.nfq_loop_sleep_us=expected_delay=1;
    observed_queue=0;
    observed_delay=0;
    sleep_calls=0;
    count=next=0;
    open_calls=bind_calls=create_calls=destroy_calls=close_calls=0;
    dispatch_calls=processed=verdict_calls=serviced=readied=0;
    firewall_checks=cycle_checks=deep_checks=0;
    fail_stage=finish=reload=fail_destroy=fail_close=0;
    payload_mode=PAYLOAD_PRESENT;
    header_missing=header_calls=payload_calls=verdict_status=0;
    callback_status=ignore_callback_status=first_verdict_failure=0;
    test_hook=NF_IP_LOCAL_IN;
    expected_id=0;
    processed_at_verdict=0;
    callback=NULL;
    callback_arg=NULL;
    receive_diagnostic[0]=dispatch_diagnostic[0]=verdict_diagnostic[0]='\0';
    return o;
}
static void add(enum event_kind kind,size_t bytes,int packets)
{
    assert(count<sizeof(events)/sizeof(events[0]));
    events[count++]=(struct event){kind,bytes,packets};
}
static void pass(int n){printf("PASS NFQ-T%02d\n",n);}

static void cb_pass(int n) {printf("PASS NFQ-CB-T%02d\n",n);}

/* Inert library doubles only. No actual queued packets or kernel operations. */
static void callback_contract(void)
{
    fko_srv_options_t o;
    struct readiness r=READINESS_INIT;
    struct nfq_callback_context ctx;
    int i;

    o=reset();add(DATA,16,1);
    assert(nfq_capture(&o)==0 && header_calls==1 && payload_calls==1 &&
            processed==1 && verdict_calls==1 && callback_status==0);cb_pass(1);

    o=reset();ctx=(struct nfq_callback_context){&o,0};
    assert(process_nfq_packet(NULL,NULL,NULL,&ctx)==-1 && ctx.failed);
    assert(process_nfq_packet(NULL,NULL,NULL,NULL)==-1);
    assert(!header_calls && !payload_calls && !verdict_calls);cb_pass(2);

    o=reset();header_missing=1;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && callback_status<0 && header_calls==1 &&
            !payload_calls && !processed && !verdict_calls &&
            strstr(dispatch_diagnostic,"callback=1"));cb_pass(3);

    o=reset();add(DATA,16,2);
    assert(nfq_capture(&o)==0 && verdict_calls==2 && expected_id==2);cb_pass(4);

    o=reset();add(DATA,16,1);
    assert(nfq_capture(&o)==0 && payload_calls==1 && processed==1);cb_pass(5);

    o=reset();payload_mode=PAYLOAD_EMPTY;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && !processed && verdict_calls==1 && !o.packet_ctr);cb_pass(6);

    o=reset();payload_mode=PAYLOAD_ABSENT;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && !processed && verdict_calls==1 && !o.packet_ctr);cb_pass(7);

    o=reset();payload_mode=PAYLOAD_INCONSISTENT;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && callback_status<0 && !processed &&
            verdict_calls==1 && !o.packet_ctr);cb_pass(8);

    o=reset();add(DATA,16,1);
    assert(nfq_capture(&o)==0 && processed_at_verdict==1);
    o=reset();payload_mode=PAYLOAD_OUTSIDE_INTERFACE;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && !processed && verdict_calls==1 && o.packet_ctr==1);cb_pass(9);

    o=reset();payload_mode=PAYLOAD_EMPTY;add(DATA,16,2);
    assert(nfq_capture(&o)==0 && !processed && verdict_calls==2);cb_pass(10);

    o=reset();add(DATA,16,1);
    assert(nfq_capture(&o)==0 && processed==1 && processed_at_verdict==1);cb_pass(11);

    o=reset();verdict_status=-1;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && processed==1 && verdict_calls==1 &&
            callback_status<0);cb_pass(12);

    o=reset();add(DATA,32,3);
    assert(nfq_capture(&o)==0 && o.packet_ctr==3);cb_pass(13);

    o=reset();add(DATA,16,1);
    assert(nfq_capture(&o)==0 && o.packet_ctr==1 && processed==1);cb_pass(14);

    o=reset();o.packet_ctr=UINT_MAX;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && o.packet_ctr==UINT_MAX);cb_pass(15);

    o=reset();test_hook=NF_IP_LOCAL_IN;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && verdict_calls==1);
    o=reset();test_hook=NF_IP_FORWARD;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && verdict_calls==1);cb_pass(16);

    o=reset();payload_mode=PAYLOAD_ABSENT;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && verdict_calls==1 && !processed && !callback_status);cb_pass(17);

    o=reset();verdict_status=1;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && !callback_status && !dispatch_diagnostic[0]);cb_pass(18);

    o=reset();verdict_status=-1;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && callback_status<0 &&
            strstr(verdict_diagnostic,"status=-1"));cb_pass(19);

    o=reset();payload_mode=PAYLOAD_EMPTY;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && callback_status==0);
    o=reset();header_missing=1;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && callback_status<0);cb_pass(20);

    o=reset();first_verdict_failure=1;ignore_callback_status=1;add(DATA,16,2);
    assert(nfq_capture(&o)==0 && callback_status==0 &&
            processed==2 && verdict_calls==2 &&
            strstr(dispatch_diagnostic,"callback=1"));cb_pass(21);

    o=reset();
    for(i=0;i<MAX_NFQ_ERRORS_BEFORE_BAIL;++i)add(DISPATCH_ERROR,16,0);
    assert(nfq_capture(&o)==-1 && dispatch_calls==MAX_NFQ_ERRORS_BEFORE_BAIL &&
            close_calls==1 && destroy_calls==1);
    o=reset();verdict_status=-1;ignore_callback_status=1;
    for(i=0;i<MAX_NFQ_ERRORS_BEFORE_BAIL;++i)add(DATA,16,1);
    assert(nfq_capture(&o)==-1 && dispatch_calls==MAX_NFQ_ERRORS_BEFORE_BAIL &&
            verdict_calls==dispatch_calls && processed==dispatch_calls &&
            close_calls==1 && destroy_calls==1);
    cb_pass(22);

    o=reset();o.packet_ctr_limit=1;add(DATA,32,2);add(DATA,16,1);
    assert(nfq_capture(&o)==0 && next==1 && o.packet_ctr==2);cb_pass(23);

    o=reset();verdict_status=-1;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && close_calls==1 && destroy_calls==1);cb_pass(24);

    o=reset();r.state=RDY_STARTING;o.readiness=&r;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && readied==1 && r.state==RDY_READY);cb_pass(25);
}

int main(void)
{
    fko_srv_options_t o;
    struct readiness r=READINESS_INIT;
    int errors,i;
    o=reset();assert(nfq_capture(&o)==0 && open_calls==1 && bind_calls==1 && create_calls==1);pass(1);
    o=reset();r.state=RDY_STARTING;o.readiness=&r;add(DATA,16,1);
    assert(nfq_capture(&o)==0 && readied==1 && r.state==RDY_READY);pass(2);
    for(i=1;i<=5;++i)
    {
        o=reset();fail_stage=i;
        assert(nfq_capture(&o)==-1 && close_calls==(i!=1) && destroy_calls==(i>=4));
    }
    o=reset();r.state=RDY_STARTING;o.readiness=&r;fail_stage=6;add(DATA,16,1);
    assert(nfq_capture(&o)==-1 && readied==1 && destroy_calls==1 && close_calls==1);pass(3);
    o=reset();add(DATA,16,1);assert(nfq_capture(&o)==0 && next==1 && dispatch_calls==1);pass(4);
    o=reset();add(IDLE,0,0);add(DATA,16,1);
    assert(nfq_capture(&o)==0 && dispatch_calls==1 && o.packet_ctr==1);pass(5);
    o=reset();add(INTERRUPTED,0,0);add(DATA,16,1);
    assert(nfq_capture(&o)==0 && dispatch_calls==1 && o.packet_ctr==1);pass(6);
    o=reset();add(EMPTY,0,0);
    assert(nfq_capture(&o)==0 && !dispatch_calls && !o.packet_ctr);pass(7);
    assert(nfq_classify_receive(-1,ENOBUFS)==NFQ_RX_RETRY_ERROR &&
           nfq_classify_receive(-1,EIO)==NFQ_RX_FATAL &&
           nfq_classify_receive(-1,EWOULDBLOCK)==NFQ_RX_IDLE);pass(8);
    o=reset();add(FATAL_ERROR,0,0);
    assert(nfq_capture(&o)==-1 && strstr(receive_diagnostic,strerror(EIO)));pass(9);
    o=reset();add(RETRY_ERROR,0,0);add(DATA,16,1);
    assert(nfq_capture(&o)==0 && strstr(receive_diagnostic,strerror(ENOBUFS)));pass(10);
    o=reset();add(DATA,16,1);assert(nfq_capture(&o)==0 && dispatch_calls==1 && processed==1);pass(11);
    o=reset();add(DISPATCH_ERROR,16,0);
    assert(nfq_capture(&o)==0 && strstr(dispatch_diagnostic,"status=-1") && !o.packet_ctr);pass(12);
    o=reset();add(DATA,16,1);assert(nfq_capture(&o)==0 && o.packet_ctr==1);pass(13);
    o=reset();add(DATA,32,3);assert(nfq_capture(&o)==0 && o.packet_ctr==3 && verdict_calls==3);pass(14);
    o=reset();add(DATA,16,1);add(DATA,64,1);
    assert(nfq_capture(&o)==0 && o.packet_ctr==2);pass(15);
    o=reset();add(DATA,16,2);
    assert(nfq_capture(&o)==0 && o.packet_ctr==2 && processed==2);pass(16);
    errors=0;assert(nfq_record_error(&errors)==0 && errors==1);pass(17);
    o=reset();for(i=0;i<MAX_NFQ_ERRORS_BEFORE_BAIL-1;++i)add(RETRY_ERROR,0,0);
    add(DATA,16,1);add(RETRY_ERROR,0,0);assert(nfq_capture(&o)==0 && o.packet_ctr==1);pass(18);
    o=reset();for(i=0;i<MAX_NFQ_ERRORS_BEFORE_BAIL-1;++i)add(RETRY_ERROR,0,0);
    add(IDLE,0,0);add(RETRY_ERROR,0,0);assert(nfq_capture(&o)==-1);pass(19);
    errors=MAX_NFQ_ERRORS_BEFORE_BAIL-1;
    assert(nfq_record_error(&errors)==-1 && errors==MAX_NFQ_ERRORS_BEFORE_BAIL);pass(20);
    o=reset();o.packet_ctr_limit=1;add(DATA,16,1);add(DATA,16,1);
    assert(nfq_capture(&o)==0 && next==1 && o.packet_ctr==1);pass(21);
    o=reset();o.packet_ctr_limit=1;add(DATA,32,3);add(DATA,16,1);
    assert(nfq_capture(&o)==0 && next==1 && o.packet_ctr==3 && verdict_calls==3);pass(22);
    o=reset();finish=1;add(DATA,16,1);assert(nfq_capture(&o)==0 && next==0);pass(23);
    o=reset();reload=1;add(DATA,16,1);assert(nfq_capture(&o)==0 && next==0 && reload);pass(24);
    o=reset();add(DATA,16,1);assert(nfq_capture(&o)==0 && serviced==1);pass(25);
    o=reset();assert(nfq_capture(&o)==0 && destroy_calls==1);pass(26);
    o=reset();assert(nfq_capture(&o)==0 && close_calls==1);pass(27);
    o=reset();fail_destroy=1;assert(nfq_capture(&o)==-1 && destroy_calls==1 && close_calls==1);
    o=reset();fail_close=1;assert(nfq_capture(&o)==-1 && destroy_calls==1 && close_calls==1);pass(28);
    callback_contract();
    /* Only valid, already checked values are supplied to inert NFQ doubles. */
    o=reset();
    o.nfq_queue_number=expected_queue=UINT16_MAX;
    assert(nfq_capture(&o)==0 && create_calls==1 && observed_queue==UINT16_MAX);
    o=reset();
    o.nfq_queue_number=expected_queue=0;
    assert(nfq_capture(&o)==0 && create_calls==1 && observed_queue==0);
    puts("PASS NFQ-CFG-T16");
    o=reset();
    o.nfq_loop_sleep_us=expected_delay=UINT32_C(500000);
    add(IDLE,0,0); add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && sleep_calls==1 && observed_delay==500000);
    puts("PASS NFQ-CFG-T17");
    o=reset();
    o.nfq_loop_sleep_us=expected_delay=RCHK_MAX_NFQ_LOOP_SLEEP;
    add(IDLE,0,0); add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && sleep_calls==1 && observed_delay==RCHK_MAX_NFQ_LOOP_SLEEP);
    puts("PASS NFQ-CFG-T18");
    o=reset();o.enable_fw=1;add(DATA,16,1);add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && firewall_checks==1 && cycle_checks==1 && serviced==2);
    puts("PASS MAINT-T21");
    o=reset();o.enable_fw=1;o.rules_chk_threshold=2;add(IDLE,0,0);add(IDLE,0,0);add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && firewall_checks==2 && cycle_checks==2 && deep_checks==1 && !o.check_rules_ctr);
    puts("PASS MAINT-T22"); puts("PASS MAINT-PARITY-NFQ");
    o=reset();o.test=1;o.enable_fw=1;add(IDLE,0,0);add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && !firewall_checks && !cycle_checks);
    o=reset();add(IDLE,0,0);add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && !firewall_checks && cycle_checks==1);
    puts("PASS MAINT-T23");
    o=reset();o.enable_fw=1;finish=1;add(IDLE,0,0);
    assert(nfq_capture(&o)==0 && !firewall_checks && !cycle_checks && close_calls==1);
    puts("PASS MAINT-T24");
    return 0;
}
