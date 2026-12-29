/* GPL-2.0-or-later. Test the reviewed UDP contract with inert test doubles.
 * No daemon, real sockets, firewall commands, or SPA credentials are used.
 */
#include <assert.h>
#include <stdio.h>
#include <stdarg.h>
#include "../server/udp_server.c"
#include "../server/capture_maintenance.c"

enum event { WAIT_TIMEOUT, WAIT_INTERRUPT, WAIT_ERROR, RECEIVE_TEXT, RECEIVE_EMPTY,
             RECEIVE_SHORT, RECEIVE_RETRY, RECEIVE_INTERRUPTED, RECEIVE_FATAL,
             WAIT_NOT_READABLE, WAIT_TERMINAL };
static enum event events[8];
static size_t event_count, event_index;
static int opened, bound, closed, calls, fail_close, address_failure;
static int descriptor, setup_failure, expected_timeout, readiness_failure;
static int waits, receives, get_flags, set_flags;
static unsigned int last_length;
static int readied, firewall_checks, cycle_checks, deep_checks;
static struct sockaddr_in peer, local;

void log_msg(int level, char *format, ...) {(void)level; (void)format;}
int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_INET && type == SOCK_DGRAM && protocol == 0);
    ++opened;
    if(setup_failure == 1) {errno=EIO; return -1;}
    return descriptor;
}
int __wrap_fcntl(int fd, int cmd, ...)
{
    assert(fd == descriptor && (cmd == F_GETFL || cmd == F_SETFL));
    if(cmd == F_GETFL) {
        ++get_flags;
        if(setup_failure == 2) {errno=EIO; return -1;}
    } else {
        va_list ap;
        int flags;
        ++set_flags;
        va_start(ap,cmd);
        flags=va_arg(ap,int);
        va_end(ap);
        assert(flags & O_NONBLOCK);
        if(setup_failure == 3) {errno=EIO; return -1;}
    }
    return 0;
}
int __wrap_bind(int fd, const struct sockaddr *a, socklen_t n)
{
    assert(fd == descriptor && a && n == sizeof(local));
    ++bound;
    if(setup_failure == 4) {errno=EIO; return -1;}
    return 0;
}
int __wrap_close(int fd)
{
    assert(fd == descriptor);
    ++closed;
    if(fail_close)
    {
        errno = EIO;
        return -1;
    }
    return 0;
}
int __wrap_ppoll(struct pollfd *r, nfds_t n, const struct timespec *tv,
        const sigset_t *mask)
{
    assert(n == 1 && r && r->fd == descriptor && r->events == POLLIN &&
            r->revents == 0 && tv && !mask);
    assert(tv->tv_sec == expected_timeout / 1000000 &&
            tv->tv_nsec == (long)(expected_timeout % 1000000) * 1000L);
    assert(event_index < event_count);
    ++waits;
    switch(events[event_index++])
    {
        case WAIT_TIMEOUT: return 0;
        case WAIT_INTERRUPT: errno = EINTR; return -1;
        case WAIT_ERROR: errno = EIO; return -1;
        case WAIT_NOT_READABLE: return 1;
        case WAIT_TERMINAL: r->revents=POLLERR; return 1;
        default: r->revents=POLLIN; return 1;
    }
}
ssize_t __wrap_recvfrom(int fd, void *b, size_t n, int flags,
        struct sockaddr *a, socklen_t *len)
{
    size_t size = MIN_SPA_DATA_SIZE;
    ++receives;
    assert(fd == descriptor && n == MAX_SPA_PACKET_LEN + 1u && flags == 0);
    assert(a && len && *len == sizeof(peer) && event_index > 0);
    switch(events[event_index-1])
    {
        case RECEIVE_TEXT: break;
        case RECEIVE_EMPTY: size = 0; break;
        case RECEIVE_SHORT: size = 1; break;
        case RECEIVE_RETRY: errno = EAGAIN; return -1;
        case RECEIVE_INTERRUPTED: errno = EINTR; return -1;
        case RECEIVE_FATAL: errno = EIO; return -1;
        default: assert(0);
    }
    memset(b, 'A', size);
    memcpy(a, &peer, sizeof(peer));
    *len = sizeof(peer);
    return (ssize_t)size;
}
const char *__wrap_inet_ntop(int af, const void *src, char *dst, socklen_t n)
{
    const char value[] = "192.0.2.1";
    assert(af == AF_INET && src && dst);
    if(address_failure || n < sizeof(value))
        return NULL;
    memcpy(dst,value,sizeof(value));
    return dst;
}
int sig_do_stop(void) {return event_index >= event_count;}
void incoming_spa(fko_srv_options_t *o)
{
    ++calls;
    last_length = o->spa_pkt.packet_data_len;
    assert(last_length == MIN_SPA_DATA_SIZE);
    assert(o->spa_pkt.packet_data[last_length] == '\0');
    assert(o->spa_pkt.packet_src_ip == peer.sin_addr.s_addr);
    assert(o->spa_pkt.packet_src_port == ntohs(peer.sin_port));
    o->spa_pkt.packet_data_len = 0;
}
void check_firewall_rules(const fko_srv_options_t * const o,const int all)
{assert(o && !o->test && o->enable_fw);deep_checks+=all;++firewall_checks;}
void cmd_cycle_close(fko_srv_options_t *o) {assert(o && !o->test);++cycle_checks;}
int readiness_pending(const struct readiness *r)
{return r != NULL && r->state == RDY_STARTING;}
int readiness_capture(struct readiness *r, enum rdy_capture backend, int stopping)
{
    assert(r && backend == RDY_UDP && opened == 1 && bound == 1 && !closed);
    assert(!stopping);
    ++readied;
    assert(!waits);
    if(readiness_failure) {errno=EIO; return -1;}
    r->state = RDY_READY;
    return 1;
}

static fko_srv_options_t reset(void)
{
    fko_srv_options_t o = {0};
    o.test = 1;
    o.udpserv_port = 10000;
    o.udpserv_select_timeout = expected_timeout = 1000;
    descriptor=7;
    setup_failure=readiness_failure=0;
    waits=receives=get_flags=set_flags=0;
    o.verbose = 1;
    opened = bound = closed = calls = fail_close = address_failure = readied = 0;
    firewall_checks=cycle_checks=deep_checks=0;
    last_length = 0;
    event_count = event_index = 0;
    memset(&peer,0,sizeof(peer));
    memset(&local,0,sizeof(local));
    peer.sin_family = local.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(0xc0000201u);
    peer.sin_port = htons(1234);
    local.sin_port = htons(10000);
    return o;
}
static void add(enum event e)
{
    assert(event_count < sizeof(events)/sizeof(events[0]));
    events[event_count++] = e;
}
static void pass(int n) {printf("PASS UDP-T%02d\n",n);}

static void fd_pass(int n) {printf("PASS UDP-FD-T%02d\n",n);}

/* Only inert syscall doubles exercise this wait contract. */
static void descriptor_contract(void)
{
    fko_srv_options_t o;
    struct readiness r = READINESS_INIT;
    int i;

    o=reset();
    assert(run_udp_server(&o)==0 && opened==1 && bound==1 &&
            get_flags==1 && set_flags==1 && closed==1); fd_pass(1);
    for(i=1;i<=4;++i)
    {
        o=reset(); setup_failure=i;
        assert(run_udp_server(&o)==-1 && opened==1 &&
                closed==(i!=1) && waits==0 && receives==0);
        fd_pass(i+1);
    }

    o=reset(); descriptor=37; add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && waits==1 && receives==1 &&
            calls==1 && closed==1); fd_pass(6);

    o=reset(); o.udpserv_select_timeout=expected_timeout=1; add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && waits==1 && receives==0); fd_pass(7);
    o=reset(); o.udpserv_select_timeout=expected_timeout=500000; add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && waits==1 && receives==0); fd_pass(8);
    o=reset(); o.udpserv_select_timeout=expected_timeout=RCHK_MAX_UDPSERV_SELECT_TIMEOUT;
    add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && waits==1 && receives==0); fd_pass(9);
    o=reset(); o.udpserv_select_timeout=expected_timeout=1000123; add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && waits==1);
    o=reset(); o.udpserv_select_timeout=0;
    assert(run_udp_server(&o)==-1 && opened==0 && closed==0);
    fd_pass(10);

    o=reset(); add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && waits==1 && !receives && !o.packet_ctr); fd_pass(11);
    o=reset(); add(WAIT_INTERRUPT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && waits==2 && receives==1 && calls==1); fd_pass(12);
    o=reset(); add(WAIT_INTERRUPT);
    assert(run_udp_server(&o)==0 && waits==1 && !receives && closed==1); fd_pass(13);
    o=reset(); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && waits==1 && receives==1 && calls==1); fd_pass(14);
    o=reset(); add(WAIT_ERROR);
    assert(run_udp_server(&o)==-1 && waits==1 && !receives && closed==1); fd_pass(15);
    o=reset(); add(WAIT_NOT_READABLE);
    assert(run_udp_server(&o)==-1 && !receives && !calls && closed==1);
    o=reset(); add(WAIT_TERMINAL);
    assert(run_udp_server(&o)==-1 && !receives && !calls && closed==1); fd_pass(16);
    o=reset(); add(RECEIVE_TEXT); add(WAIT_TIMEOUT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && waits==3 && receives==2 && calls==2); fd_pass(17);

    o=reset(); add(RECEIVE_RETRY); add(RECEIVE_EMPTY); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && receives==3 && calls==1); fd_pass(18);
    o=reset(); add(RECEIVE_SHORT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && o.packet_ctr==2 && calls==1); fd_pass(19);
    o=reset(); r.state=RDY_STARTING; o.readiness=&r; add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && readied==1 && r.state==RDY_READY);
    o=reset(); r.state=RDY_STARTING; o.readiness=&r; readiness_failure=1; add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==-1 && readied==1 && waits==0 && closed==1); fd_pass(20);
    o=reset(); add(WAIT_ERROR);
    assert(run_udp_server(&o)==-1 && closed==1); fd_pass(21);
    o=reset(); fail_close=1;
    assert(run_udp_server(&o)==-1 && closed==1); fd_pass(22);
}

int main(void)
{
    fko_srv_options_t o;
    spa_pkt_info_t p = {0}, unchanged = {0};
    char data[MAX_SPA_PACKET_LEN+1], text[MAX_IPV4_STR_LEN];
    struct readiness r = READINESS_INIT;
    memset(data,'A',sizeof(data));

    o=reset(); assert(run_udp_server(&o)==0 && opened==1 && bound==1 && closed==1); pass(1);
    o=reset(); add(WAIT_TIMEOUT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && event_index==2 && calls==1); pass(2);
    o=reset(); add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && !calls && !o.packet_ctr); pass(3);
    o=reset(); add(WAIT_INTERRUPT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && calls==1); pass(4);
    o=reset(); add(RECEIVE_RETRY); add(RECEIVE_TEXT);
    assert(udp_classify_receive(-1,EAGAIN)==UDP_RX_RETRY &&
           udp_classify_receive(-1,EWOULDBLOCK)==UDP_RX_RETRY &&
           run_udp_server(&o)==0 && calls==1 && o.packet_ctr==1); pass(5);
    o=reset(); add(RECEIVE_INTERRUPTED); add(RECEIVE_TEXT);
    assert(udp_classify_receive(-1,EINTR)==UDP_RX_RETRY &&
           run_udp_server(&o)==0 && calls==1 && o.packet_ctr==1); pass(6);
    o=reset(); add(RECEIVE_FATAL);
    assert(udp_classify_receive(-1,EIO)==UDP_RX_ERROR &&
           run_udp_server(&o)==-1 && closed==1 && !calls && !o.packet_ctr); pass(7);
    o=reset(); add(RECEIVE_EMPTY);
    assert(udp_classify_receive(0,0)==UDP_RX_EMPTY &&
           run_udp_server(&o)==0 && !calls && !o.packet_ctr); pass(8);
    assert(!udp_prepare_packet(&p,data,MIN_SPA_DATA_SIZE-1,&peer,sizeof(peer),&local));
    assert(udp_prepare_packet(&p,data,MIN_SPA_DATA_SIZE,&peer,sizeof(peer),&local)); pass(9);
    assert(udp_classify_receive(MAX_SPA_PACKET_LEN,0)==UDP_RX_DATA &&
           udp_prepare_packet(&p,data,MAX_SPA_PACKET_LEN,&peer,sizeof(peer),&local)); pass(10);
    assert(udp_classify_receive(MAX_SPA_PACKET_LEN+1,0)==UDP_RX_DISCARD); pass(11);
    assert(p.packet_data_len==MAX_SPA_PACKET_LEN &&
           memcmp(p.packet_data,data,p.packet_data_len)==0);
    data[0]='\0';
    assert(!udp_prepare_packet(&p,data,MIN_SPA_DATA_SIZE,&peer,sizeof(peer),&local) &&
           p.packet_data_len==MAX_SPA_PACKET_LEN);
    data[0]='A'; pass(12);
    assert(p.packet_data[p.packet_data_len]=='\0'); pass(13);
    p=unchanged;
    assert(!udp_prepare_packet(&p,data,MIN_SPA_DATA_SIZE,&peer,0,&local) &&
           p.packet_data_len==0);
    peer.sin_family=AF_UNSPEC;
    assert(!udp_prepare_packet(&p,data,MIN_SPA_DATA_SIZE,&peer,sizeof(peer),&local));
    peer.sin_family=AF_INET; pass(14);
    assert(strcmp(udp_source_text(&peer,text,sizeof(text)),"192.0.2.1")==0); pass(15);
    address_failure=1;
    assert(strcmp(udp_source_text(&peer,text,sizeof(text)),"unknown")==0); pass(16);
    o=reset(); add(RECEIVE_SHORT);
    assert(run_udp_server(&o)==0 && !calls && o.packet_ctr==1); pass(17);
    o=reset(); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && calls==1 && last_length==MIN_SPA_DATA_SIZE); pass(18);
    o=reset(); add(RECEIVE_EMPTY); add(RECEIVE_SHORT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && o.packet_ctr==2 && calls==1); pass(19);
    o=reset(); o.packet_ctr_limit=1; add(RECEIVE_TEXT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && calls==1 && event_index==1 && o.packet_ctr==1); pass(20);
    assert(udp_prepare_packet(&p,data,MAX_SPA_PACKET_LEN,&peer,sizeof(peer),&local));
    assert(udp_prepare_packet(&p,data,MIN_SPA_DATA_SIZE,&peer,sizeof(peer),&local) &&
           p.packet_data_len==MIN_SPA_DATA_SIZE && p.packet_data[p.packet_data_len]=='\0');
    o=reset(); add(RECEIVE_TEXT); add(RECEIVE_SHORT); add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && calls==2 && o.packet_ctr==3); pass(21);
    o=reset(); add(WAIT_INTERRUPT);
    assert(run_udp_server(&o)==0 && closed==1 && !calls); pass(22);
    o=reset(); fail_close=1; assert(run_udp_server(&o)==-1 && closed==1); pass(23);
    o=reset(); r.state=RDY_STARTING; o.readiness=&r; add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && readied==1 && r.state==RDY_READY && closed==1); pass(24);
    descriptor_contract();
    o=reset();o.test=0;o.enable_fw=1;add(RECEIVE_TEXT);
    assert(run_udp_server(&o)==0 && firewall_checks==1 && cycle_checks==1 && closed==1);
    puts("PASS MAINT-T17");
    o=reset();o.test=0;o.enable_fw=1;o.rules_chk_threshold=2;add(WAIT_TIMEOUT);add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && firewall_checks==2 && cycle_checks==2 && deep_checks==1 && !o.check_rules_ctr);
    puts("PASS MAINT-T18"); puts("PASS MAINT-PARITY-UDP");
    o=reset();o.test=0;o.enable_fw=0;add(WAIT_INTERRUPT);add(WAIT_TIMEOUT);
    assert(run_udp_server(&o)==0 && !firewall_checks && cycle_checks==2 && closed==1);
    puts("PASS MAINT-T19");
    o=reset();o.test=0;o.enable_fw=1;
    assert(run_udp_server(&o)==0 && !firewall_checks && !cycle_checks && closed==1);
    puts("PASS MAINT-T20");
    return 0;
}
