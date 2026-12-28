/* Local initialization contract tests; no daemon, manager or firewall.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "readiness.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void pass(int n) { printf("PASS RDY-LOCAL-%02d\n", n); }
static struct readiness begin(enum rdy_capture c, int tcp)
{
    struct readiness r = READINESS_INIT;
    assert(readiness_begin(&r,c,tcp,1,1,NULL)==0);
    return r;
}
static void complete(struct readiness *r)
{
    readiness_mark(r,RDY_PID);
    readiness_mark(r,RDY_REPLAY);
    readiness_mark(r,RDY_FIREWALL);
}
static int cancel(void) { return 1; }
static int listener(const char *path)
{
    struct sockaddr_un a;
    int fd = socket(AF_UNIX,SOCK_DGRAM,0);
    assert(fd>=0);
    memset(&a,0,sizeof(a)); a.sun_family=AF_UNIX;
    assert(strlen(path)<sizeof(a.sun_path));
    strcpy(a.sun_path,path);
    assert(bind(fd,(struct sockaddr *)&a,
                (socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(path)+1))==0);
    assert(fcntl(fd,F_SETFL,O_NONBLOCK)==0);
    return fd;
}
int main(void)
{
    struct readiness r=READINESS_INIT;
    int pair[2], fd, status, i;
    pid_t pid;
    char directory[]="/tmp/fwknop-rdy.XXXXXX", path[108], data[32], longpath[256];
    const enum rdy_capture modes[]={RDY_PCAP,RDY_NFQ,RDY_UDP};
    /* Mode/state and required checkpoints. */
    assert(!readiness_pending(NULL) && readiness_capture(NULL,RDY_UDP,0)==0);
    pass(1);
    assert(readiness_begin(&r,RDY_UDP,0,1,0,NULL)==0 && r.state==RDY_DISABLED);
    assert(readiness_capture(&r,RDY_UDP,0)==0); pass(2);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,0,0,1,1,NULL)<0 && r.state==RDY_FAILED); pass(3);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_NFQ,1,1,1,NULL)<0); pass(4);
    for(i=0;i<3;i++)
    {
        r=begin(modes[i],0); complete(&r);
        assert(readiness_capture(&r,modes[i],0)==1 && r.state==RDY_READY);
        assert(readiness_capture(&r,modes[i],0)==0);
    }
    pass(5);
    r=begin(RDY_UDP,0); readiness_mark(&r,RDY_PID);
    assert(readiness_capture(&r,RDY_UDP,0)<0 && r.state==RDY_FAILED); pass(6);
    r=begin(RDY_PCAP,1); complete(&r);
    assert(readiness_requires_tcp(&r));
    assert(readiness_capture(&r,RDY_PCAP,0)<0 && r.state==RDY_FAILED); pass(7);
    r=begin(RDY_PCAP,1); complete(&r); readiness_mark(&r,RDY_TCP);
    assert(readiness_capture(&r,RDY_PCAP,0)==1 && !readiness_requires_tcp(&r)); pass(8);
    r=begin(RDY_NFQ,0); complete(&r);
    assert(readiness_capture(&r,RDY_UDP,0)<0 && r.state==RDY_FAILED); pass(9);
    r=begin(RDY_UDP,0); complete(&r);
    assert(readiness_capture(&r,RDY_UDP,1)<0 && errno==EINTR); pass(10);
    r=begin(RDY_UDP,0); r.owner=0; complete(&r);
    assert(!readiness_pending(&r) && !r.completed &&
        readiness_capture(&r,RDY_UDP,0)<0); pass(11);
    r=begin(RDY_UDP,0); complete(&r);
    assert(readiness_capture(&r,RDY_UDP,0)==1);
    assert(readiness_begin(&r,RDY_PCAP,1,1,1,NULL)==0 && r.capture==RDY_UDP);
    assert(readiness_capture(&r,RDY_PCAP,0)==0); pass(12);
    readiness_end(&r); assert(r.state==RDY_STOPPING); pass(13);
    r=begin(RDY_UDP,0); readiness_end(&r);
    assert(r.state==RDY_FAILED && r.legacy_fd==-1); pass(14);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,0,"/tmp/unused")<0); pass(15);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,0,1,"/tmp/unused")<0); pass(16);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,1,"relative")<0); pass(17);
    memset(longpath,'x',sizeof(longpath)); longpath[0]='/'; longpath[sizeof(longpath)-1]=0;
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,1,longpath)<0); pass(18);
    /* Actual private local channels; no external process or network target. */
    r=begin(RDY_UDP,0);
    assert(readiness_channel(pair)==0 && pair[0]>=3 && pair[1]>=3);
    for(i=0;i<2;i++)
        assert((fcntl(pair[i],F_GETFD)&FD_CLOEXEC) && (fcntl(pair[i],F_GETFL)&O_NONBLOCK));
    pass(19);
    assert(readiness_ack(&pair[1],r.deadline)==0 && pair[1]==-1);
    assert(readiness_wait(&pair[0],r.deadline,NULL)==0 && pair[0]==-1); pass(20);
    assert(readiness_channel(pair)==0 && readiness_close(&pair[1])==0);
    assert(readiness_wait(&pair[0],r.deadline,NULL)<0 && pair[0]==-1); pass(21);
    assert(readiness_channel(pair)==0 && send(pair[1],"RR",2,0)==2);
    assert(readiness_close(&pair[1])==0 && readiness_wait(&pair[0],r.deadline,NULL)<0); pass(22);
    assert(readiness_channel(pair)==0);
    assert(readiness_wait(&pair[0],0,NULL)<0 && errno==ETIMEDOUT && pair[0]==-1);
    assert(readiness_close(&pair[1])==0); pass(23);
    assert(readiness_channel(pair)==0);
    assert(readiness_wait(&pair[0],r.deadline,cancel)<0 && errno==EINTR && pair[0]==-1);
    assert(readiness_ack(&pair[1],r.deadline)<0 && pair[1]==-1); pass(24);
    assert(readiness_channel(pair)==0);
    assert(readiness_legacy_child(&r,&pair[1])==0 && pair[1]==-1);
    assert(readiness_detach(&r)==0 && r.state==RDY_DISABLED && r.legacy_fd==-1);
    assert(readiness_wait(&pair[0],r.deadline,NULL)<0); pass(25);
    r=begin(RDY_UDP,0); assert(readiness_channel(pair)==0);
    pid=fork(); assert(pid>=0);
    if(pid==0)
    {
        assert(readiness_close(&pair[0])==0);
        assert(readiness_legacy_child(&r,&pair[1])==0);
        complete(&r); assert(readiness_capture(&r,RDY_UDP,0)==1);
        _exit(0);
    }
    assert(readiness_close(&pair[1])==0);
    assert(readiness_wait(&pair[0],r.deadline,NULL)==0);
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    pass(26);
    r=begin(RDY_UDP,0); assert(readiness_channel(pair)==0);
    assert(readiness_legacy_child(&r,&pair[1])==0);
    readiness_end(&r);
    assert(readiness_wait(&pair[0],r.deadline,NULL)<0); pass(27);
    /* Inert private datagram receiver, not systemd. */
    assert(mkdtemp(directory));
    assert(snprintf(path,sizeof(path),"%s/notify",directory)>0);
    fd=listener(path);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,1,path)==0);
    complete(&r);
    assert(readiness_capture(&r,RDY_UDP,0)==1);
    assert(recv(fd,data,sizeof(data),0)==7 && memcmp(data,"READY=1",7)==0); pass(28);
    assert(readiness_capture(&r,RDY_UDP,0)==0);
    assert(recv(fd,data,sizeof(data),0)<0 && (errno==EAGAIN || errno==EWOULDBLOCK)); pass(29);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,1,path)==0);
    readiness_mark(&r,RDY_PID);
    assert(readiness_capture(&r,RDY_UDP,0)<0);
    assert(recv(fd,data,sizeof(data),0)<0 && (errno==EAGAIN || errno==EWOULDBLOCK)); pass(30);
    assert(close(fd)==0 && unlink(path)==0);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,1,path)==0);
    complete(&r);
    assert(readiness_capture(&r,RDY_UDP,0)<0 && r.state==RDY_FAILED);
    assert(rmdir(directory)==0); pass(31);
    r=begin(RDY_UDP,0); r.deadline=0; complete(&r);
    assert(readiness_capture(&r,RDY_UDP,0)<0 && r.state==RDY_FAILED); pass(32);
    r=(struct readiness)READINESS_INIT;
    assert(readiness_begin(&r,RDY_UDP,0,1,1,"")<0 && r.state==RDY_FAILED);
    assert(readiness_begin(&r,RDY_UDP,0,1,1,NULL)<0 && r.state==RDY_FAILED);
    assert(readiness_capture(&r,RDY_UDP,0)<0); pass(33);
    r=begin(RDY_UDP,0); readiness_mark(&r,RDY_TCP | 0x100u);
    assert(r.completed==0); complete(&r);
    assert(readiness_capture(&r,RDY_UDP,0)==1); pass(34);
    /* Missing standard streams must not become owned channel endpoints. */
    pid=fork(); assert(pid>=0);
    if(pid==0)
    {
        assert(close(STDIN_FILENO)==0);
        assert(close(STDOUT_FILENO)==0);
        assert(readiness_channel(pair)==0 && pair[0]>=3 && pair[1]>=3);
        assert(readiness_close(&pair[0])==0 && readiness_close(&pair[1])==0);
        _exit(0);
    }
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    pass(35);
#if defined(__linux__)
    {
        /* Private abstract receiver, with an address scoped to this test. */
        struct sockaddr_un a;
        int n=snprintf(path,sizeof(path),"@fwknop-rdy-%ld",(long)getpid());
        assert(n>1 && (size_t)n<sizeof(a.sun_path));
        memset(&a,0,sizeof(a)); a.sun_family=AF_UNIX;
        memcpy(a.sun_path+1,path+1,(size_t)n-1);
        fd=socket(AF_UNIX,SOCK_DGRAM,0);
        assert(fd>=0);
        assert(bind(fd,(struct sockaddr *)&a,
                (socklen_t)(offsetof(struct sockaddr_un,sun_path)+(size_t)n))==0);
        assert(fcntl(fd,F_SETFL,O_NONBLOCK)==0);
        r=(struct readiness)READINESS_INIT;
        assert(readiness_begin(&r,RDY_NFQ,0,1,1,path)==0);
        complete(&r);
        assert(readiness_capture(&r,RDY_NFQ,0)==1);
        assert(recv(fd,data,sizeof(data),0)==7 && memcmp(data,"READY=1",7)==0);
        assert(close(fd)==0);
    }
    pass(36);
#else
    puts("SKIP RDY-LOCAL-36 (Linux abstract UNIX socket only)");
#endif
    return 0;
}
