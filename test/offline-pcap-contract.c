/* Offline policy contract: no network or privileged resource operations. */
#include <assert.h>
#ifdef NDEBUG
#error "Assertions are required"
#endif
#include <stdio.h>
#include "common.h"
#if defined(OFFLINE_MODEL_COMMAND)
#include "fwknopd_common.h"
#include "cmd_cycle.h"
#include "access.h"
#include "extcmd.h"
void log_msg(int level,char *format,...){(void)level;(void)format;}
int expand_acc_port_list(acc_port_list_t **p,char *s)
{(void)p;(void)s;assert(0);return -1;}
void free_acc_port_list(acc_port_list_t *p){(void)p;assert(0);}
int run_extcmd(const char *cmd,char *buf,const size_t sz,const int err,
        const int timeout,int *status,const fko_srv_options_t * const o)
{(void)cmd;(void)buf;(void)sz;(void)err;(void)timeout;(void)status;(void)o;assert(0);return -1;}
int main(void)
{
    fko_srv_options_t o={0};acc_stanza_t a={0};spa_data_t d={0};
    cmd_cycle_list_t node={0};int result=0;
    o.offline_pcap=1;o.test=1;
    assert(cmd_cycle_open(&o,&a,&d,0,&result)==0 && !o.cmd_cycle_list);
    o.cmd_cycle_list=&node;
    cmd_cycle_close(&o);
    assert(o.cmd_cycle_list==&node && !node.close_failed);
    puts("PASS OFFLINE-COMMAND-ISOLATION");
    return 0;
}
#elif defined(OFFLINE_MODEL_CACHE)
#include "fwknopd_common.h"
#include "replay_cache.h"
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
void log_msg(int level,char *format,...){(void)level;(void)format;}
int main(int argc,char **argv)
{
    static const char header[]="# <digest> <proto> <src_ip> <src_port> <dst_ip> <dst_port> <time>\n";
    char path[4096], buf[sizeof(header)];
    struct stat before,after;
    fko_srv_options_t o={0};int fd,n;
    assert(argc==2 && argv[1][0]=='/');
    umask(0077);assert(!mkdir(argv[1],0700));
    n=snprintf(path,sizeof(path),"%s/cache",argv[1]);
    assert(n>0 && (size_t)n<sizeof(path));
    o.offline_pcap=1;o.test=1;
    o.config[CONF_DIGEST_FILE]=path;
    o.config[CONF_ENABLE_DIGEST_PERSISTENCE]="Y";
    o.config[CONF_ENABLE_SPA_PACKET_AGING]="Y";
    assert(replay_cache_init(&o)<0 && !o.digest_cache);
    assert(access(path,F_OK)!=0);
    puts("PASS OFFLINE-CACHE-NO-CREATE");
    fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);assert(fd>=0);
    assert(write(fd,header,sizeof(header)-1)==(ssize_t)(sizeof(header)-1));
    assert(!close(fd) && !stat(path,&before));
    assert(replay_cache_init(&o)==0 && o.digest_cache);
    free_replay_list(&o);
    assert(!o.digest_cache && !stat(path,&after));
    assert(before.st_ino==after.st_ino && before.st_size==after.st_size && before.st_mode==after.st_mode);
    fd=open(path,O_RDONLY);assert(fd>=0);
    assert(read(fd,buf,sizeof(buf))==(ssize_t)(sizeof(header)-1));
    assert(!memcmp(buf,header,sizeof(header)-1) && !close(fd));
    puts("PASS OFFLINE-CACHE-READONLY");
    o.test=0;assert(replay_cache_init(&o)<0 && !o.digest_cache);
    o.test=1;o.rotate_digest_cache=1;
    assert(replay_cache_init(&o)<0 && !o.digest_cache);
    puts("PASS OFFLINE-CACHE-REJECT-MUTATION");
    n=snprintf(path,sizeof(path),"%s/cache.lock",argv[1]);assert(n>0 && (size_t)n<sizeof(path));
    assert(access(path,F_OK)!=0);
    puts("PASS OFFLINE-CACHE-NO-SIDECAR");
    return 0;
}
#else
#if defined(OFFLINE_MODEL_DBM)
#undef USE_FILE_CACHE
#define USE_FILE_CACHE 0
#elif defined(OFFLINE_MODEL_NO_CACHE)
#define NO_DIGEST_CACHE 1
#endif
#define main unused_offline_daemon_main
#include "../server/fwknopd.c"
#undef main

static void reset(fko_srv_options_t *o)
{
    memset(o,0,sizeof(*o));
    o->cli_mode=CLI_MODE_RUN;
    o->test=1;
    o->foreground=1;
    o->config[CONF_ENABLE_UDP_SERVER]="N";
    o->config[CONF_PCAP_FILE]="inert.pcap";
}
int main(void)
{
    fko_srv_options_t o;
    reset(&o);
#if !USE_FILE_CACHE || defined(NO_DIGEST_CACHE)
    assert(offline_profile_error(&o,CAPTURE_PCAP,0) && !o.offline_pcap);
    o.config[CONF_PCAP_FILE]=NULL;
    assert(!offline_profile_error(&o,CAPTURE_PCAP,0) && !o.offline_pcap);
    puts("PASS OFFLINE-UNSUPPORTED-BUILD");
#else
    assert(!offline_profile_error(&o,CAPTURE_PCAP,0) && o.offline_pcap);
    puts("PASS OFFLINE-CLASSIFY-FILE");
    for(int i=CAPTURE_PCAP;i<=CAPTURE_UDP;++i) {
        reset(&o);o.config[CONF_PCAP_FILE]=NULL;
        assert(!offline_profile_error(&o,(enum capture_backend)i,0) && !o.offline_pcap);
    }
    puts("PASS OFFLINE-LIVE-POLICY");
    reset(&o);o.config[CONF_PCAP_FILE]="";
    assert(offline_profile_error(&o,CAPTURE_PCAP,0) && !o.offline_pcap);
    reset(&o);assert(offline_profile_error(&o,CAPTURE_UDP,0) && !o.offline_pcap);
    assert(offline_profile_error(&o,CAPTURE_NFQ,0) && !o.offline_pcap);
    assert(offline_profile_error(&o,CAPTURE_NONE,0) && !o.offline_pcap);
    puts("PASS OFFLINE-SOURCE-REJECT");
    reset(&o);o.test=0;assert(offline_profile_error(&o,CAPTURE_PCAP,0));
    reset(&o);o.foreground=0;assert(offline_profile_error(&o,CAPTURE_PCAP,0));
    reset(&o);o.afl_fuzzing=1;assert(offline_profile_error(&o,CAPTURE_PCAP,0));
    reset(&o);o.rotate_digest_cache=1;assert(offline_profile_error(&o,CAPTURE_PCAP,0));
    assert(!o.offline_pcap);
    puts("PASS OFFLINE-PROFILE-REJECT");
    reset(&o);assert(offline_profile_error(&o,CAPTURE_PCAP,1) && !o.offline_pcap);
    puts("PASS OFFLINE-RELOAD-REJECT");
    reset(&o);o.cli_mode=CLI_MODE_VALIDATE_CONFIG;
    assert(!offline_profile_error(&o,CAPTURE_NONE,0) && !o.offline_pcap);
    puts("PASS OFFLINE-TERMINAL-UNCHANGED");
#endif
    return 0;
}
#endif
