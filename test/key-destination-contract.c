/* SPDX-License-Identifier: GPL-2.0-or-later
 * Ordinary-file smoke check and controlled metadata/IO doubles.
 * No generated keys, external destinations or daemon access.
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../common/fko_util.h"

static struct {
    int absent, fail_lookup, fail_open, fail_stat, fail_stream, fail_truncate;
    int fail_close, native, opens, closes, streams, truncates, stats, lookups;
    mode_t before_mode, actual_mode, requested_mode;
    uid_t actual_uid;
    nlink_t before_links, actual_links;
    const char *path;
} m;
static int model_lookup(const char *path, struct stat *info)
{
    if(m.native) return lstat(path, info);
    assert(strcmp(path,m.path)==0);
    ++m.lookups;
    if(m.fail_lookup || m.absent) {
        errno=m.fail_lookup ? EIO : ENOENT;
        return -1;
    }
    memset(info,0,sizeof(*info));
    info->st_mode=m.before_mode; info->st_nlink=m.before_links;
    info->st_dev=1; info->st_ino=2;
    return 0;
}
static int model_open(const char *path, int flags, ...)
{
    if(m.native) {
        if(flags & O_CREAT) {
            va_list ap; int mode;
            va_start(ap,flags); mode=va_arg(ap,int); va_end(ap);
            return open(path,flags,mode);
        }
        return open(path,flags);
    }
    assert(strcmp(path,m.path)==0 && !(flags & O_TRUNC));
    if(flags & O_CREAT) {
        va_list ap;
        va_start(ap,flags);
        m.requested_mode=(mode_t)va_arg(ap,int);
        va_end(ap);
    }
    ++m.opens;
    if(m.fail_open) {errno=EACCES;return -1;}
    return 42;
}
static int model_stat(int fd, struct stat *info)
{
    if(m.native) return fstat(fd,info);
    assert(fd==42); ++m.stats;
    if(m.fail_stat) {errno=EIO;return -1;}
    memset(info,0,sizeof(*info));
    info->st_mode=m.actual_mode; info->st_nlink=m.actual_links;
    info->st_uid=m.actual_uid;
    info->st_dev=1; info->st_ino=2;
    return 0;
}
static FILE *model_stream(int fd, const char *mode)
{
    if(m.native) return fdopen(fd,mode);
    assert(fd==42 && strcmp(mode,"w")==0);
    ++m.streams;
    if(m.fail_stream) {errno=EMFILE;return NULL;}
    return stderr;
}
static int model_truncate(int fd, off_t length)
{
    if(m.native) return ftruncate(fd,length);
    assert(fd==42 && length==0 && m.stats==1 && m.streams==1);
    ++m.truncates;
    if(m.fail_truncate) {errno=EIO;return -1;}
    return 0;
}
static int model_close(int fd)
{
    if(m.native) return close(fd);
    assert(fd==42); ++m.closes;
    if(m.fail_close) {errno=EBADF;return -1;}
    return 0;
}
static int model_fclose(FILE *stream)
{
    if(m.native) return fclose(stream);
    assert(stream==stderr); ++m.closes;
    if(m.fail_close) {errno=EBADF;return EOF;}
    return 0;
}
#undef lstat
#undef fstat
#undef open
#undef fdopen
#undef ftruncate
#undef close
#undef fclose
#define lstat model_lookup
#define fstat model_stat
#define open model_open
#define fdopen model_stream
#define ftruncate model_truncate
#define close model_close
#define fclose model_fclose
#include "../common/fko_util.c"
#undef lstat
#undef fstat
#undef open
#undef fdopen
#undef ftruncate
#undef close
#undef fclose

static void reset(void)
{
    memset(&m,0,sizeof(m));
    m.path="fixture";
    m.before_mode=m.actual_mode=S_IFREG|S_IRUSR|S_IWUSR;
    m.actual_uid=geteuid();
    m.before_links=m.actual_links=1;
}
static int prepare(void)
{
    FILE *stream=stdout;
    int rc=key_destination_open(m.path,&stream);
    assert(rc ? stream==NULL : stream==stderr);
    return rc;
}
static void pass(int n) {printf("PASS KEY-DST-T%02d\n",n);}
static void perm_pass(int n) {printf("PASS KEY-PERM-T%02d\n",n);}

/* Permission checks exercise only private ordinary files with inert text,
 * or synthetic metadata. Never use real key material or external paths.
 */
static void permission_contract(void)
{
    char dir[]="/tmp/fwknop-key-perm.XXXXXXXX";
    char path[256], restricted[256], contents[32];
    struct stat created, after;
    FILE *stream=NULL, *readback;
    mode_t saved, observed;
    uid_t other=geteuid()==0 ? 1 : 0;
    int i;

    reset(); m.absent=1;
    assert(prepare()==0 && m.requested_mode==0600 && m.truncates==0);
    perm_pass(1);

    saved=umask(077);
    reset();m.native=1;
    assert(mkdtemp(dir)!=NULL);
    assert(snprintf(path,sizeof(path),"%s/file",dir)>0);
    assert(snprintf(restricted,sizeof(restricted),"%s/restricted",dir)>0);
    assert(key_destination_open(path,&stream)==0 && stream);
    assert(fstat(fileno(stream),&created)==0 && (created.st_mode & 07777)==0600);
    perm_pass(2);

    /* A restrictive mask is honored; the rejected new fixture stays empty. */
    assert(umask(0200)==077);
    {
        FILE *rejected=NULL;
        int rc=key_destination_open(restricted,&rejected);
        observed=umask(077);
        assert(rc==EACCES && rejected==NULL);
        assert(stat(restricted,&after)==0 &&
                (after.st_mode & 07777)==0400 && after.st_size==0);
        assert(unlink(restricted)==0);
    }
    perm_pass(3);
    assert(observed==0200);
    perm_pass(4);

    assert(created.st_uid==geteuid());
    perm_pass(5);
    assert(fputs("first literal",stream)>=0 && fclose(stream)==0);
    readback=fopen(path,"r");
    assert(readback && fgets(contents,sizeof(contents),readback));
    assert(strcmp(contents,"first literal")==0 && fclose(readback)==0);
    perm_pass(6);

    assert(key_destination_open(path,&stream)==0 && stream);
    assert(fputs("second",stream)>=0 && fclose(stream)==0);
    readback=fopen(path,"r");
    assert(readback && fgets(contents,sizeof(contents),readback));
    assert(strcmp(contents,"second")==0 && fclose(readback)==0);
    perm_pass(7);
    assert(stat(path,&after)==0 && (after.st_mode & 07777)==(created.st_mode & 07777));
    perm_pass(8);
    assert(after.st_uid==created.st_uid && after.st_gid==created.st_gid);
    assert(unlink(path)==0 && rmdir(dir)==0);
    assert(umask(saved)==077);
    perm_pass(9);

    reset();m.actual_mode|=S_IRGRP;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    reset();m.actual_mode|=S_IWOTH;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    reset();m.actual_mode=S_IFREG|S_IRUSR;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    perm_pass(10);

    reset();m.actual_uid=other;
    assert(prepare()==EACCES && !m.streams && !m.truncates);
    reset();m.absent=1;m.actual_uid=other;
    assert(prepare()==EACCES && !m.streams && !m.truncates);
    perm_pass(11);

    reset();m.actual_mode|=S_ISUID;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    reset();m.actual_mode|=S_ISGID;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    reset();m.actual_mode|=S_IXUSR;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    perm_pass(12);

    reset();m.fail_stat=1;
    assert(prepare()==EIO && m.closes==1 && !m.streams && !m.truncates);
    perm_pass(13);

    reset();m.before_mode=m.actual_mode=S_IFREG|S_IRUSR;
    assert(prepare()==EACCES && !m.truncates && !m.streams);
    perm_pass(14);

    reset();m.actual_uid=other;
    assert(prepare()==EACCES && !m.streams);
    perm_pass(15); /* prepare() also verifies that the output pointer is NULL. */

    reset();m.actual_mode|=S_IRGRP;
    assert(prepare()==EACCES && m.opens==1 && m.closes==1);
    perm_pass(16);

    reset();m.actual_uid=other;m.fail_close=1;
    assert(prepare()==EACCES && m.closes==1);
    reset();m.fail_stat=1;m.fail_close=1;
    assert(prepare()==EIO && m.closes==1);
    perm_pass(17);

    for(i=0;i<32;++i) {
        reset();m.actual_uid=other;
        assert(prepare()==EACCES && m.opens==1 && m.closes==1 &&
                !m.streams && !m.truncates);
    }
    perm_pass(18);
}
int main(void)
{
    char dst[8]={0}, dir[]="/tmp/fwknop-key-dst.XXXXXXXX", path[256];
    char contents[32];
    FILE *stream=NULL, *readback;
    assert(dst[0]==0);pass(1);
    assert(key_destination_set(dst,sizeof(dst),"file")==0);pass(2);
    memset(dst,0,sizeof(dst));
    assert(key_destination_set(dst,sizeof(dst),"")==EINVAL && !dst[0]);pass(3);
    assert(key_destination_set(dst,sizeof(dst),"1234567")==0);pass(4);
    memset(dst,0,sizeof(dst));
    assert(key_destination_set(dst,sizeof(dst),"12345678")==EINVAL && !dst[0]);pass(5);
    assert(key_destination_set(dst,sizeof(dst),"a b")==0 && strcmp(dst,"a b")==0);pass(6);
    assert(key_destination_set(dst,sizeof(dst),"other")==EINVAL && strcmp(dst,"a b")==0);pass(7);
    assert(key_destination_supported() && key_destination_set(NULL,0,"file")==EINVAL);
    assert(key_destination_open(NULL,&stream)==EINVAL && !stream);pass(8);

    /* A private, ordinary-file smoke check using inert text only. */
    reset();m.native=1;
    assert(mkdtemp(dir)!=NULL);
    assert(snprintf(path,sizeof(path),"%s/file",dir)>0);
    assert(key_destination_open(path,&stream)==0 && stream);
    assert(fputs("first literal",stream)>=0 && fclose(stream)==0);
    readback=fopen(path,"r");assert(readback && fgets(contents,sizeof(contents),readback));
    assert(strcmp(contents,"first literal")==0 && fclose(readback)==0);pass(9);
    assert(key_destination_open(path,&stream)==0 && stream);
    assert(fputs("second",stream)>=0 && fclose(stream)==0);
    readback=fopen(path,"r");assert(readback && fgets(contents,sizeof(contents),readback));
    assert(strcmp(contents,"second")==0 && fclose(readback)==0);
    assert(unlink(path)==0 && rmdir(dir)==0);pass(10);

    reset();assert(prepare()==0 && m.opens==1);pass(11);
    reset();m.path="/fixture";assert(prepare()==0 && m.opens==1);pass(12);
    reset();m.before_mode=S_IFDIR;assert(prepare()==EINVAL && !m.opens);pass(13);
    reset();m.before_mode=S_IFLNK;assert(prepare()==EINVAL && !m.opens);pass(14);
    reset();m.before_links=2;assert(prepare()==EINVAL && !m.opens);pass(15);
    reset();m.actual_mode=S_IFDIR;
    assert(prepare()==EINVAL && m.closes==1 && !m.truncates && !m.streams);pass(16);
    reset();assert(prepare()==0 && m.streams==1 && m.closes==0);pass(17);
    reset();m.fail_open=1;assert(prepare()==EACCES && !m.closes);pass(18);
    reset();m.fail_stat=1;assert(prepare()==EIO && m.closes==1 && !m.truncates);pass(19);
    reset();m.fail_truncate=1;assert(prepare()==EIO && m.closes==1);pass(20);
    reset();m.fail_stream=1;assert(prepare()==EMFILE && m.closes==1 && !m.truncates);pass(21);
    reset();m.fail_lookup=1;assert(prepare()==EIO && !m.opens && !m.closes);pass(22);
    reset();m.fail_stat=1;m.fail_close=1;assert(prepare()==EIO && m.closes==1);pass(23);
    reset();m.absent=1;assert(prepare()==0 && m.streams==1 && m.truncates==0 && !m.closes);pass(24);

    permission_contract();
    return 0;
}
