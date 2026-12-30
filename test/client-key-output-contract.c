/* SPDX-License-Identifier: GPL-2.0-or-later
 * Exercise the production terminal client output with inert strings and
 * in-memory IO doubles. No real files, keys, signals or client traffic.
 */
#include <assert.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../client/fwknop_common.h"

static int mock_key_destination_open(const char *, FILE **);
static int mock_fprintf(FILE *, const char *, ...);
static int mock_ferror(FILE *);
static int mock_fflush(FILE *);
static int mock_fclose(FILE *);
static int mock_sigaction(int, const struct sigaction *, struct sigaction *);
static _Noreturn void mock_exit(int);

#undef key_destination_open
#undef fprintf
#undef ferror
#undef fflush
#undef fclose
#undef exit
#define key_destination_open mock_key_destination_open
#define fprintf mock_fprintf
#define ferror mock_ferror
#define fflush mock_fflush
#define fclose mock_fclose
#define sigaction(...) mock_sigaction(__VA_ARGS__)
#define exit mock_exit
#include "../client/config_init.c"
#undef key_destination_open
#undef fprintf
#undef ferror
#undef fflush
#undef fclose
#undef sigaction
#undef exit

static const char fixture_key[]="fixture-A", fixture_hmac[]="fixture-B";
static const char expected_file[]="KEY_BASE64: fixture-A\nHMAC_KEY_BASE64: fixture-B\n";
static const char expected_stdout[]="KEY_BASE64: fixture-A\nHMAC_KEY_BASE64: fixture-B\n\n";
static const char expected_status[]="[+] Wrote Rijndael and HMAC keys to: private-fixture\n";
static struct {
    int open_fail, write_fail, close_fail, stdout_fail, flush_fail, signal_fail;
    int open_errno, write_errno, close_errno, stdout_errno, flush_errno, signal_errno;
    int file_error, stdout_error, post_flush_error, generation_error;
    int opens, writes, status_writes, closes, flushes, signals, verifies, generates;
    int file_errors, stdout_errors, exit_calls, exit_status, log_calls, log_level;
    char file_text[128], stdout_text[128], last_log[256];
} m;
static fko_cli_options_t options;
static jmp_buf terminal;

static int mock_key_destination_open(const char *path,FILE **stream)
{
    assert(strcmp(path,"private-fixture")==0);
    *stream=NULL;
    assert(m.signals==1 && ++m.opens==1);
    if(m.open_fail) return m.open_errno ? m.open_errno : EIO;
    *stream=stderr;
    return 0;  /* Identity token only; no real output. */
}
static int mock_fprintf(FILE *stream,const char *format,...)
{
    int n,fail,e;
    char *text;
    va_list ap;
    assert(m.signals==1);
    if(stream==stderr)
    {
        assert(m.opens==1 && m.closes==0);
        ++m.writes;
        text=m.file_text;
        fail=m.write_fail;
        e=m.write_errno;
    }
    else
    {
        assert(stream==stdout);
        if(m.opens)
        {
            assert(m.closes==1);
            ++m.status_writes;
        }
        else
            ++m.writes;
        text=m.stdout_text;
        fail=m.stdout_fail;
        e=m.stdout_errno;
    }
    if(fail) {errno=e;return -1;}
    va_start(ap,format);
    n=vsnprintf(text,128,format,ap);
    va_end(ap);
    assert(n>=0 && n<128);
    return n;
}
static int mock_ferror(FILE *stream)
{
    if(stream==stderr)
    {
        assert(m.opens==1 && m.closes==0);
        ++m.file_errors;
        return m.file_error;
    }
    assert(stream==stdout);
    ++m.stdout_errors;
    return m.stdout_error || (m.flushes && m.post_flush_error);
}
static int mock_fflush(FILE *stream)
{
    assert(stream==stdout && ++m.flushes==1);
    if(m.flush_fail) {errno=m.flush_errno;return EOF;}
    return 0;
}
static int mock_fclose(FILE *stream)
{
    assert(stream==stderr && m.opens==1 && ++m.closes==1);
    if(m.close_fail) {errno=m.close_errno;return EOF;}
    return 0;
}
static int mock_sigaction(int sig,const struct sigaction *action,struct sigaction *old)
{
    assert(sig==SIGPIPE && action && old==NULL && action->sa_handler==SIG_IGN);
    assert(action->sa_flags==0 && !m.opens && !m.writes && ++m.signals==1);
    if(m.signal_fail) {errno=m.signal_errno;return -1;}
    return 0;
}
int verify_file_perms_ownership(const char *path,int fd)
{
    assert(strcmp(path,"inert-rc-fixture")==0 && fd==-1);
    assert(++m.verifies==1);
    return 1;
}
int fko_key_gen(char * const key,const int key_len,char * const hmac,
        const int hmac_len,const int hmac_type)
{
    (void)key_len;(void)hmac_len;(void)hmac_type;
    assert(!*key && !*hmac && ++m.generates==1);
    if(m.generation_error) return m.generation_error;
    strcpy(key,fixture_key);
    strcpy(hmac,fixture_hmac);
    return FKO_SUCCESS;
}
const char *fko_errstr(const int error)
{
    assert(error==m.generation_error);
    return "synthetic generator error";
}
void log_msg(int level,char *format,...)
{
    va_list ap;
    ++m.log_calls;m.log_level=level;
    va_start(ap,format);
    vsnprintf(m.last_log,sizeof(m.last_log),format,ap);
    va_end(ap);
    assert(!strstr(m.last_log,fixture_key) && !strstr(m.last_log,fixture_hmac));
}
static _Noreturn void mock_exit(int status)
{
    assert(++m.exit_calls==1);
    m.exit_status=status;
    longjmp(terminal,1);
}
static void reset(int file)
{
    memset(&m,0,sizeof(m));
    memset(&options,0,sizeof(options));
    options.key_gen=1;
    strcpy(options.key_base64,fixture_key);
    strcpy(options.hmac_key_base64,fixture_hmac);
    strcpy(options.rc_file,"inert-rc-fixture");
    if(file) strcpy(options.key_gen_file,"private-fixture");
    m.exit_status=-1;
    m.open_errno=m.write_errno=m.close_errno=m.stdout_errno=m.flush_errno=m.signal_errno=EIO;
}
static void run(int expected)
{
    if(setjmp(terminal)==0) {keys_status(&options, RC_SAVE_OK, options.rc_file);assert(0);}
    assert(m.exit_calls==1 && m.exit_status==expected);
    if(expected==EXIT_FAILURE)
        assert(m.log_calls==1 && m.log_level==LOG_VERBOSITY_ERROR);
}
static void error_is(const char *stage,int error)
{
    assert(strstr(m.last_log,stage) && strstr(m.last_log,strerror(error)));
}
static void pass(int n) {printf("PASS KEY-CLI-T%02d\n",n);}

int main(void)
{
    reset(0);options.key_gen=0;keys_status(&options, RC_SAVE_OK, options.rc_file);
    assert(!m.exit_calls && !m.signals && !m.opens && !m.writes && !m.verifies);pass(1);
    reset(1);run(EXIT_SUCCESS);
    assert(m.opens==1 && m.writes==1 && m.closes==1 && m.file_errors==1);
    assert(strcmp(m.file_text,expected_file)==0);pass(2);
    reset(1);m.open_fail=1;run(EXIT_FAILURE);
    assert(m.opens==1 && !m.writes && !m.closes);error_is("create",EIO);pass(3);
    reset(1);m.write_fail=1;run(EXIT_FAILURE);
    assert(m.closes==1);error_is("write",EIO);pass(4);
    reset(1);m.write_fail=1;m.write_errno=0;errno=EBADF;
    run(EXIT_FAILURE);error_is("write",EIO);
    reset(1);m.open_fail=1;m.open_errno=0;run(EXIT_FAILURE);error_is("create",EIO);pass(5);
    reset(1);m.file_error=1;run(EXIT_FAILURE);
    assert(m.file_errors==1 && m.closes==1);error_is("write",EIO);pass(6);
    reset(1);m.close_fail=1;run(EXIT_FAILURE);
    assert(m.closes==1);error_is("close",EIO);pass(7);
    reset(1);m.close_fail=1;m.close_errno=0;run(EXIT_FAILURE);error_is("close",EIO);pass(8);
    reset(1);m.write_fail=1;m.write_errno=ENOSPC;m.close_fail=1;m.close_errno=EBADF;
    run(EXIT_FAILURE);assert(m.closes==1);error_is("write",ENOSPC);pass(9);
    reset(1);m.write_fail=1;run(EXIT_FAILURE);assert(!m.status_writes && !m.flushes);
    reset(1);m.close_fail=1;run(EXIT_FAILURE);assert(!m.status_writes && !m.flushes);pass(10);
    reset(0);run(EXIT_SUCCESS);assert(!m.opens && !m.closes && m.writes==1 && m.flushes==1);
    assert(strcmp(m.stdout_text,expected_stdout)==0);pass(11);
    reset(0);m.stdout_fail=1;run(EXIT_FAILURE);assert(!m.closes && !m.flushes);error_is("write",EIO);pass(12);
    reset(0);m.stdout_error=1;run(EXIT_FAILURE);assert(!m.flushes);error_is("write",EIO);pass(13);
    reset(0);m.flush_fail=1;run(EXIT_FAILURE);assert(m.flushes==1 && !m.closes);error_is("flush",EIO);pass(14);
    reset(0);m.post_flush_error=1;run(EXIT_FAILURE);assert(m.stdout_errors==2);error_is("flush",EIO);pass(15);
    reset(0);m.stdout_fail=1;m.stdout_errno=0;run(EXIT_FAILURE);error_is("write",EIO);
    reset(0);m.flush_fail=1;m.flush_errno=0;run(EXIT_FAILURE);error_is("flush",EIO);pass(16);
    reset(1);run(EXIT_SUCCESS);assert(m.signals==1);reset(0);run(EXIT_SUCCESS);assert(m.signals==1);pass(17);
    reset(1);m.signal_fail=1;run(EXIT_FAILURE);assert(!m.opens && !m.writes);error_is("prepare",EIO);
    reset(0);m.signal_fail=1;m.signal_errno=0;run(EXIT_FAILURE);assert(!m.writes);error_is("prepare",EIO);pass(18);
    reset(1);run(EXIT_SUCCESS);assert(m.status_writes==1 && m.flushes==1 && !m.log_calls);
    assert(strcmp(m.stdout_text,expected_status)==0);pass(19);
    reset(1);m.stdout_fail=1;run(EXIT_SUCCESS);assert(m.log_level==LOG_VERBOSITY_WARNING && m.closes==1);error_is("status output",EIO);
    reset(1);m.flush_fail=1;run(EXIT_SUCCESS);assert(m.log_level==LOG_VERBOSITY_WARNING && m.closes==1);
    reset(1);m.stdout_error=1;run(EXIT_SUCCESS);assert(m.log_level==LOG_VERBOSITY_WARNING);
    reset(1);m.post_flush_error=1;run(EXIT_SUCCESS);assert(m.log_level==LOG_VERBOSITY_WARNING);pass(20);
    reset(1);options.save_rc_stanza=1;run(EXIT_SUCCESS);assert(m.opens==1 && !m.verifies);pass(21);
    reset(0);options.save_rc_stanza=1;run(EXIT_SUCCESS);
    assert(!m.verifies && !m.opens && !m.writes && !m.signals && !m.flushes);
    assert(m.log_level==LOG_VERBOSITY_NORMAL && strstr(m.last_log,"rc file: inert-rc-fixture"));pass(22);
    reset(1);m.generation_error=FKO_ERROR_INVALID_DATA_FUNCS_GEN_KEYLEN_VALIDFAIL;
    if(setjmp(terminal)==0) {generate_keys(&options);assert(0);}
    assert(m.generates==1 && m.exit_status==EXIT_FAILURE && !m.opens && !m.writes && !m.signals);pass(23);
    /* Diagnostics are checked by log_msg in every preceding case. */
    reset(1);m.write_fail=1;run(EXIT_FAILURE);
    assert(!strstr(m.last_log,fixture_key) && !strstr(m.last_log,fixture_hmac));pass(24);
    return 0;
}
