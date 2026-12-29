/* SPDX-License-Identifier: GPL-2.0-or-later
 * Exercise the production terminal key-output operation using inert data
 * and private in-memory IO doubles. No keys, files or daemon are created.
 */
#include <assert.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "../server/fwknopd_common.h"

static int mock_key_destination_open(const char *, FILE **);
static int mock_fprintf(FILE *, const char *, ...);
static int mock_ferror(FILE *);
static int mock_fflush(FILE *);
static int mock_fclose(FILE *);
static int mock_sigaction(int, const struct sigaction *, struct sigaction *);

/* Replace only the calls in the included production implementation.
 * Declarations above are independent of libc fortification or large-file
 * symbol aliases. Unused configuration paths are removed by gc-sections.
 */
#undef key_destination_open
#undef fprintf
#undef ferror
#undef fflush
#undef fclose
#define key_destination_open mock_key_destination_open
#define fprintf mock_fprintf
#define ferror mock_ferror
#define fflush mock_fflush
#define fclose mock_fclose
#define sigaction(...) mock_sigaction(__VA_ARGS__)
#include "../server/config_init.c"
#undef key_destination_open
#undef fprintf
#undef ferror
#undef fflush
#undef fclose
#undef sigaction

static const char fixture_key[] = "fixture-A";
static const char fixture_hmac[] = "fixture-B";
static const char expected_payload[] =
    "KEY_BASE64: fixture-A\nHMAC_KEY_BASE64: fixture-B\n";
static const char expected_status[] =
    "[+] Wrote Rijndael and HMAC keys to: private-fixture";

static struct {
    int generation_error, open_error, write_error, close_error;
    int stdout_error, flush_error, file_error_flag, stdout_error_flag;
    int post_flush_error_flag, signal_error, no_errno;
    int generates, opens, writes, status_writes, closes, flushes, signals;
    int file_errors, stdout_errors, exit_calls, exit_status, log_calls, log_level;
    int key_len, hmac_len, hmac_type;
    char file_text[128], stdout_text[128], last_log[256];
} m;
static fko_srv_options_t options;
static jmp_buf terminal;

static int mock_key_destination_open(const char *path, FILE **stream)
{
    assert(m.generates==1 && m.signals==1 && m.opens==0);
    assert(strcmp(path,"private-fixture")==0);
    *stream=NULL;
    ++m.opens;
    if(m.open_error) return m.open_error;
    /* stderr is only an identity token here; the doubles never write to it. */
    *stream=stderr;
    return 0;
}
static int mock_fprintf(FILE *stream, const char *format, ...)
{
    int n, error;
    char *text;
    va_list ap;
    assert(m.generates==1 && m.signals==1);
    if(stream==stderr)
    {
        assert(m.opens==1 && m.closes==0);
        ++m.writes;
        text=m.file_text;
        error=m.write_error;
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
        error=m.stdout_error;
    }
    if(error)
    {
        errno=m.no_errno ? 0 : error;
        return -1;
    }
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
        assert(m.closes==0);
        ++m.file_errors;
        return m.file_error_flag;
    }
    assert(stream==stdout);
    ++m.stdout_errors;
    return m.stdout_error_flag || (m.flushes && m.post_flush_error_flag);
}
static int mock_fflush(FILE *stream)
{
    assert(stream==stdout);
    assert(++m.flushes==1);
    if(m.flush_error) { errno=m.flush_error; return EOF; }
    return 0;
}
static int mock_fclose(FILE *stream)
{
    assert(stream==stderr && m.opens==1);
    assert(++m.closes==1);
    if(m.close_error) { errno=m.close_error; return EOF; }
    return 0;
}
static int mock_sigaction(int signal, const struct sigaction *action,
        struct sigaction *old)
{
    assert(signal==SIGPIPE && action && old==NULL);
    assert(action->sa_handler==SIG_IGN && action->sa_flags==0);
    assert(m.generates==1 && m.opens==0 && m.writes==0);
    assert(++m.signals==1);
    if(m.signal_error) { errno=m.signal_error; return -1; }
    return 0;
}
int fko_key_gen(char * const key, const int key_len,
        char * const hmac, const int hmac_len, const int hmac_type)
{
    assert(key && hmac && !*key && !*hmac);
    assert(++m.generates==1 && m.opens==0 && m.writes==0 && m.signals==0);
    m.key_len=key_len; m.hmac_len=hmac_len; m.hmac_type=hmac_type;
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
void log_msg(int level, char *format, ...)
{
    va_list ap;
    ++m.log_calls; m.log_level=level;
    va_start(ap,format);
    vsnprintf(m.last_log,sizeof(m.last_log),format,ap);
    va_end(ap);
    assert(!strstr(m.last_log,fixture_key) && !strstr(m.last_log,fixture_hmac));
}
void clean_exit(fko_srv_options_t *opts, unsigned int fw_cleanup_flag,
        unsigned int exit_status)
{
    assert(opts==&options && fw_cleanup_flag==NO_FW_CLEANUP);
    assert(++m.exit_calls==1);
    m.exit_status=(int)exit_status;
    longjmp(terminal,1);
}

static void reset(int file)
{
    memset(&m,0,sizeof(m));
    memset(&options,0,sizeof(options));
    if(file) strcpy(options.key_gen_file,"private-fixture");
    options.cli_mode=CLI_MODE_KEY_GEN;
    options.lock_fd=-1;
    m.exit_status=-1;
}
static void run(int expected)
{
    if(setjmp(terminal)==0) { generate_keys(&options); assert(0); }
    assert(m.exit_calls==1 && m.exit_status==expected && m.generates==1);
    assert(options.cli_mode==CLI_MODE_KEY_GEN && options.lock_fd==-1);
    assert(options.readiness==NULL && options.tcp_server_pid==0);
    if(expected==EXIT_FAILURE)
        assert(m.log_calls==1 && m.log_level==LOG_ERR);
}
static void pass(int n) { printf("PASS KEY-OUT-T%02d\n",n); }
static void error_is(const char *stage, int error)
{
    assert(strstr(m.last_log,stage)!=NULL);
    assert(strstr(m.last_log,strerror(error))!=NULL);
}
int main(void)
{
    reset(1); run(EXIT_SUCCESS); assert(m.generates==1); pass(1);
    reset(1); m.generation_error=FKO_ERROR_INVALID_DATA_FUNCS_GEN_KEYLEN_VALIDFAIL;
    run(EXIT_FAILURE); assert(!m.opens && !m.writes && !m.signals); pass(2);
    reset(0); run(EXIT_SUCCESS);
    assert(m.key_len==FKO_DEFAULT_KEY_LEN && m.hmac_len==FKO_DEFAULT_HMAC_KEY_LEN &&
            m.hmac_type==FKO_DEFAULT_HMAC_MODE);
    reset(0); options.key_len=16; options.hmac_key_len=32; options.hmac_type=FKO_HMAC_SHA256;
    run(EXIT_SUCCESS); assert(m.key_len==16 && m.hmac_len==32 && m.hmac_type==FKO_HMAC_SHA256); pass(3);
    reset(1); m.open_error=EIO; run(EXIT_FAILURE); assert(m.opens==1 && !m.writes && !m.closes);
    error_is("create",EIO); pass(4);
    reset(1); run(EXIT_SUCCESS); assert(m.writes==1 && m.file_errors==1 && m.closes==1); pass(5);
    assert(strcmp(m.file_text,expected_payload)==0); pass(6);
    reset(1); m.write_error=EIO; run(EXIT_FAILURE); assert(m.closes==1); error_is("write",EIO); pass(7);
    reset(1); m.file_error_flag=1; run(EXIT_FAILURE); assert(m.closes==1); error_is("write",EIO); pass(8);
    reset(1); m.close_error=EIO; run(EXIT_FAILURE); error_is("close",EIO); pass(9);
    reset(1); m.write_error=EIO; m.close_error=EBADF; run(EXIT_FAILURE); error_is("write",EIO); pass(10);
    reset(1); m.write_error=EIO; m.no_errno=1; m.close_error=EBADF;
    run(EXIT_FAILURE); error_is("write",EIO); pass(11);
    assert(m.closes==1 && m.opens==1); pass(12);
    reset(1); m.open_error=EBADF; run(EXIT_FAILURE); assert(m.closes==0); pass(13);
    reset(1); run(EXIT_SUCCESS); assert(m.status_writes==1 && m.flushes==1 &&
            !m.log_calls && strcmp(m.stdout_text,expected_status)==0); pass(14);
    reset(1); m.write_error=EIO; run(EXIT_FAILURE); assert(!m.status_writes && !m.flushes);
    reset(1); m.close_error=EIO; run(EXIT_FAILURE); assert(!m.status_writes && !m.flushes); pass(15);
    reset(0); run(EXIT_SUCCESS); assert(!m.opens && m.writes==1 && m.flushes==1); pass(16);
    assert(strcmp(m.stdout_text,expected_payload)==0); pass(17);
    reset(0); m.stdout_error=EIO; run(EXIT_FAILURE); assert(!m.flushes); error_is("write",EIO);
    reset(0); m.stdout_error_flag=1; run(EXIT_FAILURE); assert(!m.flushes); error_is("write",EIO); pass(18);
    reset(0); m.flush_error=EIO; run(EXIT_FAILURE); error_is("flush",EIO);
    reset(0); m.post_flush_error_flag=1; run(EXIT_FAILURE); error_is("flush",EIO); pass(19);
    assert(m.closes==0 && m.opens==0); pass(20);
    reset(1); m.stdout_error=EIO; run(EXIT_SUCCESS); assert(m.closes==1 && m.log_level==LOG_WARNING &&
            m.status_writes==1 && m.log_calls==1); error_is("status output",EIO);
    reset(1); m.flush_error=EIO; run(EXIT_SUCCESS); assert(m.closes==1 && m.log_level==LOG_WARNING);
    reset(1); m.stdout_error_flag=1; run(EXIT_SUCCESS); assert(m.closes==1 && m.log_level==LOG_WARNING);
    reset(1); m.post_flush_error_flag=1; run(EXIT_SUCCESS); assert(m.closes==1 && m.log_level==LOG_WARNING); pass(21);
    /* All preceding diagnostics are verified by the log double. */
    assert(!strstr(m.last_log,fixture_key) && !strstr(m.last_log,fixture_hmac)); pass(22);
    reset(1); m.signal_error=EIO; run(EXIT_FAILURE);
    assert(m.signals==1 && !m.opens && !m.writes && !m.closes); error_is("prepare",EIO);
    {
        char *args[]={"fwknopd","--key-gen",NULL};
        enum fwknopd_cli_mode mode=CLI_MODE_UNSET;
        assert(resolve_cli_mode(2,args,&mode)==NULL && mode==CLI_MODE_KEY_GEN);
    }
    pass(23);
    /* Explicit success controls after the error cases. */
    reset(1); run(EXIT_SUCCESS); assert(m.exit_status==EXIT_SUCCESS && m.closes==1);
    reset(0); run(EXIT_SUCCESS); assert(m.exit_status==EXIT_SUCCESS && m.flushes==1);
    pass(24);
    return 0;
}
