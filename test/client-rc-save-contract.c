/* SPDX-License-Identifier: GPL-2.0-or-later
 * Linux RC persistence contract. Private ordinary-file fixtures and
 * deterministic I/O failures; no real key generation, networking or daemon.
 */
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../client/fwknop_common.h"

static int test_fprintf(FILE *, const char *, ...);
static int test_fflush(FILE *);
static int test_fclose(FILE *);
static int test_fsync(int);
static int test_rename(const char *, const char *);
static int test_link(const char *, const char *);
static int test_fstat(int, struct stat *);
static int test_fchmod(int, mode_t);
static int test_mkstemp(char *);
static FILE *test_fopen(const char *, const char *);
static int test_getchar(void);
static _Noreturn void test_exit(int);

#define fprintf test_fprintf
#define fflush test_fflush
#define fclose test_fclose
#define fsync test_fsync
#define rename test_rename
#define link test_link
#define fstat test_fstat
#define fchmod test_fchmod
#define mkstemp test_mkstemp
#define fopen test_fopen
#undef getchar
#define getchar test_getchar
#define exit test_exit
#include "../client/config_init.c"
#undef fprintf
#undef fflush
#undef fclose
#undef fsync
#undef rename
#undef link
#undef fstat
#undef fchmod
#undef mkstemp
#undef fopen
#undef getchar
#undef exit

static const char original[] =
    "# kept comment\n[default]\nFW_TIMEOUT 30\n"
    "[target]\nFW_TIMEOUT 45\n"
    "[other]\nFW_TIMEOUT 60\n";
static const char pair[] =
    "[default]\nFW_TIMEOUT 30\n[target]\n"
    "KEY_BASE64 fixture-old-A\nHMAC_KEY_BASE64 fixture-old-B\n";
static char root[] = "/tmp/fwknop-rc-contract.XXXXXX";
static char path[MAX_PATH_LEN], direct[MAX_PATH_LEN];
static char contents[16384], last_log[512];
static fko_cli_options_t options;
static fko_var_bitmask_t mask;
static jmp_buf terminal;
static int in_cli, status;
static struct
{
    int write_at, flush_fail, close_at, sync_at, publish_fail, create_fail;
    int owner_at, mode_fail, read_fail;
    int writes, flushes, closes, syncs, publications, metadata, generated;
    const char *answers;
} m;

static int test_fprintf(FILE *stream, const char *format, ...)
{
    int n;
    va_list ap;
    if(++m.writes == m.write_at) { errno = EIO; return -1; }
    va_start(ap, format);
    n = vfprintf(stream, format, ap);
    va_end(ap);
    return n;
}
static int test_fflush(FILE *stream)
{
    ++m.flushes;
    if(m.flush_fail) { errno = EIO; return EOF; }
    return fflush(stream);
}
static int test_fclose(FILE *stream)
{
    int rc = fclose(stream);
    if(++m.closes == m.close_at) { errno = EIO; return EOF; }
    return rc;
}
static int test_fsync(int fd)
{
    if(++m.syncs == m.sync_at) { errno = EIO; return -1; }
    return fsync(fd);
}
static int test_rename(const char *src, const char *dst)
{
    ++m.publications;
    if(m.publish_fail) { errno = EIO; return -1; }
    return rename(src, dst);
}
static int test_link(const char *src, const char *dst)
{
    ++m.publications;
    if(m.publish_fail) { errno = EIO; return -1; }
    return link(src, dst);
}
static int test_fstat(int fd, struct stat *st)
{
    int rc = fstat(fd, st);
    if(rc == 0 && ++m.metadata == m.owner_at)
        st->st_uid = geteuid() == 0 ? 1 : 0;
    return rc;
}
static int test_fchmod(int fd, mode_t mode)
{
    if(m.mode_fail) { errno = EIO; return -1; }
    return fchmod(fd, mode);
}
static int test_mkstemp(char *name)
{
    if(m.create_fail) { errno = EIO; return -1; }
    return mkstemp(name);
}
static FILE *test_fopen(const char *name, const char *mode)
{
    if(m.read_fail && strcmp(mode, "r") == 0) { errno = EIO; return NULL; }
    return fopen(name, mode);
}
static int test_getchar(void)
{
    return m.answers && *m.answers ? (unsigned char)*m.answers++ : EOF;
}
static _Noreturn void test_exit(int code)
{
    assert(in_cli);
    status = code;
    longjmp(terminal, 1);
}
void log_set_verbosity(int level) { (void)level; }
void log_msg(int level, char *format, ...)
{
    va_list ap;
    (void)level;
    va_start(ap, format);
    vsnprintf(last_log, sizeof(last_log), format, ap);
    va_end(ap);
    assert(!strstr(last_log, "fixture-old-") && !strstr(last_log, "fixture-new-"));
}
int fko_key_gen(char * const key, const int key_len, char * const hmac,
        const int hmac_len, const int hmac_type)
{
    (void)key_len; (void)hmac_len; (void)hmac_type;
    ++m.generated;
    strcpy(key, "fixture-new-A");
    strcpy(hmac, "fixture-new-B");
    return FKO_SUCCESS;
}
const char *fko_errstr(const int code) { (void)code; return "fixture error"; }

static void put(const char *name, const char *value)
{
    FILE *f = fopen(name, "w");
    assert(f && fchmod(fileno(f), 0600) == 0);
    assert(fputs(value, f) >= 0 && fclose(f) == 0);
}
static void get(const char *name)
{
    FILE *f = fopen(name, "r");
    size_t n;
    assert(f);
    n = fread(contents, 1, sizeof(contents)-1, f);
    assert(!ferror(f) && feof(f) && fclose(f) == 0);
    contents[n] = '\0';
}
static void same(const char *expected)
{
    get(path);
    assert(strcmp(contents, expected) == 0);
}
static void no_temporary(void)
{
    DIR *dir = opendir(root);
    struct dirent *entry;
    assert(dir);
    while((entry = readdir(dir)) != NULL)
        assert(!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..") ||
                !strcmp(entry->d_name, "rc") || !strcmp(entry->d_name, "direct"));
    assert(closedir(dir) == 0);
}
static void reset(const char *value)
{
    assert(unlink(path) == 0 || errno == ENOENT);
    assert(unlink(direct) == 0 || errno == ENOENT);
    memset(&m, 0, sizeof(m));
    memset(&options, 0, sizeof(options));
    memset(&mask, 0, sizeof(mask));
    last_log[0] = '\0';
    if(value) put(path, value);
    strcpy(options.rc_file, path);
    strcpy(options.use_rc_stanza, "target");
    options.fw_timeout = 90;
    add_var_to_bitmask(FWKNOP_CLI_ARG_FW_TIMEOUT, &mask);
}
static void pair_options(void)
{
    options.key_gen = 1;
    strcpy(options.key_base64, "fixture-new-A");
    strcpy(options.hmac_key_base64, "fixture-new-B");
    add_var_to_bitmask(FWKNOP_CLI_ARG_KEY_RIJNDAEL_BASE64, &mask);
    add_var_to_bitmask(FWKNOP_CLI_ARG_KEY_HMAC_BASE64, &mask);
}
static void pass(int n)
{
    no_temporary();
    printf("PASS RC-SAVE-T%02d\n", n);
}
static void result(rc_save_result_t expected)
{
    char resolved[MAX_PATH_LEN];
    assert(update_rc(&options, &mask, resolved) == expected);
}
static void cli(char **argv, int expected)
{
    volatile int argc = 0;
    while(argv[argc]) ++argc;
    optind = 0;
    in_cli = 1;
    status = -1;
    if(setjmp(terminal) == 0)
    {
        config_init(&options, argc, argv);
        status = 0;
    }
    in_cli = 0;
    assert(status == expected);
}
static void status_only(rc_save_result_t value, int expected)
{
    in_cli = 1;
    status = -1;
    if(setjmp(terminal) == 0)
    {
        keys_status(&options, value, path);
        status = 0;
    }
    in_cli = 0;
    assert(status == expected);
}
static void private_mode(void)
{
    struct stat st;
    assert(stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            (st.st_mode & 07777) == 0600 && st.st_uid == geteuid());
}

int main(void)
{
    mode_t old_umask;
    assert(mkdtemp(root));
    assert(snprintf(path, sizeof(path), "%s/rc", root) > 0);
    assert(snprintf(direct, sizeof(direct), "%s/direct", root) > 0);
    char *read_args[] = {"fixture", "--test", "--rc-file", path, NULL};
    char *conflict[] = {"fixture", "--test", "--no-rc-file", "--save-rc-stanza", NULL};
    char *named[] = {"fixture", "--test", "--rc-file", path, "-n", "target", NULL};
    char *save[] = {"fixture", "--test", "--rc-file", path, "-n", "target",
        "--save-rc-stanza", "--fw-timeout", "90", NULL};
    char *rc_only[] = {"fixture", "--rc-file", path, "-n", "target",
        "--save-rc-stanza", "--key-gen", "--force-stanza", NULL};
    char *combined[] = {"fixture", "--rc-file", path, "-n", "target",
        "--save-rc-stanza", "--key-gen-file", direct, "--force-stanza", NULL};

    reset(original); cli(read_args, 0); same(original); assert(!m.publications); pass(1);
    reset(original); cli(conflict, EXIT_FAILURE); same(original); assert(!m.publications); pass(2);
    reset(original); result(RC_SAVE_OK); get(path);
    assert(strstr(contents, "# kept comment\n") && strstr(contents, "[other]\nFW_TIMEOUT 60\n"));
    assert(strstr(contents, "[target]\nFW_TIMEOUT") && !strstr(contents, "FW_TIMEOUT 45"));
    memset(&options, 0, sizeof(options)); strcpy(options.rc_file, path);
    assert(process_rc_section("target", &options) == 0 && options.fw_timeout == 90);
    pass(3);
    reset(original); strcpy(options.use_rc_stanza, "fresh"); result(RC_SAVE_OK);
    get(path); assert(strstr(contents, "[other]\nFW_TIMEOUT 60\n") && strstr(contents, "[fresh]\nFW_TIMEOUT")); pass(4);
    reset(NULL); cli(read_args, 0); get(path); assert(strstr(contents, "[default]"));
    private_mode(); assert(m.publications == 1); pass(5);
    reset(original); m.read_fail=1; cli(read_args, EXIT_FAILURE); same(original); pass(6);
    reset(NULL); m.create_fail=1; cli(read_args, EXIT_FAILURE); assert(access(path,F_OK)!=0); pass(7);
    reset(original); cli(named, 0); assert(options.fw_timeout==45); same(original); pass(8);
    reset(original); strcpy(options.http_user_agent, "not one token");
    add_var_to_bitmask(FWKNOP_CLI_ARG_HTTP_USER_AGENT, &mask);
    result(RC_SAVE_ERROR); same(original); pass(9);
    reset(original); m.write_at=2; result(RC_SAVE_ERROR); same(original); assert(!m.publications); pass(10);
    reset(original); m.close_at=2; result(RC_SAVE_ERROR); same(original);
    reset(original); m.flush_fail=1; result(RC_SAVE_ERROR); same(original);
    reset(original); m.close_at=1; result(RC_SAVE_ERROR); same(original); pass(11);
    reset(original); m.sync_at=1; result(RC_SAVE_ERROR); same(original); assert(!m.publications); pass(12);
    reset(original); m.publish_fail=1; result(RC_SAVE_ERROR); same(original);
    reset(NULL); m.publish_fail=1; assert(create_fwknoprc(path)==RC_SAVE_ERROR);
    assert(access(path,F_OK)!=0); pass(13);
    reset(original); assert(create_fwknoprc(path)==RC_SAVE_ERROR); same(original);
    reset(original); m.create_fail=1; result(RC_SAVE_ERROR); same(original); pass(14);
    reset(original); m.sync_at=2; result(RC_SAVE_COMMITTED_UNCONFIRMED); get(path);
    assert(!strstr(contents,"FW_TIMEOUT 45") && m.publications==1);
    options.save_rc_stanza=1; status_only(RC_SAVE_COMMITTED_UNCONFIRMED, EXIT_FAILURE);
    assert(strstr(last_log,"persistence could not be confirmed")); pass(15);
    reset(original); m.mode_fail=1; result(RC_SAVE_ERROR); same(original); pass(16);
    reset(original); old_umask=umask(0777); result(RC_SAVE_OK); umask(old_umask);
    private_mode();
    reset(original); assert(chmod(path,0644)==0);
    result(RC_SAVE_ERROR); same(original);
    reset(NULL); old_umask=umask(0777);
    assert(create_fwknoprc(path)==RC_SAVE_OK); umask(old_umask);
    private_mode(); pass(17);
    reset(original); m.owner_at=1; result(RC_SAVE_ERROR); same(original);
    reset(original); m.owner_at=2; result(RC_SAVE_ERROR); same(original);
    pass(18);
    reset(pair); m.answers="n\nn\n"; result(RC_SAVE_RETAINED); get(path);
    assert(strstr(contents,"fixture-old-A") && strstr(contents,"fixture-old-B")); pass(19);
    reset(pair); pair_options(); m.answers="y\nn\n"; result(RC_SAVE_DECLINED); same(pair);
    reset(pair); pair_options(); m.answers="n\ny\n"; result(RC_SAVE_DECLINED); same(pair);
    reset(pair); pair_options(); m.answers=""; result(RC_SAVE_DECLINED); same(pair); pass(20);
    reset(pair); pair_options(); m.answers="y\ny\n"; result(RC_SAVE_OK); get(path);
    assert(strstr(contents,"fixture-new-A") && strstr(contents,"fixture-new-B") && !strstr(contents,"fixture-old-")); pass(21);
    reset(pair); pair_options(); options.force_save_rc_stanza=1; result(RC_SAVE_OK); get(path);
    assert(strstr(contents,"fixture-new-A") && strstr(contents,"fixture-new-B")); pass(22);
    reset(pair); cli(rc_only, EXIT_SUCCESS); assert(m.generated==1 && m.publications==1);
    assert(strstr(last_log,"keys to rc file")); get(path);
    assert(strstr(contents,"fixture-new-A") && strstr(contents,"fixture-new-B")); pass(23);
    reset(original); cli(save, EXIT_SUCCESS); assert(m.generated==0 && m.publications==1);
    get(path); assert(!strstr(contents,"FW_TIMEOUT 45")); pass(24);
    reset(pair); cli(combined, EXIT_SUCCESS); assert(m.generated==1 && m.publications==1);
    get(direct); assert(strstr(contents,"fixture-new-A") && strstr(contents,"fixture-new-B")); pass(25);
    reset(pair); m.publish_fail=1; cli(combined, EXIT_FAILURE); same(pair);
    assert(access(direct,F_OK)!=0 && strstr(last_log,"before publication")); pass(26);
    reset(pair); /* Exercise an independent direct-output failure. */
    /* RC publication is verified first; then the ordinary output preparation
     * is rejected by the existing destination contract for an unusable path. */
    char invalid[MAX_PATH_LEN];
    assert(snprintf(invalid,sizeof(invalid),"%s/missing/direct",root)>0);
    combined[7]=invalid;
    cli(combined, EXIT_FAILURE); get(path);
    assert(strstr(contents,"fixture-new-A") && strstr(contents,"fixture-new-B"));
    assert(strstr(last_log,"RC file saved;") && access(direct,F_OK)!=0); pass(27);
    reset(pair); pair_options(); options.force_save_rc_stanza=1; m.write_at=2;
    result(RC_SAVE_ERROR); options.save_rc_stanza=1;
    status_only(RC_SAVE_ERROR, EXIT_FAILURE); same(pair); pass(28);
    /* T29 is the separately executed retained harness matrix. */
    reset(original); result(RC_SAVE_OK); private_mode(); get(path);
    assert(strstr(contents,"[other]")); pass(30);
    assert(unlink(path)==0 && rmdir(root)==0);
    return 0;
}
