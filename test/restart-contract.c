/* Exercise only CLI classification and reload-request reporting. No real
 * process control, daemon, filesystem or firewall operation is invoked.
 * Compile the two modes separately to preserve the production boundaries.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void pass(int n) { printf("PASS RST-T%02d\n", n); }

#ifdef RST_TEST_CLI
#include "../server/config_init.c"

static void check(enum fwknopd_cli_mode expected, const char *args[], size_t count)
{
    char *argv[8];
    const char *error;
    enum fwknopd_cli_mode mode = CLI_MODE_UNSET;
    size_t i;
    const int old_opterr = opterr;

    assert(count < sizeof(argv) / sizeof(argv[0]));
    for(i = 0; i < count; i++) argv[i] = (char *)args[i];
    argv[count] = NULL;
    error = resolve_cli_mode((int)count, argv, &mode);
    assert(mode == expected && (error == NULL) == (expected != CLI_MODE_UNSET));
    assert(optind == 0 && opterr == old_opterr);
}
#define CHECK(mode, ...) do { \
    const char *args[] = {"fwknopd", __VA_ARGS__}; \
    check(mode, args, sizeof(args) / sizeof(args[0])); \
} while(0)

int main(void)
{
    CHECK(CLI_MODE_PID_RESTART, "-R"); pass(1);
    CHECK(CLI_MODE_PID_RESTART, "--restart"); pass(2);
    CHECK(CLI_MODE_PID_RESTART, "--restart", "-R");
    CHECK(CLI_MODE_UNSET, "--restart", "-K"); pass(3);
    CHECK(CLI_MODE_PID_RESTART, "-c", "unused-fixture", "--restart");
    CHECK(CLI_MODE_PID_RESTART, "--restart", "-p", "unused-pid-fixture"); pass(4);
    return 0;
}
#else
#include <stdarg.h>
static char out[256], err[256];
static unsigned output_calls, error_calls;
static int rst_test_fprintf(FILE *stream, const char *format, ...);
#define main unused_daemon_main
#define fprintf rst_test_fprintf
#include "../server/fwknopd.c"
#undef fprintf
#undef main

static int rst_test_fprintf(FILE *stream, const char *format, ...)
{
    char *buffer;
    size_t used;
    va_list ap;
    int n;
    assert(stream == stdout || stream == stderr);
    if(stream == stdout) { buffer=out; ++output_calls; }
    else { buffer=err; ++error_calls; }
    used = strlen(buffer);
    va_start(ap, format);
    n = vsnprintf(buffer + used, sizeof(out) - used, format, ap);
    va_end(ap);
    assert(n >= 0 && (size_t)n < sizeof(out) - used);
    return n;
}
static void reset(void)
{
    out[0] = err[0] = '\0';
    output_calls = error_calls = 0;
}

int main(void)
{
    const char *success = "Configuration reload requested for fwknopd (pid=123).\n"
                          "Reload completion is not confirmed.\n";
    reset(); assert(report_reload_request(123,1,1)==EXIT_SUCCESS && output_calls==2 && !error_calls); pass(5);
    reset(); assert(report_reload_request(123,0,1)==EXIT_FAILURE && !output_calls && !error_calls); pass(6);
    reset(); assert(report_reload_request(123,1,1)==EXIT_SUCCESS && !strcmp(out,success) && !*err); pass(9);
    reset(); assert(report_reload_request(123,1,0)==EXIT_FAILURE && error_calls==1 && !strcmp(err,"Reload request sent; PID identity cleanup failed.\n")); pass(10);
    assert(!output_calls && !*out); pass(11);
    reset(); assert(report_reload_request(123,0,0)==EXIT_FAILURE && !output_calls && !error_calls); pass(12);
    reset(); assert(report_reload_request(123,1,1)==EXIT_SUCCESS && strstr(out,"Reload completion is not confirmed.")!=NULL); pass(13);
    reset(); assert(report_reload_request(456,1,1)==EXIT_SUCCESS && strstr(out,"pid=456")!=NULL && !*err); pass(14);
    reset(); assert(report_reload_request(456,0,1)==EXIT_FAILURE && !*out);
    reset(); assert(report_reload_request(456,1,1)==EXIT_SUCCESS && output_calls==2 && !error_calls); pass(15);
    return 0;
}
#endif
