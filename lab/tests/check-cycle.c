#include <assert.h>
#include <stdarg.h>
#include "../../server/cmd_cycle.c"

static int calls, open_result, fail_node, fail_copy;
static time_t clock_value;
static int clock_fails_after_command;
static char executed[CMD_CYCLE_BUFSIZE];
static acc_port_list_t first = { .port = 443, .proto = 6 };

void *__real_calloc(size_t count, size_t size);
char *__real_strdup(const char *s);

void *__wrap_calloc(size_t count, size_t size)
{
    return fail_node ? NULL : __real_calloc(count, size);
}

char *__wrap_strdup(const char *s)
{
    return fail_copy ? NULL : __real_strdup(s);
}

time_t __wrap_time(time_t *out)
{
    if (out) *out = clock_value;
    return clock_value;
}

int expand_acc_port_list(acc_port_list_t **ports, char *message)
{
    (void)message;
    *ports = &first;
    return 1;
}

void free_acc_port_list(acc_port_list_t *ports) { assert(ports == &first); }
static unsigned int errors;
static char last_error[256];
void log_msg(int level, char *message, ...)
{
    if (level != LOG_ERR) return;
    va_list ap;
    va_start(ap, message);
    vsnprintf(last_error, sizeof(last_error), message, ap);
    va_end(ap);
    ++errors;
}

int run_extcmd(const char *cmd, char *output, size_t size, int flags,
        int timeout, int *status, const fko_srv_options_t *opts)
{
    (void)output; (void)size; (void)flags; (void)timeout; (void)opts;
    assert(strlen(cmd) < sizeof(executed));
    strcpy(executed, cmd);
    ++calls;
    *status = 0;
    clock_value = clock_fails_after_command ? (time_t)-1 : clock_value + 2;
    return open_result;
}

int main(void)
{
    fko_srv_options_t opts = {0};
    spa_data_t spa = {0};
    acc_stanza_t acc = {0};
    char boundary[CMD_CYCLE_BUFSIZE];
    int result = 0;
    spa.use_src_ip = "192.0.2.1";
    strcpy(spa.pkt_source_ip, "192.0.2.1");
    spa.timestamp = 90;
    acc.cmd_cycle_timer = 10;
    acc.cmd_cycle_open = boundary;

    size_t literal = sizeof(boundary) - 1 - strlen(spa.use_src_ip);
    memset(boundary, 'x', literal);
    strcpy(boundary + literal, "$SRC");
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 1);
    assert(calls == 1 && strlen(executed) == sizeof(boundary)-1);
    assert(!strcmp(executed + literal, spa.use_src_ip) && !opts.cmd_cycle_list);

    assert(errors == 0);
    strcat(boundary, "x");
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 0);
    assert(calls == 1 && errors == 1);
    assert(!strcmp(last_error, "[192.0.2.1] (stanza #1) Expanded CMD_CYCLE_OPEN exceeds 255 bytes; OPEN not run"));
    calls = 0;
    /* A final substitution can itself exceed capacity. */
    ++literal;
    boundary[literal-1] = 'x';
    strcpy(boundary + literal, "$SRC");
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 0);
    assert(calls == 0);
    acc.cmd_cycle_do_close = 1;
    acc.cmd_cycle_open = "open $IP $PROTO $PORT $CLIENT_TIMEOUT $TIMEOUT";
    acc.cmd_cycle_close = boundary;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 0);
    assert(errors == 3 && calls == 0);
    assert(!strcmp(last_error, "[192.0.2.1] (stanza #1) Expanded CMD_CYCLE_CLOSE exceeds 255 bytes; OPEN not run"));
    acc.cmd_cycle_close = "close $SRC";
    fail_node = 1;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 0);
    assert(!strstr(last_error, "exceeds"));
    fail_node = 0;
    fail_copy = 1;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 0);
    fail_copy = 0;
    clock_value = (time_t)-1;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 0);
    assert(calls == 0 && !opts.cmd_cycle_list);

    clock_value = 100;
    open_result = EXTCMD_EXECUTION_ERROR;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == -1);
    assert(calls == 1 && !opts.cmd_cycle_list);
    open_result = EXTCMD_SUCCESS_ALL_OUTPUT;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 1);
    assert(calls == 2 && !strcmp(executed, "open 192.0.2.1 6 443 10 100"));
    assert(opts.cmd_cycle_list && opts.cmd_cycle_list->expire == 114);
    cmd_cycle_close(&opts);
    assert(calls == 2);
    clock_value = 114;
    cmd_cycle_close(&opts);
    cmd_cycle_close(&opts);
    assert(calls == 3 && !strcmp(executed, "close 192.0.2.1") && !opts.cmd_cycle_list);
    clock_value = 200;
    clock_fails_after_command = 1;
    assert(cmd_cycle_open(&opts, &acc, &spa, 1, &result) == 1);
    assert(opts.cmd_cycle_list && opts.cmd_cycle_list->expire == 210);
    clock_value = 210;
    cmd_cycle_close(&opts);
    assert(calls == 5 && !opts.cmd_cycle_list);
    puts("PASS command-cycle capacity, preparation failures, OPEN outcomes and timed CLOSE");
}
