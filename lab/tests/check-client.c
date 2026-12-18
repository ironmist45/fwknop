#include <assert.h>
#include <stdarg.h>
#define main fwknop_client_main
#include "../../client/fwknop.c"
#undef main
#include "../../client/spa_comm.c"

static char request[HTTP_MAX_REQUEST_LEN], nat_result[MAX_LINE_LEN];
void log_msg(int level, char *message, ...)
{
    (void)level;
    if (strcmp(message, "%s") == 0) {
        va_list args;
        va_start(args, message);
        snprintf(request, sizeof(request), "%s", va_arg(args, char *));
        va_end(args);
    }
}
int fko_set_spa_nat_access(fko_ctx_t ctx, const char *value)
{
    (void)ctx;
    assert(complete_format(nat_result, sizeof(nat_result), "%s", value));
    return FKO_SUCCESS;
}
int fko_get_rand_value(fko_ctx_t ctx, char **value)
{
    (void)ctx; (void)value;
    return FKO_ERROR_INVALID_DATA;
}
int fko_set_rand_value(fko_ctx_t ctx, const char *value)
{
    (void)ctx; (void)value;
    return FKO_ERROR_INVALID_DATA;
}
const char *fko_errstr(const int error)
{
    (void)error;
    return "test";
}
static int write_mode, calls;
ssize_t __real_send(int, const void *, size_t, int);
ssize_t __wrap_send(int fd, const void *buf, size_t count, int flags)
{
    if (write_mode == 5) return __real_send(fd, buf, count, flags);
    ++calls;
    if (write_mode == 1) {
        if (calls == 1) { assert(count == 4); return 1; }
        assert(count == 3 && memcmp(buf, "bcd", 3) == 0);
        return 3;
    }
    if (write_mode == 2) return 1;
    if (write_mode == 3 && calls == 1) { errno = EINTR; return -1; }
    if (write_mode == 3 && calls == 2) { errno = EAGAIN; return -1; }
    if (write_mode == 3) return (ssize_t) count;
    if (write_mode == 4) { errno = EPIPE; return -1; }
    return 0;
}
int main(void)
{
    fko_cli_options_t options = {0};
    char access[MAX_LINE_LEN], tiny[4];
    int pair[2];
    strcpy(options.allow_ip_str, "192.0.2.1");
    strcpy(options.access_str, "tcp/443");
    assert(set_access_buf(NULL, &options, access));
    assert(strcmp(access, "192.0.2.1,tcp/443") == 0);
    options.nat_rand_port = 1;
    assert(!set_access_buf(NULL, &options, access));
    options.nat_rand_port = 0;
    options.nat_port = 8443;
    assert(set_access_buf(NULL, &options, access));
    assert(strcmp(access, "192.0.2.1,tcp/8443") == 0);
    strcpy(options.nat_access_str, "example.test:443");
    assert(set_nat_access(NULL, &options, access) == FKO_SUCCESS);
    assert(strcmp(nat_result, "example.test,443") == 0);
    assert(strcmp(options.nat_access_str, "example.test:443") == 0);
    assert(complete_format(tiny, sizeof(tiny), "%s", "abc"));
    assert(!complete_format(tiny, sizeof(tiny), "%s", "abcd") && !tiny[0]);
    strcpy(options.access_str, "tcp/123456");
    assert(set_nat_access(NULL, &options, access) != FKO_SUCCESS);
    options.test = 1;
    options.spa_dst_port = 8080;
    strcpy(options.spa_server_str, "example.test");
    strcpy(options.http_user_agent, "fixture");
    strcpy(options.http_proxy, "http://proxy.test:3128");
    assert(send_spa_packet_http("+/", 2, &options) == 0);
    assert(strstr(request, "GET http://example.test:8080/-_ HTTP/1.1\r\n") == request);
    assert(strstr(request, "\r\nHost: example.test:8080\r\n"));
    assert(strcmp(options.http_proxy, "http://proxy.test:3128") == 0);
    assert(options.spa_dst_port == 8080 && strcmp(options.spa_server_str, "example.test") == 0);
    strcpy(options.http_proxy, "proxy.test:83x");
    assert(send_spa_packet_http("aa", 2, &options) < 0);
    options.http_proxy[0] = 0;
    options.spa_dst_port = 80;
    assert(send_spa_packet_http("aa", 2, &options) == 0);
    assert(strstr(request, "GET /aa HTTP/1.1\r\n") == request);
    strcpy(options.http_user_agent, "invalid\nagent");
    assert(send_spa_packet_http("aa", 2, &options) < 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    write_mode = 1;
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_STREAM) == 4 && calls == 2);
    calls = 0;
    write_mode = 2;
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_DGRAM) < 0 && calls == 1);
    write_mode = 0;
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_STREAM) < 0);
    write_mode = 3;
    calls = 0;
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_STREAM) == 4 && calls == 3);
    write_mode = 4;
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_STREAM) < 0);
    write_mode = 5;
    char received[4];
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_STREAM) == 4);
    assert(recv(pair[1], received, sizeof(received), MSG_WAITALL) == 4);
    assert(memcmp(received, "abcd", 4) == 0);
#if !defined(WIN32) && defined(MSG_DONTWAIT)
    char block[4096] = {0};
    while (__real_send(pair[0], block, sizeof(block), MSG_DONTWAIT) > 0) {}
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    int64_t start = monotonic_milliseconds();
    assert(send_complete_payload(pair[0], "abcd", 4, SOCK_STREAM) < 0);
    assert(monotonic_milliseconds() - start >= 4900);
#endif
    close(pair[0]);
    close(pair[1]);
    puts("PASS client access, NAT, HTTP and local send outcomes");
    return 0;
}
