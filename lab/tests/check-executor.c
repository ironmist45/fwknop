#include <assert.h>
#include "../../server/extcmd.c"
static void competing_reaper(int signal_number)
{
    (void)signal_number;
    int saved = errno;
    waitpid(-1, NULL, WNOHANG);
    errno = saved;
}
int main(void)
{
    struct sigaction action = {0};
    action.sa_handler = competing_reaper;
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGCHLD, &action, NULL) == 0);
    char output[5];
    char *literal[] = {"/usr/bin/printf","%s","a $;",NULL};
    char *longer[] = {"/usr/bin/printf","12345",NULL};
    char *binary[] = {"/usr/bin/printf","x\\0y",NULL};
    char *sleeping[] = {"/bin/sleep","2",NULL};
    char *failure[] = {"/bin/false",NULL};
    assert(run_expiry_command(literal, output, sizeof(output), 2000) && !strcmp(output,"a $;"));
    assert(!run_expiry_command(longer, output, sizeof(output), 2000) && !output[0]);
    assert(!run_expiry_command(binary, output, sizeof(output), 2000) && !output[0]);
    assert(!run_expiry_command(failure, output, sizeof(output), 2000));
    int64_t start = expiry_clock_ms();
    assert(!run_expiry_command(sleeping, output, sizeof(output), 100));
    assert(expiry_clock_ms() - start < 1800);
    char *closed[] = {"/bin/sh", "-c", "exec 1>&- 2>&-; exec /bin/sleep 2", NULL};
    start = expiry_clock_ms();
    assert(!run_expiry_command(closed, output, sizeof(output), 100));
    assert(expiry_clock_ms() - start < 1800);
    puts("PASS direct argv, exact capacity, overflow, binary output, exit status, deadline");
}
