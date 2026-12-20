/* Exercise the actual config reset sequence without a signal or capture. */
#include "fwknopd.h"
#include "config_init.h"
#include "replay_cache.h"
#include <assert.h>

int
main(int argc, char **argv)
{
    fko_srv_options_t opts = {0};
    struct replay_store *owner = NULL;
    int n;

    char *args[] = {argv[0], "-c", "reload.conf", NULL};
    FILE *initial;

    assert(argc == 2 && argv[1][0] == '/');
    umask(0077);
    initial = fopen("reload.conf", "wx");
    assert(initial && fprintf(initial, "DIGEST_FILE %s;\n", argv[1]) > 0);
    assert(!fclose(initial));
    for(n = 0; n <= 100; n++)
    {
        config_init(&opts, 3, args);
        assert(!strcmp(opts.config[CONF_ENABLE_DIGEST_PERSISTENCE], "Y"));
        assert(replay_cache_init(&opts) == 1);
        assert(opts.digest_cache);
        if(!n)
        {
            FILE *fp;
            owner = opts.digest_cache;
            /* Use only the new, private test fixture created by the runner. */
            fp = fopen("reload.conf", "w");
            assert(fp);
            assert(fputs("ENABLE_DIGEST_PERSISTENCE N;\n"
                         "DIGEST_FILE /nonexistent/unused;\n", fp) >= 0);
            assert(!fclose(fp));
        }
        assert(opts.digest_cache == owner);
        free_configs(&opts);
    }
    free_replay_list(&opts);
    puts("[PASS] 100 config reloads with attempted path and policy changes");
    return 0;
}
