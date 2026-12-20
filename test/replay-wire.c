// SPDX-License-Identifier: GPL-2.0-or-later
/* Local libfko round trips only. No capture, network or production keys. */
#include "fko.h"
#include "replay_cache_policy.h"
#include <assert.h>
#include <stdio.h>
#include <time.h>

static time_t wall;
time_t __wrap_time(time_t *out)
{
    if(out)
        *out = wall;
    return wall;
}

int main(void)
{
    static const int64_t stamps[] = {2147483647, 2147483648LL, 4294967295LL};
    const struct dc_policy policy = {
        .file_v2 = true, .persistent = true, .aging = true, .stable_profile = true,
        .age = 120, .retention = 86400, .interval = 3600
    };
    const char key[] = "local-fixture-only", mac[] = "test-authentication-key";
    size_t i;
    assert(sizeof(time_t) >= 8);
    for(i = 0; i < sizeof(stamps)/sizeof(stamps[0]); i++)
    {
        fko_ctx_t tx = NULL, rx = NULL;
        char *data = NULL;
        time_t decoded = 0;
        wall = (time_t)stamps[i];
        assert(fko_new(&tx) == FKO_SUCCESS);
        assert(fko_set_timestamp(tx, 0) == FKO_SUCCESS);
        assert(fko_set_spa_message(tx, "127.0.0.1,tcp/443") == FKO_SUCCESS);
        assert(fko_set_spa_hmac_type(tx, FKO_HMAC_SHA256) == FKO_SUCCESS);
        assert(fko_spa_data_final(tx, key, sizeof(key)-1, mac, sizeof(mac)-1) == FKO_SUCCESS);
        assert(fko_get_spa_data(tx, &data) == FKO_SUCCESS);
        assert(fko_new_with_data(&rx, data, key, sizeof(key)-1, FKO_ENC_MODE_CBC,
                    mac, sizeof(mac)-1, FKO_HMAC_SHA256) == FKO_SUCCESS);
        assert(fko_get_timestamp(rx, &decoded) == FKO_SUCCESS && decoded == wall);
        assert(dc_admit_time(&policy, DC_NONE, wall+120, decoded, true));
        assert(!dc_admit_time(&policy, DC_NONE, wall+121, decoded, true));
        assert(!dc_admit_time(&policy, decoded, wall, decoded, true));
        if(wall == (time_t)UINT32_MAX)
            assert(fko_set_timestamp(tx, 1) == FKO_ERROR_INVALID_DATA_TIMESTAMP_VALIDFAIL);
        fko_destroy(rx);
        fko_destroy(tx);
    }
    puts("[PASS] SPA wire round trips at INT32_MAX, 2038 rollover and UINT32_MAX");
    return 0;
}
