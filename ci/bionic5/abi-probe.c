// SPDX-License-Identifier: GPL-2.0-or-later
/* Build once against the published Bionic4 development header. */
#include <stddef.h>
#include <stdint.h>
#include <fko.h>

int
main(void)
{
    fko_ctx_t ctx = NULL;
    char *version = NULL;
    int ok;

    if(fko_new(&ctx) != FKO_SUCCESS)
        return 1;
    ok = fko_get_version(ctx, &version) == FKO_SUCCESS && version && *version;
    return fko_destroy(ctx) != FKO_SUCCESS || !ok;
}
