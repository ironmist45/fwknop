/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "capture_maintenance.h"
#include "fw_util.h"
#include "cmd_cycle.h"

void
capture_maintenance_service(fko_srv_options_t *opts)
{
    int full_check = 0;

    if(opts->test)
        return;

    if(opts->enable_fw)
    {
        if(opts->rules_chk_threshold > 0)
        {
            const unsigned int threshold = (unsigned int)opts->rules_chk_threshold;

            /* Compare before incrementing to keep the counter bounded. */
            if(opts->check_rules_ctr >= threshold - 1U)
            {
                full_check = 1;
                opts->check_rules_ctr = 0;
            }
            else
                ++opts->check_rules_ctr;
        }
        check_firewall_rules(opts, full_check);
    }

    /* Command cycles are independent of native firewall enablement. */
    cmd_cycle_close(opts);
}
