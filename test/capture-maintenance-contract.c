/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include "capture_maintenance.h"

static unsigned int fw, cycles, deep, order;
static void clear(void) { fw = cycles = deep = order = 0; }
void check_firewall_rules(const fko_srv_options_t * const o, const int all)
{
    assert(o && order == 0 && (all == 0 || all == 1));
    ++fw; deep += (unsigned int)all; order = 1;
}
void cmd_cycle_close(fko_srv_options_t *o)
{
    assert(o && order == (unsigned int)(o->enable_fw != 0));
    ++cycles; order = 0;
}
static void pass(int n) { printf("PASS MAINT-T%02d\n", n); }
static fko_srv_options_t fresh(void)
{
    fko_srv_options_t o = {0}; clear(); o.enable_fw = 1;
    o.rules_chk_threshold = 20; return o;
}
int main(void)
{
    fko_srv_options_t o, other;
    o=fresh(); o.test=1; capture_maintenance_service(&o);
    assert(!fw && !cycles && !o.check_rules_ctr); pass(1);
    o=fresh(); o.enable_fw=0; capture_maintenance_service(&o);
    assert(!fw && !o.check_rules_ctr && cycles==1); pass(2);
    o=fresh(); capture_maintenance_service(&o);
    assert(fw==1 && cycles==1 && !deep && o.check_rules_ctr==1); pass(3);
    o=fresh(); o.enable_fw=0; capture_maintenance_service(&o);
    o.enable_fw=1; capture_maintenance_service(&o);
    assert(fw==1 && cycles==2 && !deep); pass(4);
    o=fresh(); o.rules_chk_threshold=0; o.check_rules_ctr=4;
    capture_maintenance_service(&o); capture_maintenance_service(&o);
    assert(fw==2 && cycles==2 && !deep && o.check_rules_ctr==4); pass(5);
    o=fresh(); o.rules_chk_threshold=1; capture_maintenance_service(&o);
    assert(fw==1 && deep==1 && !o.check_rules_ctr); pass(6);
    o=fresh(); for(int i=0;i<19;++i) capture_maintenance_service(&o);
    assert(fw==19 && !deep && o.check_rules_ctr==19);
    capture_maintenance_service(&o); assert(deep==1 && !o.check_rules_ctr); pass(7);
    o=fresh(); o.rules_chk_threshold=RCHK_MAX_RULES_CHECK_THRESHOLD;
    o.check_rules_ctr=(unsigned int)o.rules_chk_threshold-2U;
    capture_maintenance_service(&o); assert(!deep);
    capture_maintenance_service(&o); assert(deep==1 && !o.check_rules_ctr); pass(8);
    o=fresh(); o.rules_chk_threshold=2;
    for(int i=0;i<5;++i) capture_maintenance_service(&o);
    assert(fw==5 && cycles==5 && deep==2 && o.check_rules_ctr==1); pass(9);
    o=fresh(); o.check_rules_ctr=7; o.enable_fw=0;
    capture_maintenance_service(&o); o.test=1; o.enable_fw=1;
    capture_maintenance_service(&o); assert(!fw && cycles==1 && o.check_rules_ctr==7); pass(10);
    o=fresh(); other=o; capture_maintenance_service(&o);
    assert(o.check_rules_ctr==1 && !other.check_rules_ctr);
    capture_maintenance_service(&other); assert(other.check_rules_ctr==1 && o.check_rules_ctr==1); pass(11);
    o=fresh(); o.check_rules_ctr=UINT_MAX; capture_maintenance_service(&o);
    assert(fw==1 && deep==1 && !o.check_rules_ctr); pass(12);
    return 0;
}
