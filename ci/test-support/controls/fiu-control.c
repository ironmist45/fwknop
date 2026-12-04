/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdio.h>
#include <fiu.h>
#include <fiu-control.h>
int main(void)
{
    const char *point = "fwknop/test/control";
    if (fiu_init(0) != 0 || fiu_fail(point))
        return 2;
    if (fiu_enable(point, 1, NULL, 0) != 0 || !fiu_fail(point))
        return 2;
    if (fiu_disable(point) != 0 || fiu_fail(point))
        return 2;
    puts("FIU_CONTROL clean=1 injected=1 reset=1");
    return 0;
}
