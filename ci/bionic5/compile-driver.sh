#!/usr/bin/env bash
set -euo pipefail
out=${1:?output driver}
gcc -std=gnu11 -O2 -Wall -Wextra -Werror -include config.h -DHAVE_CONFIG_H \
    -I. -Iserver -Icommon -Ilib test/replay-package.c \
    server/replay_cache_{file,v2,policy}.c lib/.libs/libfko.a -o "$out"
