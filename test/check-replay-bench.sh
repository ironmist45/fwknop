#!/usr/bin/env bash
# Run on a configured file-cache tree. Use a local persistent filesystem.
set -euo pipefail
umask 077
export LC_ALL=C
work=$(mktemp -d "${TMPDIR:-/tmp}/fwknop-bench.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
gcc -O2 -std=gnu11 -include config.h -DHAVE_CONFIG_H -I. -Icommon -Ilib -Iserver \
    '-DSYSCONFDIR="/etc"' '-DSYSRUNDIR="/run"' -ffunction-sections -fdata-sections \
    "-Wl,--gc-sections" -Wall -Wextra -Werror test/replay-bench.c \
    server/replay_cache_{file,v2,policy,clock}.c common/fko_util.c \
    lib/.libs/libfko.a -o "$work/bench"
printf 'records\top\tsamples\tp50_us\tp95_us\tp99_us\tmax_us\tpeak_KiB\tactive_fd_delta\tfinal_fd_delta\n'
for n in 0 118 1000 10000 100000; do
    "$work/bench" "$work/cache" "$n" 101
done
