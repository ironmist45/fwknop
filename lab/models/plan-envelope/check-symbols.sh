#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
if (( $# == 0 )); then set -- gcc clang; fi
for cc in "$@"; do
    "$cc" -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -Werror \
        -Iheaders -Isrc -c src/plan-envelope-model.c -o "$build/model.o"
    defs=$(nm -g --defined-only "$build/model.o" | awk '{print $NF}')
    [[ $defs == plan_envelope_check_shape ]]
    nm -u "$build/model.o" > "$build/undefined.txt"
    # Bionic GCC may emit GOT and stack-canary references even when the
    # model itself only calls memcmp or memset. Match whole symbol names.
    if ! awk '
        NF && $NF !~ /^(memcmp|memset|_GLOBAL_OFFSET_TABLE_|__stack_chk_fail)$/ {
            print "Unexpected undefined symbol: " $NF
            bad = 1
        }
        END { exit bad }
    ' "$build/undefined.txt" >&2; then
        exit 1
    fi
    printf 'PASS %s defined=%s undefined-symbol allowlist verified\n' "$cc" "$defs"
done
