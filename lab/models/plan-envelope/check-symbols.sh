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
    if awk '$NF != "memcmp" && $NF != "memset" && $NF != "" {bad=1} END {exit bad}' "$build/undefined.txt"; then
        printf 'PASS %s defined=%s undefined-only-memcmp-memset-or-empty\n' "$cc" "$defs"
    else
        cat "$build/undefined.txt" >&2
        exit 1
    fi
done
