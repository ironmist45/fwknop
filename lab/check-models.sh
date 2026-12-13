#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
cd -- "$(dirname -- "$0")/models"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
compiler=${CC:-gcc}
flags=(-std="${CSTD:-c99}" -D_POSIX_C_SOURCE=200809L -DFWK_SYNTHETIC_TEST_ONLY -Wall -Wextra -Wpedantic -Werror)
if [[ ${SANITIZE:-0} == 1 ]]; then
    flags+=(-g -O1 '-fsanitize=address,undefined' -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie)
fi
run() {
    local test_file=$1
    shift
    "$compiler" "${flags[@]}" "$test_file" "$@" -o "$build/test"
    "$build/test"
    printf 'PASS %s\n' "$test_file"
}
for test_file in resources/tests/*.c combined/check-combined.c; do
    run "$test_file" -Iresources/src resources/src/*.c
done
sources=(outcomes/tests/*-model.c outcomes/tests/synthetic-proof.c)
for test_file in outcomes/tests/check-*.c outcomes/check-*.c; do
    wrap=('-Wl,--wrap=malloc,--wrap=free')
    case "$test_file" in */check-constructor.c|*/check-pin.c) wrap=() ;; esac
    run "$test_file" -Ioutcomes/headers -Ioutcomes/tests "${sources[@]}" "${wrap[@]}"
done
run plan-envelope/tests/check-plan-envelope.c -Iplan-envelope/headers -Iplan-envelope/src plan-envelope/src/*.c
for script in resources/check-*-mutations.sh plan-envelope/check-mutations.sh; do
    rc=0
    bash "$script" || rc=$?
    printf '[MUTATIONS] script=%s exit=%s\n' "$script" "$rc"
    if (( rc )); then exit "$rc"; fi
done
bash plan-envelope/check-symbols.sh "$compiler"
