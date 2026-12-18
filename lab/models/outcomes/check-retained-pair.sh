#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
model=${1:?model path required}
source_file=$(cd -- "$(dirname -- "$0")" && pwd)/check-retained-pair.c
cd -- "$model"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
flags=(-Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L -DFWK_SYNTHETIC_TEST_ONLY -Iheaders -Itests)
sources=(tests/constructor-model.c tests/pin-model.c tests/synthetic-proof.c tests/admission-model.c tests/lifecycle-model.c)
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
run() {
    local cc=$1 std=$2
    shift 2
    printf 'PROFILE=%s-%s %s\n' "$cc" "$std" "$*"
    "$cc" -std="$std" "${flags[@]}" "$@" "${sources[@]}" "$source_file" -Wl,--wrap=malloc,--wrap=free -o "$work/check"
    "$work/check"
}
for cc in gcc clang; do
    run "$cc" c99
    run "$cc" c11
    run "$cc" c11 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -no-pie
done
