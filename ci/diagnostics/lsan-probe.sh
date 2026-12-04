#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Standalone R3.1 experiment; never runs product tests or qualifies a release.
set -euo pipefail
umask 077
ulimit -c 0
OUT=/work/lsan-evidence
ROOT=/work/test-build
mkdir "$OUT"
mkdir -p "$ROOT/controls" "$ROOT/home/gnupg" "$ROOT/tmp" \
    "$ROOT/harness/ci/test-support/controls"
export LC_ALL=C LANG=C TZ=UTC PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME="$ROOT/home" TMPDIR="$ROOT/tmp" GNUPGHOME="$ROOT/home/gnupg"
unset LD_PRELOAD LD_LIBRARY_PATH ASAN_OPTIONS LSAN_OPTIONS UBSAN_OPTIONS \
    FIU_ENABLE FIU_CTRL_FIFO GCOV_PREFIX GCOV_PREFIX_STRIP
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:exitcode=86
export LSAN_OPTIONS=exitcode=87

original="$ROOT/harness/ci/test-support/controls/sanitizer-control.c"
command cp -- /input/original.c "$original"
command cp -- /input/original.c /input/lsan-probe.c "$OUT/"
{
    printf 'ASAN_OPTIONS=%s\nLSAN_OPTIONS=%s\n' "$ASAN_OPTIONS" "$LSAN_OPTIONS"
    printf 'HOME=%s\nTMPDIR=%s\nPATH=%s\n' "$HOME" "$TMPDIR" "$PATH"
    id
    uname -a
    cat /etc/os-release
    gcc --version
    getconf GNU_LIBC_VERSION
    grep -E '^(Cap|NoNewPrivs|Seccomp)' /proc/self/status
} > "$OUT/environment.txt"
test "$(id -u):$(id -g)" = '10001:10001'
test "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.27'
case "$(gcc -dumpfullversion)" in 7.5.*) ;; *) exit 1;; esac
command cp -- /usr/local/share/fwknop-test/packages.tsv "$OUT/image-packages.tsv"
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' | LC_ALL=C sort > "$OUT/runtime-packages.tsv"

cd "$ROOT/controls"
flags=( -Wdate-time -D_FORTIFY_SOURCE=2 -g -O2
    -fdebug-prefix-map=/work/test-build/source=.
    -fstack-protector-strong -Wformat -Werror=format-security -O1 -g
    -fno-omit-frame-pointer '-Wl,-Bsymbolic-functions' '-Wl,-z,relro'
    '-Wl,-z,now' -fsanitize=address -O0 -DCONTROL_ASAN )

build() {
    local name=$1
    shift
    local rc=0
    printf '%q ' gcc "${flags[@]}" "$@" -o "$name" > "$OUT/$name.build.command"
    printf '\n' >> "$OUT/$name.build.command"
    timeout --kill-after=5s 60s gcc "${flags[@]}" "$@" -o "$name" \
        > "$OUT/$name.build.log" 2>&1 || rc=$?
    printf '%s\n' "$rc" > "$OUT/$name.build.exit"
    test "$rc" = 0
    readelf -d "$name" > "$OUT/$name.elf.txt"
    grep -F 'libasan.so.4' "$OUT/$name.elf.txt"
    objdump -d "$name" > "$OUT/$name.disassembly.txt"
    sha256sum "$name" > "$OUT/$name.binary.sha256"
}

build sanitizer-control "$original"
build probe-a /input/lsan-probe.c
build probe-b -DCONTROL_THREAD -pthread /input/lsan-probe.c

printf 'binary\tmode\ttrial\texit\tlog_bytes\tobservation\n' > "$OUT/observations.tsv"
observe() {
    local binary=$1 mode=$2 trial=$3 rc=0 bytes verdict
    local stem="$binary.$mode.$trial"
    printf '%q ' timeout --kill-after=5s 30s "./$binary" "$mode" > "$OUT/$stem.command"
    printf '\n' >> "$OUT/$stem.command"
    timeout --kill-after=5s 30s "./$binary" "$mode" > "$OUT/$stem.log" 2>&1 || rc=$?
    printf '%s\n' "$rc" > "$OUT/$stem.exit"
    bytes=$(wc -c < "$OUT/$stem.log")
    verdict=OTHER
    case "$mode" in
        clean|free)
            if [[ $rc == 0 && $bytes == 0 ]]; then verdict=CLEAN_ZERO; fi
            ;;
        overflow)
            if [[ $rc == 86 || $rc == 87 ]] && grep -Fq 'ERROR: AddressSanitizer: heap-buffer-overflow' "$OUT/$stem.log"; then
                verdict=OVERFLOW_CONFIRMED
            fi
            ;;
        leak)
            if [[ $rc == 86 || $rc == 87 ]] && \
                grep -Fq 'ERROR: LeakSanitizer: detected memory leaks' "$OUT/$stem.log" && \
                grep -Fq 'Direct leak of 32 byte(s) in 1 object(s)' "$OUT/$stem.log" && \
                grep -Eq 'SUMMARY: (AddressSanitizer|LeakSanitizer): 32 byte\(s\) leaked in 1 allocation\(s\)' "$OUT/$stem.log"; then
                verdict=LEAK_CONFIRMED
            elif [[ $rc == 0 && $bytes == 0 ]]; then
                verdict=SILENT_ZERO
            fi
            ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$binary" "$mode" "$trial" "$rc" "$bytes" "$verdict" \
        | tee -a "$OUT/observations.tsv"
}

# Interleave paired clean/leak cases; each invocation is a fresh process.
for trial in $(seq 1 10); do
    observe sanitizer-control clean "$trial"
    observe sanitizer-control overflow "$trial"
    observe sanitizer-control leak "$trial"
    observe probe-a free "$trial"
    observe probe-a leak "$trial"
    observe probe-b free "$trial"
    observe probe-b leak "$trial"
done

test "$(wc -l < "$OUT/observations.tsv")" -eq 71
printf '%s\n' DIAGNOSTIC_COLLECTION_COMPLETE > "$OUT/STATUS"
(cd "$OUT" && find . -type f ! -path './SHA256SUMS' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS && sha256sum --strict -c SHA256SUMS)
