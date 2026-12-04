#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Bionic test-only build runner. No installation or package generation.
set -Eeuo pipefail
umask 077
export LC_ALL=C LANG=C TZ=UTC
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

readonly SCRIPT_VERSION=1.0.6
readonly BASELINE=947bc32b97d2c787f4a41fcecf90b2f74943550c
readonly BASE64_RAW_SHA256=7af679347ff40ffc020bb12cbc70900a5acdd573ccd09e83c93deb9b8e8fe4ba
readonly BASE64_THR_SHA256=2363d946c756a08f442e92c7ab80a0216de7518a943c136864c8cff996dbf29e
readonly RIJNDAEL_SHA256=9f079739c11af72edf11fdc697a8396bb42e7b80ba1503fd7b5a80d7e8b12531
readonly PRODUCT=/input/product.tar HARNESS=/input/harness.tar
readonly ROOT=/work/test-build OUT=/work/out
readonly SRC="$ROOT/source" SUPPORT="$ROOT/harness/ci/test-support"

usage() {
    cat <<'USAGE'
Usage: test-bionic.sh PROFILE [thr|raw]
Profiles: cunit, asan, ubsan, fiu, coverage
raw: cunit only; preserve upstream observations without accepting them.
Required environment: PRODUCT_COMMIT, PRODUCT_SHA256,
                      HARNESS_COMMIT, HARNESS_SHA256
Inputs: /input/product.tar, /input/harness.tar (uncompressed git archives)
Run from an explicit file identical to ci/test-bionic.sh in harness.tar.
Output: /work/out (must not exist initially).
Exit 0 = core evidence collected; NOT release qualification.
Exit 1 = validated CUnit failure; 2 = infrastructure error; 3 = sanitizer failure; 124 = timeout.
USAGE
}
case "${1:-}" in
    --help|-h) [[ $# == 1 ]] || exit 64; usage; exit 0 ;;
    --version) [[ $# == 1 ]] || exit 64; printf 'test-bionic %s\n' "$SCRIPT_VERSION"; exit 0 ;;
esac
[[ $# -ge 1 && $# -le 2 ]] || { usage >&2; exit 64; }
readonly PROFILE="$1" MODE="${2:-thr}"
case "$PROFILE" in cunit|asan|ubsan|fiu|coverage) ;; *) usage >&2; exit 64 ;; esac
case "$MODE" in thr) ;; raw) [[ "$PROFILE" == cunit ]] || exit 64 ;; *) exit 64 ;; esac

fail() { printf '[ERROR] %s\n' "$*" >&2; exit 2; }
[[ $(id -u) == 10001 && $(id -g) == 10001 ]] || fail 'Expected UID/GID 10001'
[[ -d /work && ! -L /work ]] || fail 'Invalid /work'
for path in "$ROOT" "$OUT"; do
    [[ ! -e "$path" && ! -L "$path" ]] || fail "Already exists: $path"
done
mkdir "$OUT"
mkdir -p "$OUT"/{metadata,environment,build,tests,reports,controls}
status=INFRA_ERROR
stage=initialization
started=$(date -u +%FT%TZ)
# Preserve available evidence; finalization errors must not return success.
finish() {
    local rc=$1 final_rc file
    trap - EXIT INT TERM
    set +e
    final_rc=$rc
    if [[ $rc == 124 ]]; then
        status=TIMEOUT
    elif [[ $rc != 0 && ! ( $rc == 1 && $status == FAIL_TEST ) &&
            ! ( $rc == 3 && $status == FAIL_SANITIZER ) ]]; then
        status=INFRA_ERROR
        # Preserve signal exits; normalize other unexpected errors.
        if [[ $rc != 130 && $rc != 143 ]]; then final_rc=2; fi
    fi
    for file in config.h config.log config.status; do
        if [[ -f "$SRC/$file" ]]; then
            cp "$SRC/$file" "$OUT/build/$file" || final_rc=2
        fi
    done
    if [[ $final_rc == 2 ]]; then status=INFRA_ERROR; fi
    python3 - "$OUT" "$PROFILE" "$MODE" "$status" "$stage" "$final_rc" "$started" <<'PY' || final_rc=2
import datetime
import json
import pathlib
import sys
out, profile, mode, status, stage, rc, started = sys.argv[1:]
root = pathlib.Path(out)
result = dict(schema_version=1, profile=profile, mode=mode, status=status,
              stage=stage, exit_code=int(rc), started_utc=started,
              finished_utc=datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
              release_qualified=False, controls_status='NOT_IMPLEMENTED')
(root / 'result.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
(root / 'TEST_EXIT_CODE').write_text(rc + '\n')
PY
    # Manifest outside output while generating it, to avoid self-inclusion.
    (
        set -e -o pipefail
        cd "$OUT"
        tmp_manifest=$(mktemp "$OUT/../test-manifest.XXXXXX")
        find . -type f ! -path './SHA256SUMS' -print0 | sort -z | xargs -0 sha256sum > "$tmp_manifest" || exit 2
        mv "$tmp_manifest" SHA256SUMS || exit 2
        sha256sum -c --quiet SHA256SUMS
    ) || final_rc=2
    printf '[RESULT] profile=%s mode=%s status=%s stage=%s exit=%s\n' "$PROFILE" "$MODE" "$status" "$stage" "$final_rc"
    exit "$final_rc"
}
trap 'finish "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Record raw output and exact timeout status, without masking failures with tee.
record() {
    local log=$1 seconds=$2 rc=0
    shift 2
    printf '%q ' "$@" > "$log.command" || return 2
    printf '\n' >> "$log.command" || return 2
    timeout --kill-after=5s "$seconds" "$@" > "$log" 2>&1 || rc=$?
    printf '%s\n' "$rc" > "$log.exit" || return 2
    printf '[COMMAND] %s exit=%s\n' "$log" "$rc"
    return "$rc"
}
required() {
    local rc=0
    record "$@" || rc=$?
    case "$rc" in 0) ;; 124) exit 124 ;; *) fail "Required command failed ($rc): $1" ;; esac
}

stage=environment
# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 18.04 ]] || fail 'Expected Ubuntu 18.04'
[[ $(dpkg --print-architecture) == amd64 ]] || fail 'Expected amd64'
[[ $(getconf GNU_LIBC_VERSION) == 'glibc 2.27' ]] || fail 'Expected glibc 2.27'
[[ $(gcc -dumpfullversion) == 7.5.* ]] || fail 'Expected GCC 7.5'
[[ $(autoconf --version | sed -n '1p') == 'autoconf (GNU Autoconf) 2.69' ]] || fail 'Expected Autoconf 2.69'
# These are in-process checks; host docker inspect must also confirm isolation.
awk '/^Cap(Eff|Prm|Bnd|Inh|Amb):/ {n++; if ($2 !~ /^0+$/) bad=1} /^NoNewPrivs:/ {nn++; if ($2 != 1) bad=1} END {exit (bad || n!=5 || nn!=1)}' /proc/self/status || fail 'Capability or NoNewPrivs mismatch'
[[ $(ls -1 /sys/class/net) == lo ]] || fail 'Expected loopback-only network namespace'
cp /etc/os-release /proc/self/status "$OUT/environment/"
cp /usr/local/share/fwknop-test/{apt-update.log,apt-install.log,apt-policy.txt,test-dependencies-policy.txt,packages.tsv,toolchain.txt} "$OUT/environment/"
for name in PRODUCT_COMMIT PRODUCT_SHA256 HARNESS_COMMIT HARNESS_SHA256; do
    value=${!name:-}
    case "$name" in
        *_COMMIT) [[ $value =~ ^[0-9a-f]{40}$ ]] || fail "Invalid $name" ;;
        *) [[ $value =~ ^[0-9a-f]{64}$ ]] || fail "Invalid $name" ;;
    esac
    printf '%s\n' "$value" > "$OUT/metadata/$name"
done
[[ $PRODUCT_COMMIT == "$BASELINE" ]] || fail 'Runner 1.0.6 accepts frozen product only'
printf '%s\n' "$SCRIPT_VERSION" > "$OUT/metadata/RUNNER_VERSION"

stage=inputs
for file in "$PRODUCT" "$HARNESS"; do
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || fail "Invalid archive: $file"
done
printf '%s  %s\n' "$PRODUCT_SHA256" "$PRODUCT" "$HARNESS_SHA256" "$HARNESS" | sha256sum -c -
# A git archive carries the source commit in its global PAX comment.
python3 - "$PRODUCT" "$PRODUCT_COMMIT" "$HARNESS" "$HARNESS_COMMIT" <<'PY'
import sys
import tarfile
for path, commit in zip(sys.argv[1::2], sys.argv[2::2]):
    with tarfile.open(path, 'r:') as archive:
        if archive.pax_headers.get('comment') != commit:
            raise SystemExit('Git archive commit mismatch: ' + path)
PY
mkdir -p "$SRC" "$ROOT/harness" "$ROOT/home" "$ROOT/tmp" "$ROOT/etc" "$ROOT/state"
export HOME="$ROOT/home" TMPDIR="$ROOT/tmp" GNUPGHOME="$ROOT/home/gnupg" CONFIG_SITE=/dev/null
mkdir -m 0700 "$GNUPGHOME"
unset LD_PRELOAD LD_LIBRARY_PATH ASAN_OPTIONS UBSAN_OPTIONS LSAN_OPTIONS FIU_ENABLE FIU_CTRL_FIFO GCOV_PREFIX GCOV_PREFIX_STRIP
# Only trusted, verified Git archives from the reviewed commits are accepted.
tar --extract --file="$PRODUCT" --directory="$SRC" --no-same-owner --no-same-permissions
tar --extract --file="$HARNESS" --directory="$ROOT/harness" --no-same-owner --no-same-permissions
cmp -- "${BASH_SOURCE[0]}" "$ROOT/harness/ci/test-bionic.sh" || fail 'Executed runner differs from harness archive'
[[ -f "$SRC/configure.ac" && -f "$SRC/debian/control" && ! -e "$SRC/.git" ]] || fail 'Incomplete product archive'
cd "$SRC"
[[ $(dpkg-parsechangelog -S Version) == '2.6.11-0+local.bionic3' ]] || fail 'Unexpected product package version'
required "$OUT/build/dependencies.log" 30s dpkg-checkbuilddeps

stage=patches
export QUILT_PATCHES=debian/patches QUILT_PATCH_OPTS='--fuzz=0'
required "$OUT/build/quilt.log" 60s quilt push -a
quilt applied > "$OUT/build/quilt-applied.txt"
cp debian/patches/series "$OUT/build/debian-series"
if [[ $MODE == thr ]]; then
    patches="$SUPPORT/patches"
    (cd "$patches" && sha256sum -c SHA256SUMS) > "$OUT/build/thr-integrity.log"
    cp "$patches/SHA256SUMS" "$OUT/build/THR_SHA256SUMS"
    cp "$patches/series" "$OUT/build/thr-series"
    mapfile -t series < "$patches/series"
    [[ ${#series[@]} == 3 ]] || fail 'Unexpected THR series length'
    for patchname in "${series[@]}"; do
        [[ $patchname =~ ^[0-9]{4}-[a-z0-9-]+\.patch$ ]] || fail 'Invalid THR patch name'
        required "$OUT/build/$patchname.check.log" 30s patch --batch --forward --fuzz=0 -p1 --dry-run -i "$patches/$patchname"
        required "$OUT/build/$patchname.apply.log" 30s patch --batch --forward --fuzz=0 -p1 -i "$patches/$patchname"
    done
    cat > "$OUT/build/thr-patched-source.sha256" <<'HASHES'
1418e1e54a2268e34949cb708386af27d9c47ed69daf9184bc0073a5a401a0a3  common/cunit_common.c
efbc60e20fc8dca971ff8a3374841061cd5f95236f7fbcae4d641ac5c9c5dc3b  common/cunit_common.h
4b3dcb00ff24ce8c60c9415f99ba5c9949a5d58a3e3122569d9a7f5958e2c024  lib/fko_utests.c
70ea2df8ead8a2524e8a20ca3b23f9e3c02d9fc355a98ba26a0e7e85ac6524d0  client/fwknop_utests.c
54f8d076f3d38eb327b0fe5063542bf053ae708d50ed5d392624a9b8335d232a  server/fwknopd_utests.c
2363d946c756a08f442e92c7ab80a0216de7518a943c136864c8cff996dbf29e  lib/base64.c
832c7d98da2ad78a4cefa64d638d5ad938a3f0767bdb7ca023026a92c7b4051b  server/access.c
HASHES
    sha256sum -c "$OUT/build/thr-patched-source.sha256" || fail 'Unexpected patched source bytes'
fi

stage=configure
export DEB_BUILD_MAINT_OPTIONS=hardening=+all
export CC=gcc
CFLAGS=$(dpkg-buildflags --get CFLAGS)
CPPFLAGS=$(dpkg-buildflags --get CPPFLAGS)
LDFLAGS=$(dpkg-buildflags --get LDFLAGS)
export CFLAGS CPPFLAGS LDFLAGS
opts=(--prefix="$ROOT/prefix" --sysconfdir="$ROOT/etc" --localstatedir="$ROOT/state"
      --enable-client --enable-server --enable-digest-cache --enable-file-cache
      --enable-execvp --disable-udp-server --disable-nfq-capture --with-gpgme
      --with-gpg=/usr/bin/gpg --with-wget=/usr/bin/wget --with-iptables=/sbin/iptables
      --enable-c-unit-tests)
test_env=()
case "$PROFILE" in
    asan) opts+=(--enable-asan-support); CFLAGS+=' -O1 -g -fno-omit-frame-pointer'; export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1; test_env=(env "ASAN_OPTIONS=$ASAN_OPTIONS") ;;
    ubsan) opts+=(--enable-ubsan-support); CFLAGS+=' -O1 -g -fno-omit-frame-pointer -fno-sanitize-recover=undefined'; export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1; test_env=(env "UBSAN_OPTIONS=$UBSAN_OPTIONS") ;;
    fiu) opts+=(--enable-libfiu-support) ;;
    coverage) opts+=(--enable-profile-coverage) ;;
esac
printf 'CFLAGS=%s\nCPPFLAGS=%s\nLDFLAGS=%s\n' "$CFLAGS" "$CPPFLAGS" "$LDFLAGS" > "$OUT/build/requested-flags.txt"
required "$OUT/build/autoreconf.log" 120s autoreconf -fi
if [[ $PROFILE == asan ]]; then
    # Autoconf allocation probes intentionally leave allocations outstanding.
    # Scope the exception to configure; preserve ASan and test-time leak checks.
    required "$OUT/build/configure.log" 180s env ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 ./configure "${opts[@]}"
    for macro in HAVE_MALLOC HAVE_REALLOC; do
        grep -Eq "^#define $macro 1$" config.h || fail "Invalid ASan allocation probe: $macro"
    done
    for probe in malloc realloc; do
        grep -Fxq "ac_cv_func_${probe}_0_nonnull=yes" config.log || fail "Invalid ASan allocation probe: $probe"
        if grep -Eq "^#define ${probe}[[:space:]]+rpl_${probe}([[:space:]]|$)" config.h; then
            fail "Unexpected allocation replacement: $probe"
        fi
    done
else
    required "$OUT/build/configure.log" 180s ./configure "${opts[@]}"
fi
if grep -Ei 'unrecognized options|unknown option' "$OUT/build/configure.log"; then fail 'Unrecognized configure option'; fi
for macro in HAVE_C_UNIT_TESTS FIREWALL_IPTABLES USE_LIBPCAP USE_FILE_CACHE HAVE_EXECVP HAVE_LIBGPGME; do
    grep -Eq "^#define $macro 1$" config.h || fail "Missing macro: $macro"
done
for macro in NO_DIGEST_CACHE USE_LIBNETFILTER_QUEUE FUZZING_INTERFACES AFL_FUZZING; do
    if grep -Eq "^#define $macro([[:space:]]|$)" config.h; then fail "Unexpected macro: $macro"; fi
done
for pair in HAVE_LIBFIU:fiu CODE_COVERAGE:coverage; do
    macro=${pair%:*}
    if [[ $PROFILE == "${pair#*:}" ]]; then
        grep -Eq "^#define $macro 1$" config.h || fail "Missing macro: $macro"
    elif grep -Eq "^#define $macro([[:space:]]|$)" config.h; then fail "Unexpected macro: $macro"; fi
done

stage=compile
# Bind all profiles (including raw) to the accepted post-patch source.
sha256sum lib/rijndael.c > "$OUT/build/rijndael-source.sha256"
printf '%s  lib/rijndael.c\n' "$RIJNDAEL_SHA256" |
    cmp - "$OUT/build/rijndael-source.sha256" || fail 'Unexpected Rijndael source bytes'
case "$MODE" in
    raw) base64_sha=$BASE64_RAW_SHA256 ;;
    thr) base64_sha=$BASE64_THR_SHA256 ;;
esac
sha256sum lib/base64.c > "$OUT/build/base64-source.sha256"
printf '%s  lib/base64.c\n' "$base64_sha" |
    cmp - "$OUT/build/base64-source.sha256" || fail 'Unexpected Base64 source bytes'
# Serial directory order, parallel compilation within each directory.
# Build the library explicitly before the upstream fko_utests alias dependency.
required "$OUT/build/compile.log" 600s bash -ec '
    make -C common -j2 V=1 all
    make -C lib -j2 V=1 libfko.la
    test -f lib/libfko.la
    make -C lib -j2 V=1 all
    make -C client -j2 V=1 all
    make -C server -j2 V=1 all
'

stage=instrumentation
runners=(lib/fko_utests client/fwknop_utests server/fwknopd_utests)
elfs=()
for runner in "${runners[@]}"; do
    [[ -x $runner ]] || fail "Missing test executable: $runner"
    candidate="${runner%/*}/.libs/${runner##*/}"
    if [[ -f $candidate ]]; then elfs+=("$candidate"); else elfs+=("$runner"); fi
done
elfs+=(lib/.libs/libfko.so.3.0.0)
for elf in "${elfs[@]}"; do
    name=${elf##*/}
    readelf -h -d -Ws "$elf" > "$OUT/reports/$name.elf.txt" || fail "Invalid ELF: $elf"
    sha256sum "$elf" >> "$OUT/reports/elf-sha256.txt"
    case "$PROFILE" in
        asan) grep -q '__asan_' "$OUT/reports/$name.elf.txt" || fail "Missing ASan symbols: $elf" ;;
        ubsan) grep -q '__ubsan_handle_' "$OUT/reports/$name.elf.txt" || fail "Missing UBSan symbols: $elf" ;;
        *) if grep -Eq '__asan_|__ubsan_handle_' "$OUT/reports/$name.elf.txt"; then fail "Unexpected sanitizer symbols: $elf"; fi ;;
    esac
done
case "$PROFILE" in
    asan) grep -q -- '-fsanitize=address' "$OUT/build/compile.log" || fail 'Missing ASan compiler flag' ;;
    ubsan) grep -q -- '-fsanitize=undefined' "$OUT/build/compile.log" || fail 'Missing UBSan compiler flag' ;;
    fiu) grep -q -- '-DFIU_ENABLE' "$OUT/build/compile.log" || fail 'Missing FIU compiler flag'; grep -Eq 'fiu_(fail|init)' "$OUT/reports/libfko.so.3.0.0.elf.txt" || fail 'Missing FIU symbols' ;;
    coverage) find . -name '*.gcno' -type f -print > "$OUT/reports/gcno.txt"; [[ -s "$OUT/reports/gcno.txt" ]] || fail 'Missing coverage instrumentation' ;;
esac

stage=tests
# Run every independent executable, even if an earlier one fails.
failed=0; invalid=0; timedout=0; sanitizer_failed=0
suites=(6 1 1); tests=(27 2 1)
for i in "${!runners[@]}"; do
    runner=${runners[i]}
    log="$OUT/tests/${runner##*/}.log"
    rc=0
    # Invoke the libtool wrapper when present, not the underlying ELF directly.
    record "$log" 120s "${test_env[@]}" bash -c "cd \"\$1\" && exec \"./\$2\"" _ "${runner%/*}" "${runner##*/}" || rc=$?
    if [[ $rc == 124 ]]; then timedout=1; continue; fi
    if [[ $MODE == raw ]]; then
        # Preserve assertion/API exits as raw observations; reject launch or signal failures.
        if (( rc >= 126 )); then invalid=1; fi
        continue
    fi
    # Recompute the same evidence classification on the host from raw logs.
    verdict=0
    python3 -B - "$SUPPORT/validators" "$PROFILE" "$log" "$rc" "${suites[i]}" "${tests[i]}" <<'PYCLASS' || verdict=$?
import sys
from pathlib import Path
support, profile, path, rc, suites, tests = sys.argv[1:]
sys.path.insert(0, support)
from validate import classify_runner
sys.exit(classify_runner(Path(path).read_text(encoding='utf-8'),
                         int(rc), int(suites), int(tests), profile))
PYCLASS
    printf '%s\n' "$verdict" > "$log.validation"
    case "$verdict" in
        0) ;;
        1) failed=1 ;;
        3) sanitizer_failed=1 ;;
        *) invalid=1 ;;
    esac
done
if [[ $PROFILE == coverage && $timedout == 0 ]]; then
    stage=coverage
    find . -name '*.gcda' -type f -print > "$OUT/reports/gcda.txt"
    [[ -s "$OUT/reports/gcda.txt" ]] || fail 'No executed coverage data'
    required "$OUT/reports/lcov.log" 120s lcov --capture --directory "$SRC" --gcov-tool gcov-7 --rc lcov_branch_coverage=1 --output-file "$OUT/reports/coverage.info"
    [[ -s "$OUT/reports/coverage.info" ]] || fail 'Empty coverage report'
    required "$OUT/reports/coverage-summary.log" 30s lcov --summary "$OUT/reports/coverage.info" --rc lcov_branch_coverage=1
fi
stage=complete
if (( timedout )); then exit 124; fi
if (( invalid )); then fail 'Incomplete/invalid test result or unclassified sanitizer diagnostic; triage required'; fi
if (( sanitizer_failed )); then status=FAIL_SANITIZER; exit 3; fi
if (( failed )); then status=FAIL_TEST; exit 1; fi
# No qualified PASS before real positive/negative controls and outer CI checks.
if [[ $MODE == raw ]]; then status=RAW_COLLECTED; else status=COLLECTED; fi
finish 0
