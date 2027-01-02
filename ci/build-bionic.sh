#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build fwknop binary packages inside the Bionic container.
# Input: an immutable Git source archive.
# Output: Debian packages and build evidence.
#
# The script does not install packages or deploy services.

set -euo pipefail

readonly SCRIPT_VERSION="1.5.0"
readonly PACKAGE_VERSION="2.6.11-0+local.bionic5"

readonly SOURCE="/input/source.tar"
readonly WORK_ROOT="/work"
readonly BUILD_ROOT="${WORK_ROOT}/build"
readonly OUT="${WORK_ROOT}/out"

export LC_ALL=C
export LANG=C
export TZ=UTC

umask 022

fail() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

# Validate execution environment before creating build files.
[[ "$(id -u)" -ne 0 ]] ||
    fail "The package build must not run as root"

[[ -r /etc/os-release ]] ||
    fail "Missing operating system metadata"

# shellcheck source=/dev/null
. /etc/os-release

[[ "${ID:-}" == ubuntu ]] ||
    fail "Expected Ubuntu"

[[ "${VERSION_ID:-}" == 18.04 ]] ||
    fail "Expected Ubuntu 18.04"

[[ "$(dpkg --print-architecture)" == amd64 ]] ||
    fail "Expected amd64 architecture"

[[ "$(getconf GNU_LIBC_VERSION)" == "glibc 2.27" ]] ||
    fail "Unexpected glibc version"

[[ "${SOURCE_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]] ||
    fail "Missing or invalid SOURCE_COMMIT"

[[ "${BUILD_NUMBER:-}" =~ ^[0-9]+$ ]] ||
    fail "Missing or invalid BUILD_NUMBER"

[[ "${SOURCE_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] ||
    fail "Missing or invalid SOURCE_SHA256"

[[ -f "$SOURCE" && -r "$SOURCE" && ! -L "$SOURCE" ]] ||
    fail "Missing source archive"

[[ ! -e "$BUILD_ROOT" && ! -L "$BUILD_ROOT" ]] ||
    fail "Build directory already exists"

[[ ! -e "$OUT" && ! -L "$OUT" ]] ||
    fail "Output directory already exists"

mkdir -p "$BUILD_ROOT/source" "$OUT"

# Preserve diagnostics even when the package build fails.
collect_diagnostics() {
    local file

    for file in config.log config.status config.h; do
        if [[ -f "$BUILD_ROOT/source/$file" ]]; then
            cp "$BUILD_ROOT/source/$file" "$OUT/$file" || true
        fi
    done
}

# Set a provisional failure before a command so errexit preserves partial results.
record() {
    printf '%s\n' "$2" > "$OUT/$1.status"
}

annotate_automake() {
    # Keep the Automake table intact. Only annotate a completed zero-test block.
    sed -u '/^# TOTAL:[[:space:]]*0[[:space:]]*$/,/^=\+$/ {
        /^=\+$/a\[INFO] Automake testsuite: 0 (package build). Server and CUnit tests run separately when enabled (cunit.log).
    }'
}

check_info() {
    local fresh="$BUILD_ROOT/info-check" file
    local packaged="$BUILD_ROOT/info-package"
    mkdir "$fresh"
    cp doc/*.texi "$fresh/"
    cp doc/version.texi "$OUT/version.texi"
    # version.texi is generated, not tracked. Retain the actual input and diff.
    diff -u /dev/null doc/version.texi > "$OUT/version.texi.diff" || test "$?" -eq 1
    cat "$OUT/version.texi.diff"
    (cd "$fresh" && makeinfo -I . -o libfko.info libfko.texi)
    test -s "$fresh/libfko.info"
    for file in "$fresh"/libfko.info* doc/libfko.info*; do
        cmp "$fresh/${file##*/}" "doc/${file##*/}"
    done
    dpkg-deb -x "$OUT/libfko3-dev_${PACKAGE_VERSION}_amd64.deb" "$packaged"
    file="$packaged/usr/share/info/libfko.info"
    if [[ -f "$file.gz" ]]; then
        gzip -dc "$file.gz" | cmp - "$fresh/libfko.info"
    else
        cmp "$file" "$fresh/libfko.info"
    fi
    printf '[PASS] Built and packaged libfko.info match fresh makeinfo output.\n'
}

# Compare both the shipped exceptions and the actual O: tags independently.
# The preceding package policy check pins the payload paths of all five debs.
check_lintian() {
    local deb pkg log rc e w i o state overall=PASS expected applied
    local total_e=0 total_w=0 total_i=0 total_o=0
    local work="$BUILD_ROOT/lintian"
    local -a packages=("$OUT"/*.deb)
    [[ ${#packages[@]} == 5 ]] || fail "Lintian expects five binary packages"
    mkdir "$work"
    : > "$work/none"
    cat > "$work/approved" <<'POLICY'
non-standard-file-perm etc/fwknop/access.conf 0600 != 0644
non-standard-file-perm etc/fwknop/fwknopd.conf 0600 != 0644
POLICY
    printf '\n--- LINTIAN ---\n'
    lintian --version
    for deb in "${packages[@]}"; do
        pkg=${deb##*/}
        pkg=${pkg%%_*}
        log="$OUT/lintian-${deb##*/}.log"
        rc=0
        # Quiet suppresses override comments, not tags. Never trust a count alone.
        lintian --quiet -I --color never --show-overrides --no-tag-display-limit \
            "$deb" > "$log" 2>&1 || rc=$?
        read -r e w i o < <(awk '
            /^E:/ {e++} /^W:/ {w++} /^I:/ {i++} /^O:/ {o++}
            END {print e+0,w+0,i+0,o+0}' "$log")
        total_e=$((total_e + e))
        total_w=$((total_w + w))
        total_i=$((total_i + i))
        total_o=$((total_o + o))
        state=PASS
        expected="$work/none"
        if [[ $pkg == fwknop-server ]]; then
            expected="$work/approved"
            # Bionic mawk lacks POSIX bracket classes. Inspect the first field
            # for a comment marker and keep each declaration intact for diff.
            dpkg-deb --fsys-tarfile "$deb" |
                tar -xOf - ./usr/share/lintian/overrides/fwknop-server |
                awk 'NF && $1 !~ /^#/' | sort > "$work/shipped"
            if ! diff -u "$expected" "$work/shipped"; then
                printf '[FAIL] Unexpected packaged Lintian policy\n'
                state=FAIL
            fi
        fi
        sed "s/^/O: $pkg: /" "$expected" > "$work/expected"
        applied="$work/$pkg.applied"
        awk '/^O:/' "$log" | sort > "$applied"
        if ! diff -u "$work/expected" "$applied"; then
            printf '[FAIL] Override mismatch for %s\n' "$pkg"
            state=FAIL
        fi
        if (( rc || e )) || [[ $state == FAIL ]]; then
            state=FAIL
            overall=FAIL
        elif (( w )) || grep -qvE "^([IO]: $pkg: .+|[[:space:]]*)$" "$log"; then
            state=WARN
            if [[ $overall == PASS ]]; then overall=WARN; fi
        fi
        printf '[%s] %s (E:%s W:%s I:%s O:%s exit:%s)\n' \
            "$state" "${deb##*/}" "$e" "$w" "$i" "$o" "$rc"
        if [[ $state != PASS ]]; then cat "$log"; else cat "$applied"; fi
    done
    if [[ $overall == PASS ]]; then overall='PASS WITH OVERRIDES'; fi
    {
        printf 'Lintian packages checked     %s/5\n' "${#packages[@]}"
        printf 'Lintian totals               E:%s W:%s I:%s O:%s\n' \
            "$total_e" "$total_w" "$total_i" "$total_o"
        cat "$work"/*.applied
    } > "$OUT/lintian-summary.txt"
    record lintian "$overall"
}

# Retain a diagnostic report even when extraction or report generation fails.
fallback_summary() {
    printf '\n=== TEST SUMMARY ===\n'
    printf '%s\n' 'Qualification report unavailable or invalid'
    printf '%-28s %s\n' 'Build exit code' "$build_status"
    printf '%-28s %s\n' 'Qualification exit code' 1
    printf '%s\n' '=== CI CHECKS: NOT READY ==='
    printf '%s\n' '=== RELEASE READINESS: NOT READY (final artifact verification pending) ==='
}

check_models() {
    local std=$1 log="$OUT/models-$1.log" count
    local passed
    printf '\n--- Model suite %s | synthetic mutants must trigger assertions ---\n' "$std"
    record "models-$std" FAIL
    record "mutants-$std" INCOMPLETE
    # Count only validated mutant results. Keep pipefail and the full test log.
    CSTD="$std" bash lab/check-models.sh 2>&1 | tee "$log"
    count=$(awk '/^\[EXPECTED\] SIGABRT / && !seen[$NF]++ { n++ } END { print n+0 }' "$log")
    [[ "$count" == 35 ]] || fail "$std expected 35 distinct assertion rejections, got $count"
    passed=$(awk '/^PASS .*\.c$/ && !seen[$2]++ { n++ } END { print n+0 }' "$log")
    [[ $passed == 16 ]] || fail "$std expected 16 model binaries, got $passed"
    record "models-$std" "PASS ($passed/16 model binaries)"
    record "mutants-$std" "PASS ($count/35 expected SIGABRT)"
    printf '[PASS] %s models %s/16 | %s/35 expected SIGABRT events verified\n' "$std" "$passed" "$count"
}

build_main() {
    local actual_version
    local package
    local architecture
    local artifact
    local -a artifacts

    trap collect_diagnostics EXIT

    printf '=== FWKNOP BIONIC BUILD ===\n'
    printf 'Build script: %s\n' "$SCRIPT_VERSION"
    printf 'Package version: %s\n' "$PACKAGE_VERSION"
    printf 'Source commit: %s\n' "$SOURCE_COMMIT"
    printf 'Timestamp: %s\n' "$(date -Is)"

    printf '\n--- SOURCE ARCHIVE INTEGRITY ---\n'

    printf '%s  %s\n' "$SOURCE_SHA256" "$SOURCE" |
        sha256sum -c -

    printf '%s\n' "$SOURCE_COMMIT" > "$OUT/SOURCE_COMMIT"
    printf '%s\n' "$SOURCE_SHA256" > "$OUT/SOURCE_SHA256"

    printf '\n--- BUILD ENVIRONMENT ---\n'

    cat /etc/os-release
    id
    getconf GNU_LIBC_VERSION
    dpkg --print-architecture

    gcc --version
    gcc -dumpmachine
    autoconf --version
    automake --version
    libtoolize --version
    dpkg-buildpackage --version

    [[ "$(gcc -dumpversion)" == 7* ]] ||
        fail "Unexpected GCC version"

    [[ "$(autoconf --version | sed -n '1p')" == *" 2.69" ]] ||
        fail "Unexpected Autoconf version"

    cp /etc/os-release "$OUT/os-release"

    cp /usr/local/share/fwknop-build/packages.tsv \
        "$OUT/build-dependencies.tsv"

    cp /usr/local/share/fwknop-build/apt-update.log \
        "$OUT/apt-update.log"

    cp /usr/local/share/fwknop-build/apt-policy.txt \
        "$OUT/apt-policy.txt"

    printf '\n--- EXTRACT SOURCE ---\n'

    tar \
        --extract \
        --file="$SOURCE" \
        --directory="$BUILD_ROOT/source" \
        --no-same-owner \
        --no-same-permissions

    cd "$BUILD_ROOT/source"

    [[ -f configure.ac && -f debian/control ]] ||
        fail "Incomplete source archive"

    if [[ ${FWKNOP_QUALIFY_AUDIT:-0} == 1 ]]; then
        record test-summary-selftest FAIL
        python3 -I -B ci/test-summary-selftest.py 2>&1 |
            tee "$OUT/summary-selftest.log"
        record test-summary-selftest PASS
    fi

    [[ -x debian/rules ]] ||
        fail "Missing executable debian/rules"

    [[ ! -e .git ]] ||
        fail "Git metadata must not be included"

    actual_version="$(dpkg-parsechangelog -S Version)"

    [[ "$actual_version" == "$PACKAGE_VERSION" ]] ||
        fail "Unexpected package version: $actual_version"

    dpkg --compare-versions 2.6.11-0+local.bionic4 lt 2.6.11-0+local.bionic5~rc2
    dpkg --compare-versions 2.6.11-0+local.bionic5~rc2 lt "$PACKAGE_VERSION"
    dpkg --compare-versions "$PACKAGE_VERSION" eq 2.6.11-0+local.bionic5
    printf '[PASS] Bionic4 < Bionic5 RC2 < Bionic5\n'

    [[ "$(cat debian/compat)" == 10 ]] ||
        fail "Unexpected debhelper compatibility level"

    printf '\n--- BUILD DEPENDENCY CHECK ---\n'

    dpkg-checkbuilddeps

    printf '[OK] Build dependencies satisfied.\n'

    # Keep build metadata outside the source archive and use it in both package builds.
    printf '#define FWKNOP_BUILD_SUFFIX " (build #%s commit %s)"\n' \
        "$BUILD_NUMBER" "${SOURCE_COMMIT:0:12}" > "$BUILD_ROOT/fwknop-build.h"
    export DEB_CPPFLAGS_MAINT_APPEND="${DEB_CPPFLAGS_MAINT_APPEND:+$DEB_CPPFLAGS_MAINT_APPEND }-include $BUILD_ROOT/fwknop-build.h"

    printf '\n--- HARDENING FLAGS ---\n'

    DEB_BUILD_MAINT_OPTIONS=hardening=+all \
        dpkg-buildflags

    DEB_BUILD_MAINT_OPTIONS=hardening=+all \
        dpkg-buildflags > "$OUT/build-flags.txt"

    printf '\n--- PACKAGE BUILD ---\n'

    export DEB_BUILD_OPTIONS="parallel=2"

    record packages FAIL
    dpkg-buildpackage -b -us -uc -j2 2>&1 | annotate_automake

    printf '\n--- EXPECTED PACKAGE INVENTORY ---\n'

    for package in \
        fwknop-server \
        fwknop-client \
        libfko3 \
        libfko3-dev \
        libfko-doc
    do
        architecture=amd64

        if [[ "$package" == libfko-doc ]]; then
            architecture=all
        fi

        artifact="$BUILD_ROOT/${package}_${PACKAGE_VERSION}_${architecture}.deb"

        [[ -s "$artifact" ]] ||
            fail "Missing expected package: $artifact"

        [[ "$(dpkg-deb -f "$artifact" Package)" == "$package" ]] ||
            fail "Unexpected package identity"

        [[ "$(dpkg-deb -f "$artifact" Version)" == "$PACKAGE_VERSION" ]] ||
            fail "Unexpected binary package version"

        [[ "$(dpkg-deb -f "$artifact" Architecture)" == "$architecture" ]] ||
            fail "Unexpected binary package architecture"

        if [[ "$package" == fwknop-server ]]; then
            local unpacked="$BUILD_ROOT/server-package"
            local expected="Starting fwknopd ${PACKAGE_VERSION%%-*} (build #$BUILD_NUMBER commit ${SOURCE_COMMIT:0:12})"
            dpkg-deb -x "$artifact" "$unpacked"
            strings -a "$unpacked/usr/sbin/fwknopd" | grep -Fx -- "$expected" ||
                fail "Packaged fwknopd is missing the expected startup message: $expected"
        fi

        printf '[OK] %s\n' "$(basename "$artifact")"
    done

    # Exercise the packaged client with the matching library and a private HOME.
    local client_root="$BUILD_ROOT/client-version"
    local client_home="$BUILD_ROOT/client-home"
    mkdir -m 700 "$client_root" "$client_home"
    dpkg-deb -x "$BUILD_ROOT/fwknop-client_${PACKAGE_VERSION}_amd64.deb" "$client_root"
    dpkg-deb -x "$BUILD_ROOT/libfko3_${PACKAGE_VERSION}_amd64.deb" "$client_root"
    local client_lib="$client_root/usr/lib/x86_64-linux-gnu"
    [[ -f "$client_lib/libfko.so.3" ]] || fail "Missing packaged libfko.so.3"
    printf 'fwknop client %s (build #%s commit %s)\nFKO protocol version 3.0.0\n' \
        "${PACKAGE_VERSION%%-*}" "$BUILD_NUMBER" "${SOURCE_COMMIT:0:12}" \
        > "$BUILD_ROOT/client-version.expected"
    local flag
    for flag in -V --version; do
        HOME="$client_home" LD_LIBRARY_PATH="$client_lib" \
            "$client_root/usr/bin/fwknop" --no-rc-file --no-save-args "$flag" \
            > "$BUILD_ROOT/client-version.actual" ||
            fail "Packaged fwknop $flag failed"
        diff -u "$BUILD_ROOT/client-version.expected" "$BUILD_ROOT/client-version.actual" ||
            fail "Unexpected packaged fwknop $flag output"
    done

    printf '\n--- COLLECT BUILD ARTIFACTS ---\n'

    shopt -s nullglob

    artifacts=(
        "$BUILD_ROOT"/*.deb
        "$BUILD_ROOT"/*.ddeb
        "$BUILD_ROOT"/*.changes
        "$BUILD_ROOT"/*.buildinfo
    )

    ((${#artifacts[@]} >= 7)) ||
        fail "Incomplete artifact inventory"

    for artifact in "${artifacts[@]}"; do
        [[ -f "$artifact" && ! -L "$artifact" ]] ||
            fail "Unexpected artifact type"

        cp "$artifact" "$OUT/"

        printf '[OK] %s\n' "$(basename "$artifact")"
    done

    record packages PASS
    if [[ ${FWKNOP_QUALIFY_AUDIT:-0} == 1 ]]; then
        record info FAIL
        check_info
        record info PASS
        record policy FAIL
        printf '\n--- BIONIC BINARY PACKAGE CHECKS ---\n'
        bash ci/check-bionic-packages.sh "$OUT" "$PACKAGE_VERSION" "$OUT"
        record policy PASS
        printf '\n--- GPG-395 PACKAGED LIBFKO PREFIX/HMAC CONTRACT ---\n'
        record gpg-prefix-contract FAIL
        HOME="$client_home" SPOOF_USER=fwknoptest LD_LIBRARY_PATH="$client_lib" \
            timeout -k 5s 30s python3 -I -B test/gpg-prefix-contract.py \
            "$client_lib/libfko.so.3" --profile candidate 2>&1 |
            tee "$OUT/gpg-prefix-contract.log"
        [[ $(grep -Fxc 'PASS 88 checks; profile=candidate' \
            "$OUT/gpg-prefix-contract.log") == 1 ]] ||
            fail "Missing GPG-395 packaged libfko success marker"
        record gpg-prefix-contract 'PASS (88 checks)'
        record cache-cli FAIL
        bash ci/bionic5/compile-driver.sh /work/t22-driver
        local mode
        for mode in rollback floor; do
            LD_LIBRARY_PATH="$client_lib" bash test/check-replay-package.sh \
                "$unpacked/usr/sbin/fwknopd" /work/t22-driver \
                "$PWD/test/cache-v2/bound.dc2" "$mode"
        done
        record cache-cli PASS

        # Use the two extracted package payloads. Never install or start a service.
        printf '\n--- B5-03.5 REPLAY CACHE QUALIFICATION ---\n'
        record safeguards FAIL
        record diagnostics FAIL
        record remediation FAIL
        record replay-lifecycle FAIL
        timeout -k 10s 180s bash test/check-replay-lifecycle.sh --lifecycle \
            "$unpacked/usr/sbin/fwknopd" "$client_lib" 2>&1 |
            tee "$OUT/replay-lifecycle.log"
        grep -Fxq 'PASS B5-03.5 packaged CLI and replay lifecycle' "$OUT/replay-lifecycle.log" ||
            fail "Missing replay lifecycle completion marker"
        grep -Fxq '[EXPECTED] Incomplete or invalid digest file entry at line 2' "$OUT/replay-lifecycle.log" ||
            fail "Missing expected rejection marker"
        record replay-lifecycle PASS

        printf '\n--- B5-04 DC2 FORMAT, POLICY AND COMPACTION ---\n'
        record dc2 FAIL
        timeout -k 10s 180s bash test/check-replay-lifecycle.sh --dc2 \
            "$unpacked/usr/sbin/fwknopd" "$client_lib" 2>&1 |
            tee "$OUT/dc2.log"
        grep -Fxq 'PASS B5-04.1 DC2 codec, retention and v1 refusal' "$OUT/dc2.log" ||
            fail "Missing DC2 qualification marker"
        grep -Fxq '[PASS] Retention oracle: 38688 cases' "$OUT/dc2.log" ||
            fail "Missing retention oracle marker"
        grep -Fxq 'PASS B5-04.2 atomic DC2 compaction' "$OUT/dc2.log" ||
            fail "Missing compaction marker"
        grep -Fxq 'PASS B5-04.3 DC2 migration, profile, clock and idle GC' "$OUT/dc2.log" ||
            fail "Missing DC2 runtime marker"
        grep -Fxq 'PASS B5-05.2 DC2 deployment and rollback checks' "$OUT/dc2.log" ||
            fail "Missing DC2 deployment and rollback marker"
        record dc2 'PASS (38688 oracle cases)'
        grep -Fxq '[PASS] PID lock retained across 100 signal-driven config resets' "$OUT/replay-lifecycle.log" ||
            fail "Missing safeguards evidence (1)"
        grep -Fxq '[PASS] SPA wire round trips at INT32_MAX, 2038 rollover and UINT32_MAX' "$OUT/replay-lifecycle.log" ||
            fail "Missing safeguards evidence (2)"
        grep -Fxq '[PASS] Cold-start deployment guard and first writer exclusion' "$OUT/dc2.log" ||
            fail "Missing safeguards evidence (3)"
        grep -Fxq '[PASS] Complete v1 export before pruning and refusal after floor' "$OUT/dc2.log" ||
            fail "Missing safeguards evidence (4)"
        record safeguards PASS
        grep -Fxq '[PASS] T17 DC2 failure classes and physical line numbers' "$OUT/dc2.log" ||
            fail "Missing diagnostics evidence (5)"
        grep -Fxq '[PASS] DC2 bound fixture, CLI diagnostics and redaction' "$OUT/dc2.log" ||
            fail "Missing diagnostics evidence (6)"
        grep -Fxq '[PASS] DC2 maintenance counters, deferrals and redacted output' "$OUT/dc2.log" ||
            fail "Missing diagnostics evidence (7)"
        grep -Fxq '[PASS] T21 DC2 import allocation, read and append failure recovery' "$OUT/dc2.log" ||
            fail "Missing diagnostics evidence (8)"
        record diagnostics PASS
        grep -Fxq '[PASS] F01 retained iptables counters and deadlines, rejected changed chain' "$OUT/replay-lifecycle.log" ||
            fail "Missing B5-05.4 regression evidence (1)"
        grep -Fxq '[PASS] F02 rejected CMD_CYCLE during migration and DC2 activation' "$OUT/dc2.log" ||
            fail "Missing B5-05.4 regression evidence (2)"
        grep -Fxq '[PASS] F03 deployment binding, writer lock and export floor' "$OUT/dc2.log" ||
            fail "Missing B5-05.4 regression evidence (3)"
        grep -Fxq '[PASS] F04 append failure classes and blocked state' "$OUT/dc2.log" ||
            fail "Missing B5-05.4 regression evidence (4)"
        grep -Fxq '[PASS] F04 missing and busy diagnostic snapshots' "$OUT/dc2.log" ||
            fail "Missing B5-05.4 regression evidence (5)"
        grep -Fxq '[PASS] F04 redacted admission and append state transitions' "$OUT/dc2.log" ||
            fail "Missing B5-05.4 runtime state transitions"
        record remediation PASS

        record sigchld FAIL

        printf '\n--- BIONIC AUDIT REGRESSIONS ---\n'
        printf '%s\n' '--- B4-BE-001 SIGCHLD regression ---'
        "${CC:-gcc}" -O2 -Wall -Wextra -DHAVE_CONFIG_H \
            -I. -Iserver -Icommon -Ilib -ffunction-sections \
            -Wl,--gc-sections,--wrap=fork,--wrap=waitpid \
            ci/check-extcmd-sigchld.c server/extcmd.c server/sig_handler.c \
            common/fko_util.c common/strlcpy.c common/strlcat.c \
            -o "$BUILD_ROOT/check-extcmd-sigchld"
        timeout -k 5s 60s "$BUILD_ROOT/check-extcmd-sigchld" \
            | tee "$BUILD_ROOT/check-extcmd-sigchld.log"
        grep -Fxq 'PASS B4-BE-001' "$BUILD_ROOT/check-extcmd-sigchld.log" ||
            fail "Missing B4-BE-001 success marker"

        record sigchld PASS
        check_models c99
        check_models c11
        record product FAIL
        bash lab/check-product.sh
        record product PASS
        record sanitized FAIL
        ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 bash lab/check-product.sh
        record sanitized PASS
        record expiry-build FAIL
        bash lab/check-expiry-netns.sh --build-only
        record expiry-build PASS

        printf '\n--- BIONIC SERVER AND CUNIT TESTS ---\n'
        record server-check FAIL
        mkdir "$BUILD_ROOT/cunit"
        tar -xf "$SOURCE" -C "$BUILD_ROOT/cunit"
        (
            cd "$BUILD_ROOT/cunit"
            dpkg-source --before-build .
            dh_autoreconf
            debian/rules override_dh_auto_configure FWKNOP_TEST_CONFIGURE_FLAGS=--enable-c-unit-tests
            make -j2
            bash lab/check-cunit.sh "$OUT" 2>&1 | tee "$OUT/cunit.log"
        )

        printf '\n--- BIONIC PACKAGE WARNING AUDIT (-Wextra) ---\n'
        record wextra FAIL
        mkdir -p "$BUILD_ROOT/warnings/source"
        tar -xf "$SOURCE" -C "$BUILD_ROOT/warnings/source"
        (
            cd "$BUILD_ROOT/warnings/source"
            export DEB_CFLAGS_MAINT_APPEND=-Wextra
            dpkg-buildpackage -b -us -uc -j2 2>&1 | annotate_automake | tee "$OUT/wextra-build.log"
            awk '/:[0-9]+(:[0-9]+)?: warning:/ { print }' "$OUT/wextra-build.log" \
                > "$OUT/wextra-warnings.txt"
            printf 'Compiler warning lines: %s\n' "$(wc -l < "$OUT/wextra-warnings.txt")"
            awk -f ci/check-wextra.awk "$OUT/wextra-build.log"
        )
        record wextra PASS
        record lintian FAIL
        check_lintian
        [[ $(<"$OUT/lintian.status") != FAIL ]] || fail "Lintian failed"
    fi

    printf '\n[PASS] Binary package build completed.\n'
    if [[ ${FWKNOP_QUALIFY_AUDIT:-0} != 1 ]]; then
        printf '[PENDING] Binary package security audit.\n'
    fi
    printf '[PENDING] Installation and runtime tests.\n'
}

# Capture the actual build status and tee status independently.
# Wait for the complete log before generating artifact checksums.
set +e

(
    set -euo pipefail
    build_main
) 2>&1 | tee "$OUT/build.log"

statuses=("${PIPESTATUS[@]}")

set -e

build_status="${statuses[0]}"
log_status="${statuses[1]}"

if [[ "$log_status" -ne 0 ]]; then
    build_status=1
fi

printf '%s\n' "$build_status" > "$OUT/BUILD_EXIT_CODE"

qualification_mode=package-only
if [[ ${FWKNOP_QUALIFY_AUDIT:-0} == 1 ]]; then
    qualification_mode=full
fi
qualification_status=1
if python3 -I -B "$BUILD_ROOT/source/ci/test-summary.py" container \
    --out "$OUT" --build-status "$build_status" --mode "$qualification_mode" &&
    [[ -s "$OUT/test-summary.txt" && -s "$OUT/QUALIFICATION_EXIT_CODE" &&
       -s "$OUT/regression-summary.json" && -s "$OUT/regression-results.tsv" ]]
then
    qualification_status=$(<"$OUT/QUALIFICATION_EXIT_CODE")
else
    qualification_status=invalid
fi

if [[ $qualification_status != 0 && $qualification_status != 1 ]]; then
    qualification_status=1
    printf '1\n' > "$OUT/QUALIFICATION_EXIT_CODE"
    fallback_summary > "$OUT/test-summary.txt"
fi

cat "$OUT/test-summary.txt" >> "$OUT/build.log"

# Generate the manifest outside the artifact directory.
# This prevents concurrent reading and writing of SHA256SUMS.
manifest_tmp="$(mktemp "${WORK_ROOT}/.SHA256SUMS.XXXXXX")"

trap 'rm -f -- "$manifest_tmp"' EXIT

(
    cd "$OUT"

    find . -maxdepth 1 -type f ! -name SHA256SUMS -print0 |
        sort -z |
        xargs -0 -r sha256sum
) > "$manifest_tmp"

chmod 0644 "$manifest_tmp"

mv -- "$manifest_tmp" "$OUT/SHA256SUMS"

(
    cd "$OUT"
    sha256sum -c SHA256SUMS
)

printf '\nBuild exit code: %s\n' "$build_status"
printf 'Artifacts: %s\n' "$OUT"

if [[ "$build_status" -ne 0 ]]; then
    cat "$OUT/test-summary.txt"
    printf '[FAIL] Build failed. Diagnostic evidence retained.\n' >&2
    exit "$build_status"
fi

if [[ $qualification_mode == full && $qualification_status != 0 ]]; then
    cat "$OUT/test-summary.txt"
    printf '[FAIL] Qualification incomplete. Diagnostic evidence retained.\n' >&2
    exit 1
fi

printf '[PASS] Build artifacts and checksums generated.\n'
cat "$OUT/test-summary.txt"
