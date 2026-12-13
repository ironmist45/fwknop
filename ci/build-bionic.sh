#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build fwknop binary packages inside the Bionic container.
# Input: an immutable Git source archive.
# Output: Debian packages and build evidence.
#
# The script does not install packages or deploy services.

set -euo pipefail

readonly SCRIPT_VERSION="1.0.6"
readonly PACKAGE_VERSION="2.6.11-0+local.bionic4"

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

check_models() {
    local std=$1 log="$OUT/models-$1.log" count
    local status="$OUT/models-$1.status"
    printf '\n--- Model suite %s | synthetic mutants must trigger assertions ---\n' "$std"
    printf 'FAIL\n' > "$status"
    # Count only validated mutant results. Keep pipefail and the full test log.
    CSTD="$std" bash lab/check-models.sh 2>&1 | tee "$log"
    count=$(awk '/^\[EXPECTED\] SIGABRT / && !seen[$NF]++ { n++ } END { print n+0 }' "$log")
    [[ "$count" == 35 ]] || fail "$std expected 35 distinct assertion rejections, got $count"
    printf '[PASS] %s model suite | %s/35 expected SIGABRT events verified\n' "$std" "$count"
    printf 'PASS\n' > "$status"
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

    [[ -x debian/rules ]] ||
        fail "Missing executable debian/rules"

    [[ ! -e .git ]] ||
        fail "Git metadata must not be included"

    actual_version="$(dpkg-parsechangelog -S Version)"

    [[ "$actual_version" == "$PACKAGE_VERSION" ]] ||
        fail "Unexpected package version: $actual_version"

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

    dpkg-buildpackage -b -us -uc -j2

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

    if [[ ${FWKNOP_QUALIFY_AUDIT:-0} == 1 ]]; then
        printf '\n--- BIONIC BINARY PACKAGE CHECKS ---\n'
        bash ci/check-bionic-packages.sh "$OUT" "$PACKAGE_VERSION" "$OUT"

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

        check_models c99
        check_models c11
        bash lab/check-product.sh
        ASAN_OPTIONS=detect_leaks=0 SANITIZE=1 bash lab/check-product.sh
        bash lab/check-expiry-netns.sh --build-only

        printf '\n--- BIONIC SERVER AND CUNIT TESTS ---\n'
        mkdir "$BUILD_ROOT/cunit"
        tar -xf "$SOURCE" -C "$BUILD_ROOT/cunit"
        (
            cd "$BUILD_ROOT/cunit"
            dpkg-source --before-build .
            dh_autoreconf
            debian/rules override_dh_auto_configure FWKNOP_TEST_CONFIGURE_FLAGS=--enable-c-unit-tests
            make -j2
            bash lab/check-cunit.sh "$OUT"
        )

        printf '\n--- BIONIC PACKAGE WARNING AUDIT (-Wextra) ---\n'
        mkdir -p "$BUILD_ROOT/warnings/source"
        tar -xf "$SOURCE" -C "$BUILD_ROOT/warnings/source"
        (
            cd "$BUILD_ROOT/warnings/source"
            export DEB_CFLAGS_MAINT_APPEND=-Wextra
            dpkg-buildpackage -b -us -uc -j2 2>&1 | tee "$OUT/wextra-build.log"
            awk '/:[0-9]+(:[0-9]+)?: warning:/ { print }' "$OUT/wextra-build.log" \
                > "$OUT/wextra-warnings.txt"
            printf 'Compiler warning lines: %s\n' "$(wc -l < "$OUT/wextra-warnings.txt")"
            awk -f ci/check-wextra.awk "$OUT/wextra-build.log"
        )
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
    printf '[FAIL] Build failed. Diagnostic evidence retained.\n' >&2
    exit "$build_status"
fi

printf '[PASS] Build artifacts and checksums generated.\n'
