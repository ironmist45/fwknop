#!/usr/bin/env bash
# Compare parser-only behavior without capture, firewall or service operations.
set -euo pipefail
umask 077
export LC_ALL=C
daemon=$1
mode=$2
[[ "$daemon" == /* && -x "$daemon" ]]
if (( $# == 3 )); then
    [[ -s "$3" ]] || { echo '[FAIL] Missing or empty build log' >&2; exit 1; }
    awk -v mode="$mode" '/warning:/ {n++; print}
        END {printf "T19 %s warning lines: %d\n", mode, n+0; exit (n>0)}' "$3"
elif (( $# != 2 )); then
    exit 2
fi
work=$(mktemp -d /tmp/fwknop-modes.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
printf '%s\n' 'SOURCE ANY' 'REQUIRE_SOURCE_ADDRESS Y' 'KEY abcdefghijklmnopqrstuvwx' 'HMAC_KEY 12345678901234567890' >access.conf
printf 'FWKNOP_RUN_DIR %s;\nENABLE_UDP_SERVER N;\n' "$work" >local.conf
case "$mode" in
    gdbm) printf 'DIGEST_DB_FILE %s/cache;\n' "$work" >>local.conf ;;
    file|file-nopcap|none) printf 'DIGEST_FILE %s/cache;\n' "$work" >>local.conf ;;
    *) exit 2 ;;
esac
check_cli() {
    local expected=$1 rc=0
    shift
    "$daemon" -c "$work/local.conf" -a "$work/access.conf" "$@" >diagnosis 2>&1 || rc=$?
    if [[ $rc != "$expected" ]]; then
        printf '[FAIL] %s %s expected=%s actual=%s\n' "$mode" "$*" "$expected" "$rc" >&2
        exit 1
    fi
    [[ ! -e cache && ! -e cache.lock && ! -e cache-old && ! -e fwknopd.pid ]]
}
check_cli 0 --exit-parse-config
check_cli 0 --test --exit-parse-config
check_cli 1 --exit-parse-digest-cache
check_cli 1 --rotate-digest-cache --exit-parse-digest-cache
printf 'DIGEST_CACHE_FORMAT v2;\n' >>local.conf
check_cli 1 --test --exit-parse-config
if [[ $mode == file ]]; then
    check_cli 0 --exit-parse-config
else
    check_cli 1 --exit-parse-config
fi
printf '[PASS] T19 %s CLI mode isolation\n' "$mode"
