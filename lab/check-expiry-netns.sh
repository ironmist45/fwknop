#!/usr/bin/env bash
# Run as the normal build user in the configured Bionic source copy.
set -Eeuo pipefail
export LC_ALL=C
cd -- "$(dirname -- "$0")/.."
config_dir=${CONFIG_DIR:-$PWD}
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
gcc -std=gnu11 -O1 -DHAVE_CONFIG_H "-I$config_dir" -Icommon -Ilib '-DSYSCONFDIR="/etc"' \
    -ffunction-sections -fdata-sections -Wl,--gc-sections \
    lab/tests/expiry-guest.c server/extcmd.c -o "$out/check"
if [[ ${1:-} == --build-only ]]; then exit 0; fi
cat > "$out/iptables-writer" <<'WRAPPER'
#!/bin/bash
set -eu
if [[ $5 == -D && ! -f $FWK_STATE/inserted ]]; then
    /sbin/iptables -w 10 -I FWK_EXPIRY_TEST 1 -s 192.0.2.99 -j DROP
    touch "$FWK_STATE/inserted"
fi
exec /sbin/iptables "$@"
WRAPPER
chmod +x "$out/iptables-writer"
runner=(unshare -n)
if (( EUID != 0 )); then runner=(sudo unshare -n); fi
"${runner[@]}" bash -eu -o pipefail -s -- "$out" <<'GUEST'
export FWK_STATE=$1
ipt=/sbin/iptables
chain=FWK_EXPIRY_TEST
"$ipt" -N "$chain"
add() {
    "$ipt" -A "$chain" -s "$1" -p tcp --dport 443 -m comment --comment "_exp_$2" -j ACCEPT
}
add 192.0.2.2 60
"$ipt" -A "$chain" -s 192.0.2.88 -j DROP
"$ipt" -I "$chain" 1 -s 192.0.2.99 -j DROP
"$ipt" -S "$chain" > "$1/expected"
"$ipt" -D "$chain" -s 192.0.2.99 -j DROP
add 192.0.2.1 20
add 192.0.2.3 20
"$1/check" "$1/iptables-writer"
test -f "$1/inserted"
"$ipt" -S "$chain" > "$1/actual"
diff -u "$1/expected" "$1/actual"
echo 'PASS real iptables: both expired specs gone; live and both foreign rules preserved in order'
GUEST
