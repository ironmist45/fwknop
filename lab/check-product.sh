#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
cd -- "$(dirname -- "$0")/.."
config_dir=${CONFIG_DIR:-$PWD}
[[ -f $config_dir/config.h ]] || { echo 'Run configure first or set CONFIG_DIR.' >&2; exit 1; }
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
flags=(-std=gnu11 -O1 -g -DHAVE_CONFIG_H "-I$config_dir" -Icommon -Ilib
       '-DSYSCONFDIR="/etc"' -ffunction-sections -fdata-sections -Wl,--gc-sections)
if [[ ${SANITIZE:-0} == 1 ]]; then
    flags+=(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie)
fi
for component in client server cycle expiry executor; do
    wrap=()
    if [[ $component == client ]]; then wrap=(-Wl,--wrap=send); fi
    if [[ $component == cycle ]]; then wrap=(-Wl,--wrap=calloc,--wrap=strdup,--wrap=time); fi
    "${CC:-gcc}" "${flags[@]}" "lab/tests/check-$component.c" common/fko_util.c \
        common/strlcpy.c common/strlcat.c "${wrap[@]}" -o "$out/check"
    "$out/check"
done
"${CC:-gcc}" "${flags[@]}" lab/tests/expiry-guest.c server/extcmd.c -o "$out/check-chain"
export FWK_STATE="$out"
chain=FWK_EXPIRY_TEST
rule() {
    echo "-A $chain -s $1/32 -p tcp -m tcp --dport 443 -m comment --comment _exp_$2 -j ACCEPT"
}
{
    rule 192.0.2.1 20
    rule 192.0.2.2 60
    rule 192.0.2.3 20
    echo "-A $chain -j DROP"
} > "$out/chain"
{
    echo "-A $chain -s 192.0.2.99/32 -j DROP"
    rule 192.0.2.2 60
    echo "-A $chain -j DROP"
} > "$out/expected"
"$out/check-chain" "$PWD/lab/tests/iptables-expiry-fixture.sh"
test -f "$out/inserted"
diff -u "$out/expected" "$out/chain"
echo 'PASS chain contents and order after insertion during expiry'
