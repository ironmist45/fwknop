#!/usr/bin/env bash
# Exercise the CLI without starting a daemon. All data is synthetic.
set -euo pipefail
export LC_ALL=C
umask 077
daemon=${1:?absolute daemon path}
driver=${2:?absolute fixture driver path}
golden=${3:?absolute path to bound.dc2}
mode=${4:?rollback or floor}
[[ $daemon == /* && -x $daemon && $driver == /* && -x $driver && $golden == /* ]]
[[ $mode == rollback || $mode == floor ]]
work=$(mktemp -d /tmp/fwknop-t22.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
printf '%s\n' 'SOURCE ANY' 'REQUIRE_SOURCE_ADDRESS Y' \
    'KEY abcdefghijklmnopqrstuvwx' 'HMAC_KEY 12345678901234567890' >access.conf
printf '%s\n' 'ybbYzHw4QMLd3rAlifxSAIedifnchUyuU0NW02hC6Zs 17 127.0.0.1 1 127.0.0.1 2 300' >legacy
printf 'ENABLE_UDP_SERVER N;\nDIGEST_FILE %s/legacy;\n' "$work" >v1.conf
printf 'ENABLE_UDP_SERVER N;\nDIGEST_FILE %s/fixture.dc2;\nDIGEST_CACHE_FORMAT v2;\n' "$work" >v2.conf
if [[ $# == 6 ]]; then
    [[ $6 == /* && ! -e $6.lock ]]
    cmp legacy "$6"
    printf 'ENABLE_UDP_SERVER N;\nDIGEST_FILE %s;\n' "$6" >v1.conf
fi
cp legacy original
run_cli() {
    local conf=$1
    shift
    "$daemon" -c "$work/$conf" -a "$work/access.conf" "$@" >diagnosis 2>&1
}
run_cli v1.conf --exit-parse-digest-cache
[[ ! -e legacy.lock ]]
if [[ $# == 6 ]]; then [[ ! -e $6.lock ]]; fi
run_cli v1.conf --migrate-digest-cache "$work/fixture.dc2"
cmp original legacy
cmp "$golden" fixture.dc2
"$driver" append
run_cli v2.conf --exit-parse-digest-cache
if [[ $mode == floor ]]; then
    "$driver" compact
    run_cli v2.conf --exit-parse-digest-cache
    cp fixture.dc2 saved
    rc=0
    run_cli v2.conf --export-digest-cache-v1 "$work/refused" || rc=$?
    [[ $rc == 1 && ! -e refused ]]
    grep -F 'DC2 conversion failed' diagnosis >/dev/null
    cmp saved fixture.dc2
    echo '[PASS] T22 post-GC DC2 validated, export refused, history unchanged'
else
    cp fixture.dc2 saved
    run_cli v2.conf --export-digest-cache-v1 "$work/exported"
    cmp saved fixture.dc2
    cp original expected
    printf '%s\n' 'YuoJRQDtKF7EdnA8JGCsVa5YsLu1az/oPeBTJ7J6Qws 17 127.0.0.1 1 127.0.0.1 2 1000' >>expected
    tail -n +2 exported >actual
    cmp expected actual
    [[ $(stat -c %a exported) == 600 ]]
    printf 'DIGEST_FILE %s/exported;\n' "$work" >export.conf
    run_cli export.conf --exit-parse-digest-cache
    if [[ $# == 6 ]]; then
        [[ $5 == /* && ! -e $5 && ! -L $5 ]]
        install -m 0600 exported "$5"
    fi
    echo '[PASS] T22 pre-GC export includes legacy history and native append'
fi
cmp original legacy
