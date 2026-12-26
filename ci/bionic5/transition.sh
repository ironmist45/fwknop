#!/usr/bin/env bash
# Disposable CI image only. The runner mounts just the pinned test inputs.
set -Eeuo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive HOME=/root
trap 'printf "[FAIL] Bionic transition line %s\n" "$LINENO" >&2' ERR
[[ $EUID == 0 && -f /.dockerenv && ${FWKNOP_DISPOSABLE:-} == t22 ]]
[[ -f /input/t22/bionic4.sha256 && ! -e /etc/fwknop && ! -e /var/lib/fwknop ]]
[[ $(dpkg --print-architecture) == amd64 ]]
grep -Fx 'VERSION_ID="18.04"' /etc/os-release
grep -Fx 'exit 101' /usr/sbin/policy-rc.d
grep -Eq ' /input/t22 [^ ]+ ro(,| )' /proc/mounts
[[ ! -e /sys/class/net/eth0 ]]
cd /input/t22
sha256sum -c --strict bionic4.sha256
sha256sum -c --strict candidate.sha256
old=2.6.11-0+local.bionic4
new=2.6.11-0+local.bionic5
dpkg --compare-versions "$old" lt "$new"
dpkg --compare-versions 2.6.11-0+local.bionic5~rc2 lt "$new"
dpkg --compare-versions "$new" eq 2.6.11-0+local.bionic5
lib=/usr/lib/x86_64-linux-gnu/libfko.so.3.0.0
daemon=/usr/sbin/fwknopd
unit=/etc/systemd/system/fwknop-server.service
cache=/var/lib/fwknop/digest.cache
conf=/etc/fwknop/fwknopd.conf
access=/etc/fwknop/access.conf
work=$(mktemp -d /tmp/fwknop-transition.XXXXXXXX)
cd "$work"
lock_expected=0
lock_identity=
check_lock() {
    [[ ! -e /etc/fwknop/dc2.required ]]
    if (( lock_expected )); then
        [[ $(stat -c '%a:%u:%g:%s:%i' "$cache.lock") == "$lock_identity" ]]
    else
        [[ ! -e $cache.lock ]]
    fi
}
transaction() {
    local v=$1 pkg state
    dpkg --force-confold --install "/input/t22/libfko3_${v}_amd64.deb" \
        "/input/t22/fwknop-server_${v}_amd64.deb"
    for pkg in libfko3 fwknop-server; do
        state=$(dpkg-query -W -f="\${Status} \${Version} \${Architecture}" "$pkg")
        [[ $state == "install ok installed $v amd64" ]]
        dpkg-deb -x "/input/t22/${pkg}_${v}_amd64.deb" "payload-$v"
    done
    cmp "$lib" "payload-$v$lib"
    cmp "$daemon" "payload-$v$daemon"
    [[ -f /lib/systemd/system/fwknop-server.service ]]
    [[ ! -e /etc/init.d/fwknop-server && ! -e /etc/default/fwknop-server ]]
    check_lock
    dpkg --audit >audit
    [[ ! -s audit ]]
    apt-get check
    printf '[PASS] Installed pair %s\n' "$v"
}
abi() {
    local v=$1
    dpkg-deb -x "/input/t22/libfko3-dev_${v}_amd64.deb" "dev-$v"
    readelf -Wd "$lib" >dynamic
    grep -F 'Library soname: [libfko.so.3]' dynamic
    readelf --dyn-syms -W "$lib" |
        awk '$7!="UND" && ($5=="GLOBAL" || $5=="WEAK") {
            print $8, $4, $5, $6, ($4=="OBJECT" ? $3 : "-")
        }' | sort >"exports-$v"
    grep -E '^fko_new(@[^ ]+)? FUNC ' "exports-$v"
    dpkg-deb -e "/input/t22/libfko3_${v}_amd64.deb" "control-$v"
}
check_preserved() {
    sha256sum -c --strict protected.sha256
    [[ ! -e $conf.dpkg-dist && ! -e $access.dpkg-dist ]]
    [[ $(stat -c '%a:%u:%g' "$cache") == 600:0:0 ]]
    [[ $(stat -c '%a:%u:%g' "$conf") == 600:0:0 ]]
    [[ $(stat -c '%a:%u:%g' "$access") == 600:0:0 ]]
    check_lock
}
check_legacy() {
    "$daemon" -v --exit-parse-digest-cache >parse.log 2>&1
    grep -F "(entry count = $1)" parse.log >/dev/null
    grep -F 'Digest cache parsed, exiting.' parse.log >/dev/null
    check_preserved
}
transaction "$old"
abi "$old"
gcc -Wall -Wextra -Werror -I"dev-$old/usr/include" /input/t22/abi-probe.c \
    -o probe "$lib"
./probe
install -d -m 0700 /var/lib/fwknop /run/fwknop
install -d -m 0755 /etc/systemd/system
install -m 0644 /lib/systemd/system/fwknop-server.service "$unit"
printf '\n# Local T22 override\n' >>"$unit"
umask 077
printf 'ENABLE_UDP_SERVER N;\nENABLE_DIGEST_PERSISTENCE Y;\nDIGEST_FILE %s;\n' "$cache" >"$conf"
printf '%s\n' 'SOURCE ANY' 'REQUIRE_SOURCE_ADDRESS Y' \
    'KEY abcdefghijklmnopqrstuvwx' 'HMAC_KEY 12345678901234567890' >"$access"
printf '%s\n' 'ybbYzHw4QMLd3rAlifxSAIedifnchUyuU0NW02hC6Zs 17 127.0.0.1 1 127.0.0.1 2 300' >"$cache"
sha256sum "$unit" "$access" "$conf" "$cache" >protected.sha256
check_legacy 1

umask 022
transaction "$new"
check_preserved
"$daemon" --exit-parse-digest-cache >parse.log 2>&1
grep -F 'Digest cache parsed, exiting.' parse.log
check_preserved
echo '[PASS] Bionic4 to Bionic5 preserved v1, configuration and local unit'
abi "$new"
diff -u "exports-$old" "exports-$new"
cmp "control-$old/symbols" "control-$new/symbols"
cmp "dev-$old/usr/include/fko.h" "dev-$new/usr/include/fko.h"
./probe
echo '[PASS] libfko3 SONAME, exports, symbols, public header and Bionic4 consumer'

runner=(bash /input/t22/check-replay-package.sh "$daemon" /input/t22/driver /input/t22/bound.dc2)
"${runner[@]}" floor
"${runner[@]}" rollback "$work/exported" "$cache"
lock_identity=$(stat -c '%a:%u:%g:%s:%i' "$cache.lock")
[[ $lock_identity == 600:0:0:0:* ]]
lock_expected=1
check_preserved
# Select only the complete pre-GC export from the independent rollback case.
install -m 0600 exported "$cache"
sha256sum "$unit" "$access" "$conf" "$cache" >protected.sha256
transaction "$old"
check_preserved
check_legacy 2
./probe
echo '[PASS] Bionic4 reloaded both exported records after package rollback'
echo 'PASS T22 Bionic5 package transition'
