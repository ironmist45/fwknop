#!/usr/bin/env bash
# Inspect the five installable packages, without installing or executing them.
set -euo pipefail
export LC_ALL=C
packages=${1:?package directory}
version=${2:?expected Debian package version}
report=${3:?evidence directory}
ci_dir=$(dirname "$0")
native=0
case $version in
    2.6.11-0+local.bionic3) baseline=$ci_dir/bionic3/package-policy.txt ;;
    2.6.11-0+local.bionic4) baseline=$ci_dir/bionic4/package-policy.txt; native=1 ;;
    2.6.11-0+local.bionic5~rc2|2.6.11-0+local.bionic5) baseline=$ci_dir/bionic5/package-policy.txt; native=1 ;;
    *) echo "No package policy for $version" >&2; exit 1 ;;
esac
mkdir -p "$report"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() { echo "[FAIL] $*" >&2; exit 1; }

inventory() {
    # Ignore archive sizes and timestamps. Keep type, mode, numeric owners,
    # full archive path and link target. Escape control characters in names.
    tar --numeric-owner --quoting-style=escape -tvf - |
        awk '{ mode=$1; owner=$2; for (i=0;i<5;i++) sub(/^[^ ]+ +/, ""); print mode, owner, $0 }' |
        sort
}

inspect_elf() {
    local package=$1 path=$2
    local elf="$tmp/elf" log="$report/$1.elf.txt"
    tar -xOf "$tmp/data.tar" "./$path" > "$elf"
    readelf -Whld "$elf" > "$log"
    if ! grep -Eq 'Class: +ELF64$' "$log" ||
       ! grep -Eq 'Machine: +Advanced Micro Devices X86-64$' "$log" ||
       ! grep -Eq 'Type: +DYN ' "$log"; then
        fail "$package: expected amd64 ET_DYN"
    fi
    grep -Eq '^ +GNU_RELRO ' "$log" || fail "$package: missing GNU_RELRO"
    awk '$1=="GNU_STACK" && $7=="RW" { ok=1 } END { exit !ok }' "$log" ||
        fail "$package: expected a non-executable stack"
    grep -Eq 'BIND_NOW|Flags:.* NOW( |$)' "$log" || fail "$package: missing immediate binding"
    if grep -Eq '\((RPATH|RUNPATH|TEXTREL)\)' "$log"; then fail "$package: unexpected dynamic tag"; fi
    if [[ $package == libfko3 ]]; then
        grep -Fq 'Library soname: [libfko.so.3]' "$log" || fail "$package: SONAME"
    else
        grep -Fq '[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]' "$log" ||
            fail "$package: missing expected PIE interpreter"
    fi
    awk '/\(NEEDED\)/ {print $NF}' "$log" | sort
}

shopt -s nullglob
debs=("$packages"/*.deb)
(( ${#debs[@]} == 5 )) || fail "expected five .deb files, found ${#debs[@]}"
policy="$report/package-policy.txt"
: > "$policy"
for pkg in fwknop-client fwknop-server libfko-doc libfko3 libfko3-dev; do
    arch=amd64
    if [[ $pkg == libfko-doc ]]; then arch=all; fi
    deb="$packages/${pkg}_${version}_${arch}.deb"
    [[ -f $deb && ! -L $deb ]] || fail "missing $deb"
    for field in Package Version Architecture; do
        case $field in
            Package) want=$pkg ;;
            Version) want=$version ;;
            Architecture) want=$arch ;;
        esac
        [[ $(dpkg-deb -f "$deb" "$field") == "$want" ]] || fail "$pkg: wrong $field"
    done
    sha256sum "$deb"
    dpkg-deb --fsys-tarfile "$deb" > "$tmp/data.tar"
    dpkg-deb --ctrl-tarfile "$deb" > "$tmp/control.tar"
    if [[ $native == 1 && $pkg != libfko3 && $pkg != libfko-doc ]]; then
        deps=$(dpkg-deb -f "$deb" Depends)
        case ", $deps, " in
            *", libfko3 (= $version), "*) ;;
            *) fail "$pkg: missing exact libfko3 dependency" ;;
        esac
    fi
    if [[ $pkg == fwknop-server && $native == 1 ]]; then
        unit=fwknop-server.service
        tar -xOf "$tmp/data.tar" "./lib/systemd/system/$unit" > "$tmp/unit"
        cmp "$ci_dir/../debian/$unit" "$tmp/unit" || fail "packaged unit differs"
        for entry in 'Type=notify' 'NotifyAccess=main' \
            'ExecStart=/usr/sbin/fwknopd --foreground' 'TimeoutStartSec=30s'; do
            grep -Fxq "$entry" "$tmp/unit" || fail "missing readiness unit contract: $entry"
        done
        deps=$(dpkg-deb -f "$deb" Depends)
        [[ $deps != *lsb-base* ]] || fail "obsolete lsb-base dependency"
        echo '[PASS] Native fwknop-server unit and dependency check'
    fi
    {
        echo "[$pkg payload]"
        inventory < "$tmp/data.tar"
        echo "[$pkg control]"
        inventory < "$tmp/control.tar"
        tar -tf "$tmp/control.tar" > "$tmp/control.names"
        for name in preinst postinst prerm postrm config triggers; do
            if grep -Fxq "./$name" "$tmp/control.names"; then
                tar -xOf "$tmp/control.tar" "./$name" | sha256sum | awk -v n="$name" '{ print n, $1 }'
            fi
        done
        if grep -Fxq ./conffiles "$tmp/control.names"; then
            echo "[$pkg conffiles]"
            tar -xOf "$tmp/control.tar" ./conffiles | sort
        fi
        case $pkg in
            fwknop-client) inspect_elf "$pkg" usr/bin/fwknop ;;
            fwknop-server) inspect_elf "$pkg" usr/sbin/fwknopd ;;
            libfko3) inspect_elf "$pkg" usr/lib/x86_64-linux-gnu/libfko.so.3.0.0 ;;
        esac
    } >> "$policy"
done
diff -u "$baseline" "$policy" | tee "$report/package-policy.diff"
echo '[PASS] Binary package policy and ELF hardening checks.'
