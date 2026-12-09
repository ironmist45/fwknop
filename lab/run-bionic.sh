#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C SYSTEMD_PAGER=cat PAGER=cat
src=$(cd -- "$(dirname -- "$0")/.." && pwd)
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 18.04 && $(dpkg --print-architecture) == amd64 ]] || {
    echo 'Expected Ubuntu 18.04 amd64 guest.' >&2
    exit 1
}
mkdir -p "$HOME/fwknop-runs"
run=$(mktemp -d "$HOME/fwknop-runs/bionic.XXXXXXXX")
printf 'Results: %s\n' "$run"
step() {
    local name=$1 rc=0
    shift
    "$@" >"$run/$name.log" 2>&1 || rc=$?
    printf '%s\t%s\n' "$name" "$rc" | tee -a "$run/status.tsv"
    if (( rc )); then tail -n 25 "$run/$name.log" >&2; exit "$rc"; fi
}
if [[ -f $src/SHA256SUMS ]]; then
    (cd "$src" && sha256sum --quiet -c SHA256SUMS)
    cp -a "$src" "$run/source"
else
    [[ $(git -C "$src" rev-parse --show-toplevel) == "$src" ]]
    [[ -z $(git -C "$src" status --porcelain) ]] || {
        echo 'Commit changes before testing a Git snapshot.' >&2
        exit 1
    }
    commit=$(git -C "$src" rev-parse HEAD)
    printf '%s\n' "$commit" > "$run/source-commit"
    mkdir "$run/source"
    git -C "$src" archive "$commit" | tar -xf - -C "$run/source"
fi
cd "$run/source"
step dependencies sh -c 'dpkg-checkbuilddeps && dpkg-query -W -f="\${db:Status-Status}\n" libcunit1-dev | grep -Fx installed'
step model-c99 bash lab/check-models.sh
step model-c11 env CSTD=c11 bash lab/check-models.sh
step patches dpkg-source --before-build .
mkdir -p config
step autoreconf autoreconf -fi
args=(--enable-client --enable-server --enable-digest-cache --enable-file-cache --enable-execvp
      --disable-udp-server --disable-nfq-capture --with-gpgme --with-gpg=/usr/bin/gpg
      --with-wget=/usr/bin/wget --with-iptables=/sbin/iptables)
step configure ./configure "${args[@]}"
step build make -j2
step product bash lab/check-product.sh
step product-sanitized env SANITIZE=1 ASAN_OPTIONS=detect_leaks=1 bash lab/check-product.sh
if [[ ${FWKNOP_TEST_NETNS:-0} == 1 ]]; then
    step expiry-netns bash lab/check-expiry-netns.sh
fi
step clean make distclean
step configure-cunit ./configure "${args[@]}" --enable-c-unit-tests
step build-cunit make -j2
step server-check make -C server check
for binary in lib/fko_utests client/fwknop_utests server/fwknopd_utests; do
    name=${binary##*/}
    step "$name" "./$binary"
    step "$name-summary" awk '
        $1=="tests" || $1=="asserts" {
            if ($3+0 > 0 && $3 == $4 && $5 == "0") good[$1]=1
        }
        END { exit !(good["tests"] && good["asserts"]) }
    ' "$run/$name.log"
done
printf 'PASS. Logs: %s\n' "$run"
