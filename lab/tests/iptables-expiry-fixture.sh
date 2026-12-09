#!/usr/bin/env bash
# File-backed fixture. Inserts a foreign rule between the first read and write.
set -eu
chain=FWK_EXPIRY_TEST
[[ $1 == -w && $2 == 10 && $3 == -t && $4 == filter && $6 == "$chain" ]]
op=$5
shift 6
case $op in
    -S)
        [[ $# == 0 ]]
        echo "-N $chain"
        cat "$FWK_STATE/chain"
        ;;
    -D)
        if [[ ! -e $FWK_STATE/inserted ]]; then
            { echo "-A $chain -s 192.0.2.99/32 -j DROP"; cat "$FWK_STATE/chain"; } > "$FWK_STATE/new"
            mv "$FWK_STATE/new" "$FWK_STATE/chain"
            touch "$FWK_STATE/inserted"
        fi
        target="-A $chain $*"
        awk -v target="$target" '!removed && $0 == target {removed=1; next} {print} END {exit !removed}' \
            "$FWK_STATE/chain" > "$FWK_STATE/new"
        mv "$FWK_STATE/new" "$FWK_STATE/chain"
        ;;
    *) exit 2 ;;
esac
