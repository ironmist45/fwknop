#!/usr/bin/env bash
# Run from a configured and built CUnit source tree.
set -euo pipefail
export LC_ALL=C
logs=${1:?expected log directory}

make -C server check | tee "$logs/server-check.log"
for test in fwk_budget_utests fwk_scalar_utests fwk_clock_utests; do
    grep -Fxq "PASS: $test" "$logs/server-check.log" || {
        echo "Missing passing server test: $test" >&2
        exit 1
    }
done

awk '
    $2 == "TOTAL:" {total=$3; t++}
    $2 == "PASS:" {passed=$3; p++}
    END {exit !(t==1 && p==1 && total==3 && passed==total)}
' "$logs/server-check.log"
echo 'PASS (3/3 Automake)' > "$logs/server-check.status"
echo FAIL > "$logs/cunit.status"
total=0
for binary in lib/fko_utests client/fwknop_utests server/fwknopd_utests; do
    log="$logs/${binary##*/}.log"
    "./$binary" | tee "$log"
    # CUnit can exit successfully even when an assertion fails.
    awk '
        $1 == "tests" || $1 == "asserts" {
            if (++seen[$1] != 1 || $2 !~ /^[1-9][0-9]*$/ ||
                $2 != $3 || $3 != $4 || $5 != "0") bad = 1
        }
        END { exit (bad || !seen["tests"] || !seen["asserts"]) }
    ' "$log" || { echo "Incomplete or failing CUnit summary: $binary" >&2; exit 1; }
    n=$(awk '$1 == "tests" {print $2}' "$log")
    total=$((total+n))
done
printf 'PASS (%s/%s tests)\n' "$total" "$total" > "$logs/cunit.status"
