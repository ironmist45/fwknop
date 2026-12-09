#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
ulimit -c 0
for control in mismatch fence escalation duplicate close; do
    case "$control" in
        mismatch) old='return ATTEMPT_REGISTRY_MISMATCH;'; new='(void)0;' ;;
        fence) old='o->fence_required = true;'; new='o->fence_required = false;' ;;
        escalation) old='o->escalation_required = true;'; new='o->escalation_required = false;' ;;
        duplicate) old='if (a->event_recorded) return ATTEMPT_REGISTRY_BUSY;'; new='if (a->event_recorded) (void)0;' ;;
        close) old='(*slot)->used.obligations) return ATTEMPT_REGISTRY_BUSY;'; new='(*slot)->used.obligations) (void)0;' ;;
    esac
    test "$(grep -Fc -- "$old" src/attempt-obligation-model.c)" -eq 1
    awk -v old="$old" -v new="$new" '{ p=index($0,old); if(p) $0=substr($0,1,p-1) new substr($0,p+length(old)); print }' src/attempt-obligation-model.c > "$build/mutant.c"
    if cmp -s src/attempt-obligation-model.c "$build/mutant.c"; then exit 1; fi
    gcc -std=c99 -O1 -g -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -Wstrict-prototypes \
        -DFWK_SYNTHETIC_TEST_ONLY -Isrc src/request-plan-model.c "$build/mutant.c" tests/check-attempt-obligation.c -o "$build/check"
    if "$build/check" > "$build/result" 2>&1; then
        printf 'MUTATION=%s SURVIVED\n' "$control"; exit 1
    else
        rc=$?
    fi
    test "$rc" -eq 134
    grep -i 'Assertion.*failed' "$build/result"
    printf 'MUTATION=%s COMPILED_AND_ASSERTION_REJECTED\n' "$control"
done
printf 'ATTEMPT_REGISTRY_MUTATIONS=5/5\n'
