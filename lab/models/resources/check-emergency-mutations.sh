#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
ulimit -c 0
for control in coarse_stop emergency_stop global_overwrite emergency_overwrite duplicate close; do
    case "$control" in
        coarse_stop) old='    w->s.stopped=true;'; new='    w->s.stopped=false;' ;;
        emergency_stop) old='        w->s.stopped=true;'; new='        w->s.stopped=false;' ;;
        global_overwrite) old='    if (!w->cap.fallback_succeeds || w->s.global_used) return EMERGENCY_RETENTION_UNREPRESENTED;'; new='    if (!w->cap.fallback_succeeds) return EMERGENCY_RETENTION_UNREPRESENTED;' ;;
        emergency_overwrite) old='    } else if (!w->s.emergency_used) {'; new='    } else if (w->s.emergency_used || !w->s.emergency_used) {' ;;
        duplicate) old='    if (known(w,refs.obligation)) return EMERGENCY_RETENTION_DUPLICATE;'; new='    if (known(w,refs.obligation)) (void)0;' ;;
        close) old='    if ((*slot)->s.ordinary_used || (*slot)->s.emergency_used || (*slot)->s.global_used || (*slot)->s.stopped) return EMERGENCY_RETENTION_BUSY;'; new='    if ((*slot)->s.ordinary_used || (*slot)->s.emergency_used || (*slot)->s.global_used || (*slot)->s.stopped) (void)0;' ;;
    esac
    test "$(grep -Fxc -- "$old" src/emergency-retention-model.c)" -eq 1
    awk -v old="$old" -v new="$new" '{ if ($0==old) $0=new; print }' src/emergency-retention-model.c > "$build/mutant.c"
    if cmp -s src/emergency-retention-model.c "$build/mutant.c"; then exit 1; fi
    gcc -std=c99 -O1 -g -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -Wstrict-prototypes \
        -DFWK_SYNTHETIC_TEST_ONLY -Isrc src/request-plan-model.c src/attempt-obligation-model.c "$build/mutant.c" tests/check-emergency-retention.c -o "$build/check"
    if "$build/check" > "$build/result" 2>&1; then
        printf 'MUTATION=%s SURVIVED\n' "$control"; exit 1
    else
        rc=$?
    fi
    test "$rc" -eq 134
    grep -i 'Assertion.*failed' "$build/result"
    printf 'MUTATION=%s COMPILED_AND_ASSERTION_REJECTED\n' "$control"
done
printf 'EMERGENCY_RETENTION_MUTATIONS=6/6\n'
