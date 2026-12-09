#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
cd -- "$(dirname -- "$0")"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
ulimit -c 0
flags=(-Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L -DFWK_SYNTHETIC_TEST_ONLY -Iheaders -Itests)
sources=(tests/constructor-model.c tests/pin-model.c tests/synthetic-proof.c tests/admission-model.c tests/lifecycle-model.c)
wrap=(-Wl,--wrap=malloc,--wrap=free)
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
run() {
    local cc=$1 std=$2
    shift 2
    printf '\nPROFILE=%s-%s %s\n' "$cc" "$std" "$*"
    "$cc" -std="$std" "${flags[@]}" "$@" "${sources[@]}" tests/check-ownership.c "${wrap[@]}" -o "$work/check"
    "$work/check" > "$work/result"
    cat "$work/result"
    for result in OWN-PAIR-AB=PASS OWN-PAIR-BA=PASS OWN-ROWS-ROLLBACK=PASS OWNERSHIP_SCOPED=PASS; do
        grep -Fxq "$result" "$work/result"
    done
}
for cc in gcc clang; do
    "$cc" --version | sed -n '1p'
    run "$cc" c99
    run "$cc" c11
    run "$cc" c11 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -no-pie
done
for mutation in missing_exact_binding missing_publish duplicate_instance missing_live_instance dirty_empty_instance late_draft_clear late_live_clear; do
    changed=("${sources[@]}")
    i=0
    case $mutation in
        missing_exact_binding) sed 's/r->instance!=o || //' "${sources[i]}" > "$work/mutant.c" ;;
        missing_publish) sed '/c->ledger->rows\[row\].instance=o;/d' "${sources[i]}" > "$work/mutant.c" ;;
        duplicate_instance) sed 's/ || l->rows\[j\].instance==r->instance//' "${sources[i]}" > "$work/mutant.c" ;;
        missing_live_instance) sed 's/!r->instance || !id_valid/!id_valid/' "${sources[i]}" > "$work/mutant.c" ;;
        dirty_empty_instance) sed 's/r->instance || r->credit.object_bytes/r->credit.object_bytes/' "${sources[i]}" > "$work/mutant.c" ;;
        late_draft_clear) sed '/release_row(l,row); --c->value.owned_outcomes;/d; /deallocate(t,2,o->required); deallocate(t,1,o);/a\    release_row(l,row); --c->value.owned_outcomes;' "${sources[i]}" > "$work/mutant.c" ;;
        late_live_clear) i=4; sed '/l->rows\[row\]=(outcome_owner_row){0}; --c->value.owned_outcomes;/d; /for(unsigned i=4;i>0;--i) if(parts\[i-1\])/a\    l->rows[row]=(outcome_owner_row){0}; --c->value.owned_outcomes;' "${sources[i]}" > "$work/mutant.c" ;;
    esac
    if cmp -s "${sources[i]}" "$work/mutant.c"; then echo "ERROR: unchanged mutation $mutation" >&2; exit 1; fi
    changed[i]="$work/mutant.c"
    gcc -std=c99 "${flags[@]}" "${changed[@]}" tests/check-ownership.c "${wrap[@]}" -o "$work/mutant"
    set +e
    "$work/mutant" > "$work/mutant.log" 2>&1
    rc=$?
    set -e
    test "$rc" -eq 134
    grep -qi 'assert' "$work/mutant.log"
    printf 'MUTATION=%s REJECTED rc=%s\n' "$mutation" "$rc"
    tail -n 1 "$work/mutant.log"
done
printf 'STATUS=C1F3C5R1_SCOPED_MODEL_PASS; FREEZE=BLOCKED\n'
