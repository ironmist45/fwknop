#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
ulimit -c 0
for control in present qualification redaction epoch revision target active consume error fdzero pins; do
    source=src/resource-release-model.c
    lifecycle=src/generation-lifecycle.c
    case "$control" in
        present) old='!a->proof.present ||'; new='false ||' ;;
        qualification) old='!a->proof.qualified ||'; new='false ||' ;;
        redaction) old='!a->proof.redacted_context_complete'; new='false' ;;
        epoch) old='a->proof.epoch != a->expected.epoch ||'; new='false ||' ;;
        revision) old='a->proof.revision != a->expected.revision'; new='false' ;;
        target) old='!equal(a->proof.generation, target) ||'; new='false ||' ;;
        active) old='!equal(a->proof.active, active)'; new='false' ;;
        consume) old='*slot = -1;'; new='(void)slot;' ;;
        error) old='r.error_number = error;'; new='r.error_number = 0;' ;;
        fdzero) old='if (*slot == -1)'; new='if (*slot <= 0)' ;;
        pins) source=src/generation-lifecycle.c; old='if (!approved(r, GENERATION_REGISTRY_GATE_RECLAIM, id))'; new='if (!approved(r, GENERATION_REGISTRY_GATE_RECLAIM, id))' ;;
    esac
    if [[ $control == pins ]]; then
        # Only the reclaim pin check, not the discard check.
        python3 - "$source" "$build/mutant.c" <<'PY'
import sys
from pathlib import Path
s = Path(sys.argv[1]).read_text()
a = s.index('generation_registry_status generation_registry_reclaim(')
b = s.index('generation_registry_status generation_registry_active(', a)
part = s[a:b]
old = 'if (count_pins(r, id)) return GENERATION_REGISTRY_BUSY;'
assert part.count(old) == 1
Path(sys.argv[2]).write_text(s[:a] + part.replace(old, '(void)count_pins(r, id);') + s[b:])
PY
        lifecycle=$build/mutant.c
        source=src/resource-release-model.c
    else
        test "$(grep -Fc -- "$old" "$source")" -eq 1
        awk -v old="$old" -v new="$new" '{ p=index($0,old); if(p) $0=substr($0,1,p-1) new substr($0,p+length(old)); print }' "$source" > "$build/mutant.c"
        source=$build/mutant.c
    fi
    gcc -std=c99 -O1 -g -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -Wstrict-prototypes \
        -DFWK_SYNTHETIC_TEST_ONLY -Isrc src/owned-copy.c "$lifecycle" "$source" tests/check-resource-release.c -o "$build/check"
    if "$build/check" > "$build/result" 2>&1; then
        printf 'MUTATION=%s SURVIVED\n' "$control"; exit 1
    else
        rc=$?
    fi
    test "$rc" -eq 134
    grep -i 'Assertion.*failed' "$build/result"
    printf 'MUTATION=%s COMPILED_AND_ASSERTION_REJECTED\n' "$control"
done
printf 'RESOURCE_RELEASE_MUTATIONS=11/11\n'
