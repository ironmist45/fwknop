#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
ulimit -c 0
count=0
mutate() {
    local label=$1 old=$2 new=$3 expected=$4 rc
    awk -v old="$old" -v new="$new" '
        { p = index($0, old); if (p) { n++; print substr($0,1,p-1) new substr($0,p+length(old)); } else print }
        END { if (n != 1) exit 2 }
    ' src/plan-envelope-model.c > "$build/mutant.c"
    gcc -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -Werror \
        -Wconversion -Wshadow -Wstrict-prototypes -Iheaders -Isrc \
        "$build/mutant.c" tests/check-plan-envelope.c -o "$build/check"
    rc=0
    "$build/check" > "$build/result.log" 2>&1 || rc=$?
    if [[ $rc != 134 ]] || ! grep -Fq "$expected expected=" "$build/result.log" ||
        ! grep -Fq 'Assertion `actual == wanted' "$build/result.log"; then
        cat "$build/result.log"
        printf 'FAIL %s rc=%s\n' "$label" "$rc" >&2
        return 1
    fi
    grep -F "$expected expected=" "$build/result.log"
    printf 'PASS %s COMPILED_ASSERTION_REJECTED\n' "$label"
    count=$((count+1))
}
mutate duplicate-node 'if (id_equal(n->id.value, d->nodes[j].id.value))' 'if (id_equal(n->id.value, d->nodes[j].id.value) && false)' 'PE-02 duplicate-node'
mutate duplicate-goal 'if (id_equal(g->id.value, d->goals[j].id.value))' 'if (id_equal(g->id.value, d->goals[j].id.value) && false)' 'PE-03 duplicate-goal'
mutate node-scope 'if (!scope_known(d, n->scope))' 'if (!scope_known(d, n->scope) && false)' 'S09 foreign-unlinked-observation'
mutate cross-scope-link '|| !id_equal(n->scope.value, g->scope.value)' '|| (!id_equal(n->scope.value, g->scope.value) && false)' 'PE-04 cross-scope-link'
mutate node-cap 'd->node_count > d->limits.nodes' '(d->node_count > d->limits.nodes && false)' 'PE-07 node-cap'
mutate byte-cap 'if (total > d->limits.byte_limit)' 'if (total > d->limits.byte_limit && false)' 'PE-07 bytes-cap'
mutate multiply-overflow 'width > SIZE_MAX / count' 'width > SIZE_MAX / count && false' 'PE-07 multiplication-overflow'
mutate addition-overflow 'if (bytes > SIZE_MAX - *total)' 'if (bytes > SIZE_MAX - *total && false)' 'PE-07 addition-overflow'
mutate full-id 'memcmp(a.incarnation.bytes, b.incarnation.bytes,' 'memcmp(a.incarnation.bytes, a.incarnation.bytes,' 'PE-08 full-id-not-serial-only'
mutate required-link 'if (!linked)' 'if (!linked && false)' 'PE-11 unlinked-mutation'
mutate absent-operation 'else if (!operation_absent(&n->operation))' 'else if (!operation_absent(&n->operation) && false)' 'PE-12 hidden-operation'
mutate template-profile 'if (!id_equal(n->operation.profile.value, d->profile.value))' 'if (!id_equal(n->operation.profile.value, d->profile.value) && false)' 'S10 foreign-profile-serial'
mutate duplicate-link 'id_equal(l->goal.value, d->links[j].goal.value))' 'id_equal(l->goal.value, d->links[j].goal.value) && false)' 'S08 duplicate-link'
printf 'MUTATIONS=%s/13\n' "$count"
