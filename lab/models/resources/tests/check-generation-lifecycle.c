#include "generation-lifecycle.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    size_t calls, fail, allocs, frees, live;
    void *slots[64];
} tracker;
static void *allocate(void *ctx, size_t n)
{
    tracker *t = ctx;
    size_t i;
    void *p;
    assert(n);
    if (++t->calls == t->fail) return NULL;
    p = malloc(n);
    assert(p);
    for (i = 0; i < 64 && t->slots[i]; ++i) {}
    assert(i < 64);
    t->slots[i] = p;
    ++t->allocs;
    ++t->live;
    return p;
}
static void release(void *ctx, void *p)
{
    tracker *t = ctx;
    size_t i;
    assert(p);
    for (i = 0; i < 64 && t->slots[i] != p; ++i) {}
    assert(i < 64 && t->live);
    t->slots[i] = NULL;
    ++t->frees;
    --t->live;
    free(p);
}
static owned_copy_allocator allocator(tracker *t)
{
    return (owned_copy_allocator){t, allocate, release};
}
static const generation_registry_limits limits = {3, 3, 4096, UINT64_MAX, {8, 64, 4096}};
static bool eq(generation_registry_id a, generation_registry_id b)
{
    return a.incarnation == b.incarnation && a.serial == b.serial;
}
static bool zero(generation_registry_id id)
{
    return eq(id, (generation_registry_id){0});
}
typedef struct {
    generation_registry_gate_kind kind;
    generation_registry_id target, active;
    size_t calls;
    bool allow;
} gate_fixture;
static bool gate(void *ctx, generation_registry_gate_kind kind, generation_registry_id target, generation_registry_id active)
{
    gate_fixture *f = ctx;
    ++f->calls;
    return f->allow && f->kind == kind && eq(f->target, target) && eq(f->active, active);
}
static void grant(gate_fixture *f, generation_registry_gate_kind kind, generation_registry_id target, generation_registry_id active)
{
    f->kind = kind;
    f->target = target;
    f->active = active;
    f->allow = true;
}
static void state(generation_registry *r, generation_registry_id id, generation_registry_state expected, size_t n)
{
    generation_registry_state s = GENERATION_REGISTRY_ABSENT;
    size_t pins = SIZE_MAX;
    assert(generation_registry_inspect(r, id, &s, &pins) == GENERATION_REGISTRY_OK);
    assert(s == expected && pins == n);
}
static void active_is(generation_registry *r, generation_registry_id expected)
{
    generation_registry_id id = {0};
    assert(generation_registry_active(r, &id) == GENERATION_REGISTRY_OK && eq(id, expected));
}
static void stale(generation_registry *r, generation_registry_id id)
{
    generation_registry_state s = GENERATION_REGISTRY_ACTIVE;
    size_t n = SIZE_MAX;
    assert(generation_registry_inspect(r, id, &s, &n) == GENERATION_REGISTRY_STALE);
    assert(s == GENERATION_REGISTRY_ABSENT && n == 0);
}
static void publish(generation_registry *r, gate_fixture *f, generation_registry_id id, generation_registry_id old)
{
    grant(f, GENERATION_REGISTRY_GATE_VALIDATE, id, old);
    assert(generation_registry_validate(r, id) == GENERATION_REGISTRY_OK);
    grant(f, GENERATION_REGISTRY_GATE_PUBLISH, id, old);
    assert(generation_registry_publish(r, id, old) == GENERATION_REGISTRY_OK);
}
static void retire_reclaim(generation_registry *r, gate_fixture *f, generation_registry_id id)
{
    grant(f, GENERATION_REGISTRY_GATE_RETIRE, id, id);
    assert(generation_registry_retire(r, id) == GENERATION_REGISTRY_OK);
    grant(f, GENERATION_REGISTRY_GATE_RECLAIM, id, (generation_registry_id){0});
    assert(generation_registry_reclaim(r, id) == GENERATION_REGISTRY_OK);
}
static void report(const char *label, tracker *t)
{
    assert(!t->live && t->allocs == t->frees);
    printf("%s allocs=%zu frees=%zu PASS\n", label, t->allocs, t->frees);
}
static void open_failures(void)
{
    tracker t = {0};
    generation_registry *r = NULL;
    generation_registry_limits l = limits;
    size_t i;
    for (i = 1; i <= 3; ++i) {
        t.calls = 0;
        t.fail = i;
        assert(generation_registry_open(allocator(&t), l, 1, NULL, NULL, &r) == GENERATION_REGISTRY_NOMEM);
        assert(!r && t.calls == i && !t.live && t.allocs == t.frees);
    }
    t.fail = 0;
    t.calls = 0;
    l.max_generations = SIZE_MAX;
    assert(generation_registry_open(allocator(&t), l, 1, NULL, NULL, &r) == GENERATION_REGISTRY_OVERFLOW);
    l = limits;
    l.max_metadata_bytes = 1;
    assert(generation_registry_open(allocator(&t), l, 1, NULL, NULL, &r) == GENERATION_REGISTRY_LIMIT);
    l = limits;
    l.copy.max_total_bytes = SIZE_MAX;
    assert(generation_registry_open(allocator(&t), l, 1, NULL, NULL, &r) == GENERATION_REGISTRY_OVERFLOW);
    assert(!r && !t.calls);
    report("OPEN_FAILURES=3 BOUNDS=3", &t);
}
static void compare_view(generation_registry *r, generation_registry_pin pin, size_t index, owned_copy_entry prior,
    const unsigned char *name, size_t nn, const unsigned char *value, size_t nv)
{
    owned_copy_entry v;
    assert(generation_registry_read(r, pin, index, &v) == GENERATION_REGISTRY_OK);
    assert(v.name.data == prior.name.data && v.value.data == prior.value.data);
    assert(v.name.len == nn && v.value.len == nv);
    assert(!memcmp(v.name.data, name, nn) && !memcmp(v.value.data, value, nv));
}
static void life(void)
{
    tracker t = {0};
    gate_fixture f = {0};
    generation_registry *r = NULL;
    unsigned char n1[] = {'n'}, v1[] = {'a',0,'b'}, n2[] = {'m'}, v2[] = {'x'};
    owned_copy_entry src[] = {{{n1,1},{v1,3}},{{n2,1},{v2,1}}};
    generation_registry_id a = {0}, b = {0}, c = {0}, none = {0};
    generation_registry_pin p = {0}, q = {0}, fresh = {0}, copy, wrong;
    owned_copy_entry old1, old2, v;
    const unsigned char old[] = {'a',0,'b'}, newer[] = {'c',0,'b'};
    size_t i, live, calls, frees, gate_calls;
    assert(generation_registry_open(allocator(&t), limits, 7, gate, &f, &r) == GENERATION_REGISTRY_OK);
    active_is(r, none);
    assert(generation_registry_prepare(r, src, 2, &a) == GENERATION_REGISTRY_OK && a.serial == 1);
    state(r, a, GENERATION_REGISTRY_CANDIDATE, 0);
    assert(generation_registry_publish(r, a, none) == GENERATION_REGISTRY_STATE);
    assert(generation_registry_pin_active(r, a, &p) == GENERATION_REGISTRY_STATE && zero(p.id));
    assert(generation_registry_validate(r, a) == GENERATION_REGISTRY_DENIED);
    state(r, a, GENERATION_REGISTRY_CANDIDATE, 0);
    publish(r, &f, a, none);
    assert(generation_registry_pin_active(r, a, &p) == GENERATION_REGISTRY_OK && p.id.serial == 2);
    assert(generation_registry_pin_active(r, a, &q) == GENERATION_REGISTRY_OK && q.id.serial == 3);
    assert(generation_registry_read(r, p, 0, &old1) == GENERATION_REGISTRY_OK);
    assert(generation_registry_read(r, q, 1, &old2) == GENERATION_REGISTRY_OK);
    assert(old1.name.data != n1 && old1.value.data != v1 &&
        old2.name.data != n2 && old2.value.data != v2);
    v1[0] = 'c';
    live = t.live;
    for (i = 1; i <= 6; ++i) {
        t.calls = 0;
        t.fail = i;
        assert(generation_registry_prepare(r, src, 2, &b) == GENERATION_REGISTRY_NOMEM);
        assert(zero(b) && t.calls == i && t.live == live);
        active_is(r, a);
        state(r, a, GENERATION_REGISTRY_ACTIVE, 2);
        compare_view(r,p,0,old1,(const unsigned char *)"n",1,old,3);
        compare_view(r,q,1,old2,(const unsigned char *)"m",1,(const unsigned char *)"x",1);
    }
    t.fail = 0;
    assert(generation_registry_prepare(r, src, 2, &b) == GENERATION_REGISTRY_OK && b.serial == 4);
    memset(v1, 'z', sizeof v1); n1[0] = 'z'; n2[0] = 'z'; v2[0] = 'z';
    grant(&f, GENERATION_REGISTRY_GATE_VALIDATE, b, a);
    assert(generation_registry_validate(r, b) == GENERATION_REGISTRY_OK);
    state(r, b, GENERATION_REGISTRY_VALIDATED, 0);
    live = t.live; calls = t.calls; frees = t.frees;
    grant(&f, GENERATION_REGISTRY_GATE_PUBLISH, a, a); /* unrelated verdict */
    assert(generation_registry_publish(r, b, a) == GENERATION_REGISTRY_DENIED);
    grant(&f, GENERATION_REGISTRY_GATE_PUBLISH, b, none); /* wrong prior active */
    assert(generation_registry_publish(r, b, a) == GENERATION_REGISTRY_DENIED);
    gate_calls = f.calls;
    assert(generation_registry_publish(r, b, none) == GENERATION_REGISTRY_STALE && f.calls == gate_calls);
    state(r, a, GENERATION_REGISTRY_ACTIVE, 2); state(r, b, GENERATION_REGISTRY_VALIDATED, 0);
    active_is(r, a);
    compare_view(r,p,0,old1,(const unsigned char *)"n",1,old,3);
    compare_view(r,q,1,old2,(const unsigned char *)"m",1,(const unsigned char *)"x",1);
    grant(&f, GENERATION_REGISTRY_GATE_PUBLISH, b, a);
    assert(generation_registry_publish(r, b, a) == GENERATION_REGISTRY_OK);
    assert(t.live == live && t.calls == calls && t.frees == frees);
    state(r, a, GENERATION_REGISTRY_RETIRED_RETAINED, 2); state(r, b, GENERATION_REGISTRY_ACTIVE, 0);
    active_is(r,b);
    compare_view(r,p,0,old1,(const unsigned char *)"n",1,old,3);
    compare_view(r,q,1,old2,(const unsigned char *)"m",1,(const unsigned char *)"x",1);
    assert(generation_registry_pin_active(r, a, &fresh) == GENERATION_REGISTRY_STATE);
    assert(generation_registry_pin_active(r, b, &fresh) == GENERATION_REGISTRY_OK && fresh.id.serial == 5);
    assert(generation_registry_read(r,fresh,0,&v) == GENERATION_REGISTRY_OK && v.value.data != old1.value.data);
    assert(v.name.len == 1 && v.name.data[0] == 'n' && v.value.len == 3 && !memcmp(v.value.data,newer,3));
    assert(generation_registry_read(r,fresh,1,&v) == GENERATION_REGISTRY_OK && v.name.len == 1 && v.name.data[0] == 'm' && v.value.len == 1 && v.value.data[0] == 'x');
    wrong = fresh; wrong.generation = a;
    assert(generation_registry_read(r, wrong, 0, &v) == GENERATION_REGISTRY_STALE && !v.value.data && !v.name.data);
    assert(generation_registry_unpin(r, &wrong) == GENERATION_REGISTRY_STALE && eq(wrong.id, fresh.id));
    assert(generation_registry_read(r, fresh, 2, &v) == GENERATION_REGISTRY_INVALID && !v.value.data);
    grant(&f,GENERATION_REGISTRY_GATE_RECLAIM,a,b);
    gate_calls = f.calls;
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_BUSY && f.calls == gate_calls);
    assert(generation_registry_discard(r,a) == GENERATION_REGISTRY_STATE && generation_registry_discard(r,b) == GENERATION_REGISTRY_STATE);
    copy = p;
    assert(generation_registry_unpin(r,&p) == GENERATION_REGISTRY_OK && zero(p.id) && zero(p.generation));
    assert(generation_registry_unpin(r,&copy) == GENERATION_REGISTRY_STALE);
    assert(generation_registry_read(r,copy,0,&v) == GENERATION_REGISTRY_STALE);
    state(r,a,GENERATION_REGISTRY_RETIRED_RETAINED,1);
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_BUSY);
    compare_view(r,q,1,old2,(const unsigned char *)"m",1,(const unsigned char *)"x",1);
    assert(generation_registry_unpin(r,&q) == GENERATION_REGISTRY_OK);
    state(r,a,GENERATION_REGISTRY_RETIRED_RETAINED,0);
    f.allow = false;
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_DENIED && t.frees == frees);
    grant(&f,GENERATION_REGISTRY_GATE_RECLAIM,b,b);
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_DENIED && t.frees == frees);
    grant(&f,GENERATION_REGISTRY_GATE_RECLAIM,a,b);
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_OK && t.frees == frees + 6);
    stale(r,a);
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_STALE);
    assert(generation_registry_prepare(r,src,2,&c) == GENERATION_REGISTRY_OK && c.serial == 6);
    assert(generation_registry_discard(r,c) == GENERATION_REGISTRY_OK);
    stale(r,c);
    assert(generation_registry_close(&r) == GENERATION_REGISTRY_BUSY && r);
    assert(generation_registry_unpin(r,&fresh) == GENERATION_REGISTRY_OK);
    f.allow = false;
    assert(generation_registry_retire(r,b) == GENERATION_REGISTRY_DENIED);
    active_is(r,b);
    retire_reclaim(r,&f,b);
    assert(generation_registry_close(&r) == GENERATION_REGISTRY_OK && !r);
    report("LIFECYCLE=1 CANDIDATE_FAILURES=6", &t);
}
static void limits_and_identity(void)
{
    tracker t = {0}; gate_fixture f = {0}, other = {0};
    generation_registry_limits l = limits;
    generation_registry *r = NULL, *s = NULL;
    generation_registry_id a = {0}, b = {0}, c = {0}, d = {0}, none = {0};
    generation_registry_pin p = {0}, q = {0}, alias;
    owned_copy_entry v;
    size_t calls, frees;
    l.max_generations = 2; l.max_pins = 1; l.max_serial = 4;
    assert(generation_registry_open(allocator(&t),l,10,gate,&f,&r) == GENERATION_REGISTRY_OK);
    assert(generation_registry_open(allocator(&t),l,11,gate,&other,&s) == GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(r,NULL,0,&a) == GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(s,NULL,0,&d) == GENERATION_REGISTRY_OK);
    assert(a.serial == d.serial && a.incarnation != d.incarnation);
    publish(r,&f,a,none); publish(s,&other,d,none);
    assert(generation_registry_pin_active(r,a,&p) == GENERATION_REGISTRY_OK);
    assert(generation_registry_pin_active(s,d,&q) == GENERATION_REGISTRY_OK && p.id.serial == q.id.serial);
    alias = p;
    assert(generation_registry_read(s,alias,0,&v) == GENERATION_REGISTRY_STALE);
    assert(generation_registry_unpin(s,&alias) == GENERATION_REGISTRY_STALE);
    assert(generation_registry_pin_active(s,a,&(generation_registry_pin){0}) == GENERATION_REGISTRY_STALE);
    calls = t.calls; frees = t.frees;
    assert(generation_registry_pin_active(r,a,&(generation_registry_pin){0}) == GENERATION_REGISTRY_LIMIT);
    assert(t.calls == calls && t.frees == frees);
    assert(generation_registry_prepare(r,NULL,0,&b) == GENERATION_REGISTRY_OK && b.serial == 3);
    calls = t.calls;
    assert(generation_registry_prepare(r,NULL,0,&c) == GENERATION_REGISTRY_LIMIT && zero(c) && t.calls == calls);
    publish(r,&f,b,a);
    assert(generation_registry_prepare(r,NULL,0,&c) == GENERATION_REGISTRY_LIMIT && t.calls == calls);
    assert(generation_registry_unpin(r,&p) == GENERATION_REGISTRY_OK);
    grant(&f,GENERATION_REGISTRY_GATE_RECLAIM,a,b);
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_OK);
    assert(generation_registry_pin_active(r,b,&p) == GENERATION_REGISTRY_OK && p.id.serial == 4);
    assert(generation_registry_unpin(r,&alias) == GENERATION_REGISTRY_STALE);
    assert(generation_registry_unpin(r,&p) == GENERATION_REGISTRY_OK);
    calls = t.calls;
    assert(generation_registry_pin_active(r,b,&p) == GENERATION_REGISTRY_OVERFLOW && zero(p.id));
    assert(generation_registry_prepare(r,NULL,0,&c) == GENERATION_REGISTRY_OVERFLOW && zero(c));
    assert(t.calls == calls);
    state(r,b,GENERATION_REGISTRY_ACTIVE,0); state(s,d,GENERATION_REGISTRY_ACTIVE,1);
    assert(generation_registry_unpin(s,&q) == GENERATION_REGISTRY_OK);
    retire_reclaim(r,&f,b); retire_reclaim(s,&other,d);
    assert(generation_registry_close(&r) == GENERATION_REGISTRY_OK && generation_registry_close(&s) == GENERATION_REGISTRY_OK);
    report("LIMITS_AND_IDENTITY=1", &t);
}
static void absent_gate_and_discard(void)
{
    tracker t = {0}; generation_registry *r = NULL;
    generation_registry_id a = {0}, b = {0}, none = {0};
    gate_fixture f = {0};
    assert(generation_registry_open(allocator(&t),limits,22,NULL,NULL,&r) == GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(r,NULL,0,&a) == GENERATION_REGISTRY_OK);
    assert(generation_registry_validate(r,a) == GENERATION_REGISTRY_DENIED);
    assert(generation_registry_discard(r,a) == GENERATION_REGISTRY_OK);
    assert(generation_registry_close(&r) == GENERATION_REGISTRY_OK);
    assert(generation_registry_open(allocator(&t),limits,23,gate,&f,&r) == GENERATION_REGISTRY_OK);
    a = (generation_registry_id){0};
    assert(generation_registry_prepare(r,NULL,0,&a) == GENERATION_REGISTRY_OK);
    grant(&f,GENERATION_REGISTRY_GATE_VALIDATE,a,none);
    assert(generation_registry_validate(r,a) == GENERATION_REGISTRY_OK);
    assert(generation_registry_discard(r,a) == GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(r,NULL,0,&b) == GENERATION_REGISTRY_OK && b.serial != a.serial);
    stale(r,a);
    assert(generation_registry_discard(r,b) == GENERATION_REGISTRY_OK);
    assert(generation_registry_close(&r) == GENERATION_REGISTRY_OK);
    report("ABSENT_GATE_AND_DISCARD=1", &t);
}
int main(void)
{
    open_failures();
    life();
    limits_and_identity();
    absent_gate_and_discard();
    puts("STATUS=C5C1A_LIFECYCLE_MODEL_PASS");
    return 0;
}
