#include "attempt-obligation-model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { size_t calls, fail, allocs, frees; void *live[16]; size_t n; } track;
static size_t total_allocs, total_frees;
static void *allocate(void *ctx, size_t bytes)
{
    track *t = ctx; void *p;
    ++t->calls;
    if (t->calls == t->fail) return NULL;
    assert(bytes && t->n < 16);
    p = malloc(bytes); assert(p);
    t->live[t->n++] = p; ++t->allocs; ++total_allocs; return p;
}
static void release(void *ctx, void *p)
{
    track *t = ctx;
    assert(t->n && t->live[t->n-1] == p);
    t->live[--t->n] = NULL; ++t->frees; ++total_frees; free(p);
}
static owned_copy_allocator allocator(track *t) { return (owned_copy_allocator){t, allocate, release}; }
static bool getter(void *ctx, request_plan_field f, owned_copy_span *out)
{
    unsigned char *scratch = ctx;
    scratch[0] = (unsigned char)('a' + (int)f); scratch[1] = 0;
    *out = (owned_copy_span){scratch, 2}; return true;
}
static request_plan *new_plan(track *t)
{
    track req = {0}; unsigned char scratch[2] = {0};
    access_request_snapshot *r = NULL; request_plan *p = NULL;
    const owned_copy_limits lim = {3, 32, 4096};
    assert(access_request_snapshot_prepare(allocator(&req), lim, getter, scratch, &r) == OWNED_COPY_OK);
    assert(request_plan_prepare(allocator(t), lim, r, &p) == OWNED_COPY_OK);
    access_request_snapshot_dispose(&r); assert(!r && !req.n && req.allocs == req.frees);
    return p;
}
static bool eq(attempt_registry_id a, attempt_registry_id b) { return a.incarnation == b.incarnation && a.serial == b.serial; }
static bool refs_eq(attempt_registry_refs a, attempt_registry_refs b)
{
    return eq(a.plan,b.plan) && eq(a.attempt,b.attempt) && eq(a.intent,b.intent) && eq(a.obligation,b.obligation);
}
static void check(const attempt_registry *r, attempt_registry_refs refs, bool event, bool loss)
{
    attempt_registry_attempt a = {0}; attempt_registry_intent i = {0}; attempt_registry_obligation o = {0};
    assert(attempt_registry_read_attempt(r, refs.attempt, &a) == ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_read_intent(r, refs.intent, &i) == ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_read_obligation(r, refs.obligation, &o) == ATTEMPT_REGISTRY_OK);
    assert(refs_eq(a.refs,refs) && a.event_recorded == event && a.detail_lost == loss);
    assert(eq(i.id,refs.intent) && eq(i.plan,refs.plan) && eq(i.attempt,refs.attempt) && eq(i.obligation,refs.obligation));
    assert(eq(o.id,refs.obligation) && eq(o.plan,refs.plan) && eq(o.attempt,refs.attempt) && eq(o.intent,refs.intent));
    assert(o.unresolved && o.fence_required == event && o.escalation_required == loss);
}
static void reject(attempt_registry *r, attempt_registry_refs bad, attempt_registry_status status, track *t)
{
    attempt_registry_report report = {false,true,false,true}; size_t calls = t->calls, n = t->n;
    assert(attempt_registry_note_event(r,bad,&report) == status);
    assert(!report.event_recorded && report.representation_lost && !report.escalation_required && report.fence_required);
    assert(t->calls == calls && t->n == n);
}
static void pair(bool reverse)
{
    track tr = {0}, ta = {0}, tb = {0}, other = {0};
    request_plan *pa = new_plan(&ta), *pb = new_plan(&tb);
    attempt_registry *r = NULL, *r2 = NULL;
    attempt_registry_refs a = {0}, b = {0}, foreign = {0}, bad, lost, good;
    attempt_registry_report report = {0}; size_t n, calls; unsigned j;
    assert(attempt_registry_open(allocator(&tr), 1, UINT64_MAX, (attempt_registry_caps){2,2,2}, &r) == ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_open(allocator(&other), 2, UINT64_MAX, (attempt_registry_caps){1,1,1}, &r2) == ATTEMPT_REGISTRY_OK);
    calls = tr.calls;
    assert(attempt_registry_enroll(r,pa,&a) == ATTEMPT_REGISTRY_OK && attempt_registry_enroll(r,pb,&b) == ATTEMPT_REGISTRY_OK);
    assert(tr.calls == calls && !eq(a.plan,b.plan) && !eq(a.attempt,b.attempt));
    assert(attempt_registry_enroll(r2,pa,&foreign) == ATTEMPT_REGISTRY_OK);
    check(r,a,false,false); check(r,b,false,false); check(r2,foreign,false,false);
    /* Four independent mismatches in each direction; check neighbors after each. */
    for (j=0; j<8; ++j) {
        attempt_registry_refs x = j<4 ? a : b, y = j<4 ? b : a;
        bad=x;
        switch(j%4) { case 0: bad.plan=y.plan; break; case 1: bad.attempt=y.attempt; break; case 2: bad.intent=y.intent; break; default: bad.obligation=y.obligation; break; }
        reject(r,bad,ATTEMPT_REGISTRY_MISMATCH,&tr); check(r,a,false,false); check(r,b,false,false);
    }
    reject(r,foreign,ATTEMPT_REGISTRY_STALE,&tr); check(r,a,false,false); check(r,b,false,false); check(r2,foreign,false,false);
    bad=a; bad.intent.serial=0;
    reject(r,bad,ATTEMPT_REGISTRY_STALE,&tr); check(r,a,false,false); check(r,b,false,false);
    /* Destroy actual plan before failed representation; the other plan survives until after event. */
    lost=reverse ? b : a; good=reverse ? a : b;
    if (reverse) { request_plan_dispose(&pb); assert(!pb && !tb.n); }
    else { request_plan_dispose(&pa); assert(!pa && !ta.n); }
    check(r,lost,false,false); check(r,good,false,false);
    n=tr.n; tr.fail=tr.calls+1;
    assert(attempt_registry_note_event(r,lost,&report) == ATTEMPT_REGISTRY_NOMEM);
    assert(report.event_recorded && report.representation_lost && report.escalation_required && report.fence_required && tr.n==n);
    check(r,lost,true,true); check(r,good,false,false);
    reject(r,lost,ATTEMPT_REGISTRY_BUSY,&tr); check(r,lost,true,true); check(r,good,false,false);
    tr.fail=0;
    assert(attempt_registry_note_event(r,good,&report)==ATTEMPT_REGISTRY_OK);
    assert(report.event_recorded && !report.representation_lost && !report.escalation_required && report.fence_required);
    check(r,lost,true,true); check(r,good,true,false);
    request_plan_dispose(&pa); request_plan_dispose(&pb);
    assert(!pa && !pb && !ta.n && !tb.n && ta.allocs==ta.frees && tb.allocs==tb.frees);
    check(r,lost,true,true); check(r,good,true,false);
    reject(r,good,ATTEMPT_REGISTRY_BUSY,&tr); check(r,lost,true,true); check(r,good,true,false);
    calls=tr.calls; assert(attempt_registry_close(&r)==ATTEMPT_REGISTRY_BUSY && r && tr.calls==calls);
    check(r,lost,true,true); check(r,good,true,false);
    attempt_registry_destroy_test_world(&r); attempt_registry_destroy_test_world(&r2);
    assert(!r && !r2 && !tr.n && !other.n && tr.allocs==tr.frees && other.allocs==other.frees);
}
static void bounds(void)
{
    track t={0}, pt={0}; attempt_registry *r=NULL;
    request_plan *p=new_plan(&pt); attempt_registry_refs a={0}, b={0};
    const attempt_registry_caps caps[3]={{1,2,2},{2,1,2},{2,2,1}};
    size_t i, calls; attempt_registry_attempt aa={0}; attempt_registry_intent ii={0}; attempt_registry_obligation oo={0};
    t.fail=1;
    assert(attempt_registry_open(allocator(&t),1,8,caps[0],&r)==ATTEMPT_REGISTRY_NOMEM && !r && !t.n);
    t.fail=0; calls=t.calls;
    assert(attempt_registry_open(allocator(&t),0,8,caps[0],&r)==ATTEMPT_REGISTRY_INVALID && !r && t.calls==calls);
    assert(attempt_registry_open(allocator(&t),1,8,(attempt_registry_caps){0,1,1},&r)==ATTEMPT_REGISTRY_INVALID && !r && t.calls==calls);
    assert(attempt_registry_open(allocator(&t),1,8,(attempt_registry_caps){9,1,1},&r)==ATTEMPT_REGISTRY_INVALID && !r && t.calls==calls);
    assert(attempt_registry_open(allocator(&t),1,8,caps[0],&r)==ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_close(&r)==ATTEMPT_REGISTRY_OK && !r && !t.n);
    for(i=0;i<3;++i) {
        assert(attempt_registry_open(allocator(&t),(uint64_t)i+2,12,caps[i],&r)==ATTEMPT_REGISTRY_OK);
        assert(attempt_registry_enroll(r,p,&a)==ATTEMPT_REGISTRY_OK); b=a; calls=t.calls;
        assert(attempt_registry_enroll(r,p,&b)==ATTEMPT_REGISTRY_LIMIT && refs_eq(a,b) && t.calls==calls);
        check(r,a,false,false);
        assert(attempt_registry_read_attempt(r,(attempt_registry_id){a.attempt.incarnation,6},&aa)==ATTEMPT_REGISTRY_STALE);
        assert(attempt_registry_read_intent(r,(attempt_registry_id){a.intent.incarnation,7},&ii)==ATTEMPT_REGISTRY_STALE);
        assert(attempt_registry_read_obligation(r,(attempt_registry_id){a.obligation.incarnation,8},&oo)==ATTEMPT_REGISTRY_STALE);
        attempt_registry_destroy_test_world(&r);
    }
    assert(attempt_registry_open(allocator(&t),5,7,(attempt_registry_caps){2,2,2},&r)==ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_enroll(r,p,&a)==ATTEMPT_REGISTRY_OK); b=a; calls=t.calls;
    assert(attempt_registry_enroll(r,p,&b)==ATTEMPT_REGISTRY_OVERFLOW && refs_eq(a,b) && t.calls==calls);
    check(r,a,false,false); attempt_registry_destroy_test_world(&r);
    request_plan_dispose(&p); assert(!p && !pt.n && !t.n && t.allocs==t.frees);
}
int main(void)
{
    pair(false); pair(true); bounds();
    assert(total_allocs==total_frees);
    printf("PAIR_TRACES=2 BOUNDS_GROUPS=1 DETAIL_FAILPOINTS=2 OPEN_FAILPOINTS=1 CAPACITY_REJECTIONS=3 SERIAL_REJECTIONS=1\nALLOC_FREE=%zu/%zu\n",total_allocs,total_frees);
    return 0;
}
