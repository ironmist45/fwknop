#include "emergency-retention-model.h"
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
static void record_eq(emergency_retention_record rec,attempt_registry_refs refs,uint64_t label,bool loss)
{
    assert(refs_eq(rec.refs,refs) && rec.label==label && rec.detail_lost==loss && rec.escalation==loss);
}
static void summary(emergency_retention_world *w,size_t ordinary,size_t scopes,bool emergency,bool global,bool stopped)
{
    emergency_retention_summary s;
    assert(emergency_retention_snapshot(w,&s)==EMERGENCY_RETENTION_OK);
    assert(s.ordinary_used==ordinary && s.scopes_used==scopes && s.emergency_used==emergency && s.global_used==global && s.stopped==stopped);
}
static void scenario(bool scope_limit,bool global_available)
{
    track tr={0},pt={0},tw={0}; attempt_registry *r=NULL;
    request_plan *p=new_plan(&pt); emergency_retention_world *w=NULL;
    attempt_registry_refs refs[5],bad; attempt_registry_report report;
    emergency_retention_record rec; size_t j,calls,rcalls;
    const emergency_retention_caps cap=scope_limit ? (emergency_retention_caps){4,1,global_available} : (emergency_retention_caps){1,4,global_available};
    assert(attempt_registry_open(allocator(&tr),1,UINT64_MAX,(attempt_registry_caps){5,5,5},&r)==ATTEMPT_REGISTRY_OK);
    for (j=0;j<5;++j) assert(attempt_registry_enroll(r,p,&refs[j])==ATTEMPT_REGISTRY_OK);
    request_plan_dispose(&p); assert(!p && !pt.n);
    tw.fail=1;
    assert(emergency_retention_open(allocator(&tw),cap,&w)==EMERGENCY_RETENTION_NOMEM && !w && !tw.n);
    tw.fail=0;
    assert(emergency_retention_open(allocator(&tw),cap,&w)==EMERGENCY_RETENTION_OK);
    summary(w,0,0,false,false,false);
    assert(emergency_retention_local_check(w,1)==EMERGENCY_RETENTION_LOCAL_CLEAR);
    calls=tw.calls; tw.fail=calls+1;
    assert(emergency_retention_retain(w,r,refs[0],1)==EMERGENCY_RETENTION_UNVERIFIED);
    summary(w,0,0,false,false,false);
    for(j=0;j<4;++j) {
        tr.fail=tr.calls+1;
        assert(attempt_registry_note_event(r,refs[j],&report)==ATTEMPT_REGISTRY_NOMEM);
        assert(report.event_recorded && report.representation_lost && report.fence_required && report.escalation_required);
    }
    tr.fail=0;
    assert(attempt_registry_note_event(r,refs[4],&report)==ATTEMPT_REGISTRY_OK);
    assert(!report.representation_lost);
    rcalls=tr.calls;
    bad=refs[0]; bad.intent=refs[1].intent;
    assert(emergency_retention_retain(w,r,bad,1)==EMERGENCY_RETENTION_UNVERIFIED);
    bad=refs[0]; bad.attempt.incarnation=2;
    assert(emergency_retention_retain(w,r,bad,1)==EMERGENCY_RETENTION_UNVERIFIED);
    assert(emergency_retention_retain(w,r,refs[0],0)==EMERGENCY_RETENTION_INVALID);
    summary(w,0,0,false,false,false);
    assert(emergency_retention_retain(w,r,refs[0],1)==EMERGENCY_RETENTION_OK);
    summary(w,1,1,false,false,false);
    assert(emergency_retention_local_check(w,1)==EMERGENCY_RETENTION_LOCAL_BLOCKED);
    assert(emergency_retention_local_check(w,2)==EMERGENCY_RETENTION_LOCAL_CLEAR);
    assert(emergency_retention_retain(w,r,refs[0],2)==EMERGENCY_RETENTION_DUPLICATE);
    summary(w,1,1,false,false,false);
    if(scope_limit) {
        /* Same label does not consume another scope slot. */
        assert(emergency_retention_retain(w,r,refs[1],1)==EMERGENCY_RETENTION_OK);
        summary(w,2,1,false,false,false);
    } else {
        assert(emergency_retention_retain(w,r,refs[1],2)==EMERGENCY_RETENTION_OK);
        summary(w,1,2,true,false,true);
        assert(emergency_retention_read_emergency(w,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs[1],2,true);
        assert(emergency_retention_local_check(w,99)==EMERGENCY_RETENTION_ALL_BLOCKED);
    }
    assert(emergency_retention_retain(w,r,refs[2],3)==(global_available?EMERGENCY_RETENTION_COARSE:EMERGENCY_RETENTION_UNREPRESENTED));
    summary(w,scope_limit?2U:1U,scope_limit?1U:2U,!scope_limit,global_available,true);
    assert(emergency_retention_local_check(w,1)==EMERGENCY_RETENTION_ALL_BLOCKED && emergency_retention_local_check(w,99)==EMERGENCY_RETENTION_ALL_BLOCKED);
    if(global_available) {
        assert(emergency_retention_read_global(w,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs[2],3,true);
        assert(emergency_retention_retain(w,r,refs[2],4)==EMERGENCY_RETENTION_DUPLICATE);
    } else assert(emergency_retention_read_global(w,&rec)==EMERGENCY_RETENTION_INVALID);
    /* Already-existing independent debts may be reported even after stop;
     * neither reporting nor local check is an admission operation. */
    assert(emergency_retention_retain(w,r,refs[3],4)==EMERGENCY_RETENTION_UNREPRESENTED);
    assert(emergency_retention_retain(w,r,refs[4],5)==EMERGENCY_RETENTION_UNREPRESENTED);
    summary(w,scope_limit?2U:1U,scope_limit?1U:2U,!scope_limit,global_available,true);
    assert(emergency_retention_read_ordinary(w,0,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs[0],1,true);
    if(scope_limit) { assert(emergency_retention_read_ordinary(w,1,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs[1],1,true); }
    else { assert(emergency_retention_read_emergency(w,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs[1],2,true); }
    if(global_available) { assert(emergency_retention_read_global(w,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs[2],3,true); }
    for(j=0;j<5;++j) check(r,refs[j],true,j<4);
    assert(emergency_retention_close(&w)==EMERGENCY_RETENTION_BUSY && w);
    assert(tw.calls==calls && tr.calls==rcalls);
    emergency_retention_destroy_test_world(&w); attempt_registry_destroy_test_world(&r);
    assert(!w && !r && !tw.n && !tr.n && tw.allocs==tw.frees && tr.allocs==tr.frees && pt.allocs==pt.frees);
}
static void empty(void)
{
    track t={0}; emergency_retention_world *w=NULL; emergency_retention_summary s;
    assert(emergency_retention_open(allocator(&t),(emergency_retention_caps){5,1,true},&w)==EMERGENCY_RETENTION_INVALID && !w && !t.calls);
    assert(emergency_retention_open(allocator(&t),(emergency_retention_caps){0,0,false},&w)==EMERGENCY_RETENTION_OK);
    assert(emergency_retention_local_check(NULL,1)==EMERGENCY_RETENTION_CHECK_INVALID && emergency_retention_local_check(w,0)==EMERGENCY_RETENTION_CHECK_INVALID);
    assert(emergency_retention_snapshot(NULL,&s)==EMERGENCY_RETENTION_INVALID);
    assert(emergency_retention_close(&w)==EMERGENCY_RETENTION_OK && !w && !t.n);
}
static void zero_capacity(void)
{
    track t={0},pt={0},rt={0}; emergency_retention_world *w=NULL; attempt_registry *r=NULL;
    request_plan *p=new_plan(&pt); attempt_registry_refs refs; attempt_registry_report report; emergency_retention_record rec;
    assert(attempt_registry_open(allocator(&rt),1,UINT64_MAX,(attempt_registry_caps){1,1,1},&r)==ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_enroll(r,p,&refs)==ATTEMPT_REGISTRY_OK);
    request_plan_dispose(&p);
    assert(attempt_registry_note_event(r,refs,&report)==ATTEMPT_REGISTRY_OK);
    assert(emergency_retention_open(allocator(&t),(emergency_retention_caps){0,0,false},&w)==EMERGENCY_RETENTION_OK);
    assert(emergency_retention_retain(w,r,refs,1)==EMERGENCY_RETENTION_UNREPRESENTED);
    summary(w,0,0,false,false,true);
    assert(emergency_retention_local_check(w,1)==EMERGENCY_RETENTION_ALL_BLOCKED && emergency_retention_close(&w)==EMERGENCY_RETENTION_BUSY);
    emergency_retention_destroy_test_world(&w);
    assert(emergency_retention_open(allocator(&t),(emergency_retention_caps){0,1,true},&w)==EMERGENCY_RETENTION_OK);
    assert(emergency_retention_retain(w,r,refs,1)==EMERGENCY_RETENTION_OK);
    summary(w,0,1,true,false,true);
    assert(emergency_retention_read_emergency(w,&rec)==EMERGENCY_RETENTION_OK); record_eq(rec,refs,1,false);
    assert(emergency_retention_local_check(w,2)==EMERGENCY_RETENTION_ALL_BLOCKED);
    emergency_retention_destroy_test_world(&w); check(r,refs,true,false); attempt_registry_destroy_test_world(&r);
    assert(!w && !r && !t.n && !pt.n && !rt.n);
}
int main(void)
{
    scenario(true,true); scenario(true,false); scenario(false,true); scenario(false,false); empty(); zero_capacity();
    assert(total_allocs==total_frees);
    printf("BOUNDARY_TRACES=4 EMPTY_GROUPS=1 ZERO_CAPACITY_GROUPS=1 OPEN_FAILPOINTS=4 C2_DETAIL_FAILPOINTS=16\nALLOC_FREE=%zu/%zu\n",total_allocs,total_frees);
    return 0;
}
