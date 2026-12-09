#include "constructor-model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define OK FWK_MEM_OK
#define INVALID FWK_MEM_INVALID
#define LIMIT FWK_MEM_LIMIT
#define OVERFLOW FWK_MEM_OVERFLOW
#define NOMEM FWK_MEM_NOMEM
#define BUSY FWK_MEM_BUSY
#define MISMATCH FWK_MEM_MISMATCH
#define CONTRADICTION FWK_MEM_CONTRADICTION

static fwk_id id(uint8_t tag,uint64_t serial)
{
    return (fwk_id){.incarnation={{tag}},.serial=serial};
}
static fwk_ev_outcome_key key(uint64_t serial)
{
    return (fwk_ev_outcome_key){.request={id(1,serial)},.generation={id(3,1)},.owner={{{4}}}};
}
static outcome_owner_context context(outcome_owner_ledger *l,uint64_t serial)
{
    return (outcome_owner_context){.value={.id={id(21,serial)},.runtime_epoch=l->runtime_epoch,
        .owner={.kind=FWK_PE_OWNER_K12,.instance=id(22,serial)},.request=key(serial),
        .pool=l->pool,.pool_kind=FWK_MEM_POOL_K12_OUTCOME,.state=FWK_MEM_CONTEXT_OPEN},.ledger=l};
}
static fwk_mem_outcome_layout expected_layout(fwk_mem_outcome_limits x)
{
    /* Only small counts call this independent direct-sum oracle. */
    assert(x.required_events<=2 && x.diagnostic_events<=2 && x.membership_entries<=2);
    fwk_mem_outcome_layout y={sizeof(outcome_owner_outcome),x.required_events*sizeof(fwk_mem_stored_fact),
        x.diagnostic_events*sizeof(fwk_mem_stored_fact),x.membership_entries*sizeof(fwk_mem_membership_entry),0};
    y.total_bytes=y.fixed_bytes+y.required_bytes+y.diagnostic_bytes+y.membership_bytes;
    return y;
}
static void layout_eq(fwk_mem_outcome_layout a,fwk_mem_outcome_layout b)
{
    assert(a.fixed_bytes==b.fixed_bytes && a.required_bytes==b.required_bytes &&
        a.diagnostic_bytes==b.diagnostic_bytes && a.membership_bytes==b.membership_bytes && a.total_bytes==b.total_bytes);
}
static void trace_eq(const outcome_owner_trace *t, unsigned mask,unsigned fail,bool dispose)
{
    unsigned parts[4]={1,0,0,0}, n=1;
    for (unsigned j=0;j<3;++j) if (mask&(1u<<j)) parts[n++]=j+2;
    unsigned live=fail?fail-1:n;
    if (dispose) {
        assert(t->calls==0 && t->allocs==0 && t->frees==n);
        for (unsigned i=0;i<n;++i) assert(t->freed[i]==parts[n-1-i]);
        return;
    }
    assert(t->calls==(fail?fail:n) && t->allocs==live && t->frees==(fail?live:0));
    for (unsigned i=0;i<live;++i) {
        assert(t->allocated[i]==parts[i]);
        const size_t sizes[4]={sizeof(outcome_owner_outcome),sizeof(fwk_mem_stored_fact),sizeof(fwk_mem_stored_fact),sizeof(fwk_mem_membership_entry)};
        assert(t->bytes[i]==sizes[parts[i]-1]);
        if (fail) assert(t->freed[i]==parts[live-1-i]);
    }
}
static void no_calls(const outcome_owner_trace *t)
{
    assert(!t->calls && !t->allocs && !t->frees);
}
static void check_empty(const outcome_owner_outcome *o,int prior)
{
    const fwk_mem_outcome_summary *s=&o->summary;
    assert(o->life==FWK_MEM_DRAFT && s->causal.valid && !s->causal.order_lost && !s->causal.last_sequence);
    assert(s->causal.primary.kind==(prior?FWK_EV_PRIMARY_PRIOR:FWK_EV_PRIMARY_NONE));
    assert(s->causal.primary.daemon_code==prior && !s->primary_fact_valid);
    assert(!s->ever_goal_unmet && !s->ever_preservation_violation && !s->ever_required_unresolved &&
        !s->ever_outstanding_obligation && !s->ever_relevant_anomaly && !s->required_evidence_lost &&
        !s->diagnostic_omitted && !s->fence_escalation_required);
    assert(!s->required_used && !s->diagnostic_used && !s->membership_used);
    assert(!s->required_dropped.value && !s->required_dropped.saturated && !s->diagnostic_dropped.value &&
        !s->diagnostic_dropped.saturated && !s->membership_miss_attempts.value && !s->membership_miss_attempts.saturated);
    assert(s->causal.key.request.value.serial==o->context->value.request.request.value.serial);
    assert((o->required!=NULL)==(o->limits.required_events!=0));
    assert((o->diagnostic!=NULL)==(o->limits.diagnostic_events!=0));
    assert((o->membership!=NULL)==(o->limits.membership_entries!=0));
    for (size_t i=0;i<o->limits.required_events;++i)
        assert(o->required[i].order==FWK_MEM_RECORD_ORDER_INVALID && !o->required[i].fact.event.sequence);
    for (size_t i=0;i<o->limits.diagnostic_events;++i)
        assert(o->diagnostic[i].order==FWK_MEM_RECORD_ORDER_INVALID && !o->diagnostic[i].fact.event.sequence);
    for (size_t i=0;i<o->limits.membership_entries;++i)
        assert(!o->membership[i].key.record.value.serial && !o->membership[i].backing.ticket.value.serial);
}
/* Snapshot one live object representation, NOT equality between structs. */
typedef struct {
    unsigned char core[sizeof(outcome_owner_outcome)],r[sizeof(fwk_mem_stored_fact)],d[sizeof(fwk_mem_stored_fact)],m[sizeof(fwk_mem_membership_entry)];
} neighbor_snapshot;
static void snap_neighbor(const outcome_owner_outcome *o,neighbor_snapshot *s)
{
    memcpy(s->core,o,sizeof *o); memcpy(s->r,o->required,sizeof s->r);
    memcpy(s->d,o->diagnostic,sizeof s->d); memcpy(s->m,o->membership,sizeof s->m);
}
static void check_neighbor(const outcome_owner_outcome *o,const neighbor_snapshot *s)
{
    assert(memcmp(s->core,o,sizeof *o)==0 && memcmp(s->r,o->required,sizeof s->r)==0 &&
        memcmp(s->d,o->diagnostic,sizeof s->d)==0 && memcmp(s->m,o->membership,sizeof s->m)==0);
}
static void constructor(unsigned mask,unsigned fail)
{
    outcome_owner_ledger l={.pool={id(20,1)},.runtime_epoch={{{23}}},.cap={65536,2},.serial=5};
    outcome_owner_context a=context(&l,1),b=context(&l,2);
    fwk_mem_outcome_limits norm={1,1,1,SIZE_MAX}, x={mask&1u?1u:0u,mask&2u?1u:0u,mask&4u?1u:0u,SIZE_MAX};
    outcome_owner_outcome *neighbor=NULL,*out=NULL;
    outcome_owner_trace t={0};
    assert(outcome_owner_prepare(&a,&a.value.request,7,&norm,&neighbor,&t)==OK);
    neighbor_snapshot n; snap_neighbor(neighbor,&n);
    const size_t base=expected_layout(norm).total_bytes;
    const size_t bytes=expected_layout(x).total_bytes;
    assert(l.held.object_bytes==base && l.held.slots==1 && l.serial==6);
    unsigned char row_before[sizeof(outcome_owner_row)]; memcpy(row_before,&l.rows[0],sizeof l.rows[0]);
    t=(outcome_owner_trace){.fail_at=fail};
    fwk_mem_status s=outcome_owner_prepare(&b,&b.value.request,7,&x,&out,&t);
    assert(s==(fail?NOMEM:OK)); trace_eq(&t,mask,fail,false);
    check_neighbor(neighbor,&n); assert(memcmp(row_before,&l.rows[0],sizeof l.rows[0])==0);
    assert(a.value.owned_outcomes==1 && l.serial==7);
    if (fail) {
        assert(!out && !b.value.owned_outcomes && !l.rows[1].ticket && !l.rows[1].credit.object_bytes && !l.rows[1].credit.slots);
        assert(l.held.object_bytes==base && l.held.slots==1);
        t=(outcome_owner_trace){0}; assert(outcome_owner_prepare(&b,&b.value.request,7,&x,&out,&t)==OK);
        assert(out->ticket==8 && l.serial==8); trace_eq(&t,mask,0,false);
    } else assert(out->ticket==7);
    assert(out && b.value.owned_outcomes==1 && l.held.object_bytes==base+bytes && l.held.slots==2);
    assert(l.rows[1].ticket==out->ticket && l.rows[1].credit.object_bytes==bytes && l.rows[1].credit.slots==1);
    assert(l.rows[1].context.value.serial==2);
    layout_eq(out->layout,expected_layout(x)); check_empty(out,7);
    assert(outcome_owner_dispose_draft(&out,&t)==OK); trace_eq(&t,mask,0,true);
    assert(!out && !b.value.owned_outcomes && !l.rows[1].ticket && l.held.object_bytes==base && l.held.slots==1);
    check_neighbor(neighbor,&n); assert(outcome_owner_dispose_draft(&neighbor,&t)==OK);
    assert(!neighbor && !a.value.owned_outcomes && !l.held.object_bytes && !l.held.slots && !l.rows[0].ticket);
}
enum reject_kind { OCCUPIED, NULL_OUT, BYTE_QUOTA, DRAINING, WRONG_REQUEST, WRONG_GENERATION, CORRUPT_HELD, SLOT_QUOTA, LEDGER_FULL, SERIAL_MAX, WRONG_RUNTIME, WRONG_POOL, WRONG_OWNER_EPOCH, LEDGER_SUM, OCCUPIED_LIVE };
static void rejected(enum reject_kind kind,fwk_mem_status expected)
{
    outcome_owner_ledger l={.pool={id(20,1)},.runtime_epoch={{{23}}},.cap={65536,4},.serial=5};
    outcome_owner_context a=context(&l,1),b=context(&l,2),c=context(&l,3);
    fwk_mem_outcome_limits x={1,1,1,SIZE_MAX};
    outcome_owner_outcome *neighbor=NULL,*extra=NULL,*out=NULL;
    outcome_owner_trace t={0}; assert(outcome_owner_prepare(&a,&a.value.request,7,&x,&neighbor,&t)==OK);
    fwk_ev_outcome_key k=b.value.request;
    size_t base=l.held.object_bytes;
    size_t original_cap=l.cap.object_bytes, original_slots=l.cap.slots;
    int prior=7;
    switch (kind) {
        case OCCUPIED: out=neighbor; break;
        case NULL_OUT: break;
        case BYTE_QUOTA: l.cap.object_bytes=base+expected_layout(x).total_bytes-1; break;
        case DRAINING: b.value.state=FWK_MEM_CONTEXT_DRAINING; break;
        case WRONG_REQUEST: ++k.request.value.serial; break;
        case WRONG_GENERATION: ++k.generation.value.serial; break;
        case CORRUPT_HELD: l.held.object_bytes=l.cap.object_bytes+1; break;
        case SLOT_QUOTA: l.cap.slots=l.held.slots; break;
        case LEDGER_FULL: assert(outcome_owner_prepare(&c,&c.value.request,0,&x,&extra,&t)==OK); break;
        case SERIAL_MAX: l.serial=UINT64_MAX; break;
        case WRONG_RUNTIME: ++b.value.runtime_epoch.value.bytes[0]; break;
        case WRONG_POOL: ++b.value.pool.value.serial; break;
        case WRONG_OWNER_EPOCH: ++k.owner.value.bytes[0]; break;
        case LEDGER_SUM: ++l.held.object_bytes; break;
        case OCCUPIED_LIVE: neighbor->life=FWK_MEM_LIVE; out=neighbor; break;
    }
    neighbor_snapshot n, extra_snapshot; snap_neighbor(neighbor,&n);
    if (extra) snap_neighbor(extra,&extra_snapshot);
    unsigned char lb[sizeof l],bb[sizeof b],ab[sizeof a],cb[sizeof c],kb[sizeof k];
    memcpy(lb,&l,sizeof l); memcpy(bb,&b,sizeof b); memcpy(ab,&a,sizeof a); memcpy(cb,&c,sizeof c); memcpy(kb,&k,sizeof k);
    outcome_owner_outcome *before=out;
    assert(outcome_owner_prepare(&b,&k,prior,&x,kind==NULL_OUT?NULL:&out,&t)==expected);
    no_calls(&t); assert(out==before);
    assert(memcmp(lb,&l,sizeof l)==0 && memcmp(bb,&b,sizeof b)==0 && memcmp(ab,&a,sizeof a)==0 && memcmp(cb,&c,sizeof c)==0 && memcmp(kb,&k,sizeof k)==0);
    check_neighbor(neighbor,&n);
    l.cap.object_bytes=original_cap; l.cap.slots=original_slots;
    if (kind==CORRUPT_HELD || kind==LEDGER_SUM) l.held.object_bytes=base;
    if (extra) { check_neighbor(extra,&extra_snapshot); assert(outcome_owner_dispose_draft(&extra,&t)==OK); }
    if (kind==OCCUPIED_LIVE) neighbor->life=FWK_MEM_DRAFT; /* test seam teardown only */
    assert(outcome_owner_dispose_draft(&neighbor,&t)==OK && !l.held.object_bytes && !l.held.slots);
}
static void measurement(unsigned n)
{
    fwk_mem_outcome_limits x={1,1,1,SIZE_MAX};
    fwk_mem_status expected=OK;
    const size_t sz=sizeof(fwk_mem_stored_fact);
    if (n==5) { x.required_events=SIZE_MAX/sz+1; expected=OVERFLOW; }
    if (n==6) { x.required_events=SIZE_MAX/sz; expected=OVERFLOW; }
    if (n==7) { x.required_events=(size_t)PTRDIFF_MAX/sz+1; expected=LIMIT; }
    if (n==8) x.byte_limit=expected_layout(x).total_bytes;
    if (n==9) { x.byte_limit=expected_layout(x).total_bytes-1; expected=LIMIT; }
    fwk_mem_outcome_layout out={1,2,3,4,5};
    assert(outcome_owner_measure(&x,&out)==expected);
    if (expected==OK) layout_eq(out,expected_layout(x));
    else layout_eq(out,(fwk_mem_outcome_layout){0});
    /* Also drive prepare: failure before reservation or allocator call. */
    outcome_owner_ledger l={.pool={id(20,1)},.runtime_epoch={{{23}}},.cap={65536,2},.serial=6};
    outcome_owner_context c=context(&l,2);
    outcome_owner_trace t={0}; outcome_owner_outcome *owner=NULL;
    unsigned char before[sizeof l]; memcpy(before,&l,sizeof l);
    assert(outcome_owner_prepare(&c,&c.value.request,0,&x,&owner,&t)==expected);
    if (expected==OK) {
        check_empty(owner,0); assert(owner->layout.total_bytes==x.byte_limit && l.held.object_bytes==x.byte_limit);
        assert(outcome_owner_dispose_draft(&owner,&t)==OK && l.serial==7);
    } else {
        no_calls(&t); assert(!owner && !c.value.owned_outcomes && memcmp(before,&l,sizeof l)==0);
    }
    assert(!l.held.object_bytes && !l.held.slots && !owner);
}
static const char *status_name(fwk_mem_status s)
{
    switch(s) {case OK:return "OK";case INVALID:return "INVALID";case LIMIT:return "LIMIT";case OVERFLOW:return "OVERFLOW";case NOMEM:return "NOMEM";case BUSY:return "BUSY";case MISMATCH:return "MISMATCH";case CONTRADICTION:return "CONTRADICTION";default:return "UNEXPECTED";}
}
static void original_cases(void)
{
    const fwk_mem_status mo[11]={OK,INVALID,INVALID,NOMEM,OVERFLOW,OVERFLOW,LIMIT,OK,LIMIT,OK,LIMIT};
    const fwk_mem_status f2[11]={OK,BUSY,MISMATCH,INVALID,NOMEM,OK,CONTRADICTION,LIMIT,LIMIT,OVERFLOW,NOMEM};
    for (unsigned n=1;n<=11;++n) {
        switch(n) {
        case 1: constructor(7,0); break;
        case 2: rejected(OCCUPIED_LIVE,mo[n-1]); break;
        case 3: rejected(NULL_OUT,mo[n-1]); break;
        case 4: for(unsigned j=1;j<=4;++j) constructor(7,j); break;
        case 5: case 6: case 7: case 8: case 9: measurement(n); break;
        case 10: constructor(5,0); break;
        case 11: rejected(BYTE_QUOTA,mo[n-1]); break;
        }
        printf("MO-%02u\t%s\tPASS\n",n,status_name(mo[n-1]));
    }
    for (unsigned n=1;n<=11;++n) {
        switch(n) {
        case 1: constructor(7,0); break;
        case 2: rejected(DRAINING,f2[n-1]); break;
        case 3: rejected(WRONG_REQUEST,f2[n-1]); rejected(WRONG_GENERATION,f2[n-1]); break;
        case 4: rejected(OCCUPIED,f2[n-1]); break;
        case 5: for(unsigned j=1;j<=4;++j) constructor(7,j); break;
        case 6: constructor(1,0); break;
        case 7: rejected(CORRUPT_HELD,f2[n-1]); break;
        case 8: rejected(SLOT_QUOTA,f2[n-1]); break;
        case 9: rejected(LEDGER_FULL,f2[n-1]); break;
        case 10: rejected(SERIAL_MAX,f2[n-1]); break;
        case 11: constructor(7,1); break;
        }
        printf("F2-%02u\t%s\tPASS\n",n,status_name(f2[n-1]));
    }
}
int main(void)
{
    original_cases();
    unsigned cases=0;
    for(unsigned mask=0;mask<8;++mask) {
        unsigned wanted=1;
        for(unsigned j=0;j<3;++j) if(mask&(1u<<j)) ++wanted;
        for(unsigned fail=0;fail<=wanted;++fail) {constructor(mask,fail);++cases;}
    }
    assert(cases==28);
    rejected(WRONG_RUNTIME,MISMATCH); rejected(WRONG_POOL,MISMATCH);
    rejected(WRONG_OWNER_EPOCH,MISMATCH); rejected(LEDGER_SUM,CONTRADICTION);
    printf("MODEL_SIZEOF=core:%zu fact:%zu membership:%zu\n",sizeof(outcome_owner_outcome),sizeof(fwk_mem_stored_fact),sizeof(fwk_mem_membership_entry));
    puts("SOURCE_IDS=22/22 PASS\nALLOCATION_MASK_ORDINAL_CASES=28/28 PASS\nEXTRA_REJECTION_CASES=4/4 PASS");
    return 0;
}
