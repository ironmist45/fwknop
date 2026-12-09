#include "admission-model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define OK FWK_MEM_OK
#define LIMIT FWK_MEM_LIMIT
#define INVALID FWK_MEM_INVALID
#define CONTRA FWK_MEM_CONTRADICTION
#define MISMATCH FWK_MEM_MISMATCH
#define LOST FWK_MEM_ORDER_LOST
#define STORED FWK_MEM_ADMITTED_STORED
#define OMITTED FWK_MEM_ADMITTED_DETAIL_OMITTED
#define NOADM FWK_MEM_ORDER_LOST_NO_ADMISSION
#define NOTADM FWK_MEM_NOT_ADMITTED
#define USTORED FWK_MEM_UNORDERED_STORED
#define DUP FWK_MEM_UNORDERED_DUPLICATE
#define ULOSS FWK_MEM_UNORDERED_LOSS
#define NONE FWK_EV_PRIMARY_NONE
#define EVENT FWK_EV_PRIMARY_EVENT
#define PRIOR FWK_EV_PRIMARY_PRIOR
#define UNAVAILABLE FWK_EV_PRIMARY_ORDER_UNAVAILABLE

enum fact_type { NEUTRAL, REPORT, PRESERVATION, GOAL, UNCERTAIN, OBLIGATION, OPTIONAL };
enum { G=1, P=2, U=4, O=8, A=16 };
/* Immutable fixture payloads authored separately from model encoder. */
static const unsigned char payloads[][8]={
    {1,0,1,1,0,0,0,0}, /* neutral */
    {4,0,1,5,0,0,0,2}, /* report anomaly */
    {2,0,1,8,0,1,0,0}, /* preservation violation */
    {2,0,1,7,1,0,0,0}, /* goal unmet */
    {3,0,1,6,0,0,1,0}, /* uncertainty */
    {3,0,1,9,0,0,0,1}, /* outstanding obligation */
    {1,0,2,1,0,0,0,0} /* optional */
};
static fwk_id id(uint8_t tag,uint64_t serial) { return (fwk_id){.incarnation={{tag}},.serial=serial}; }
static fwk_ev_outcome_key key(uint64_t serial) { return (fwk_ev_outcome_key){.request={id(1,serial)},.generation={id(3,1)},.owner={{{4}}}}; }
static outcome_owner_context context(outcome_owner_ledger *l,uint64_t n)
{
    return (outcome_owner_context){.value={.id={id(21,n)},.runtime_epoch=l->runtime_epoch,
        .owner={.kind=FWK_PE_OWNER_K12,.instance=id(22,n)},.request=key(n),.pool=l->pool,
        .pool_kind=FWK_MEM_POOL_K12_OUTCOME,.state=FWK_MEM_CONTEXT_OPEN},.ledger=l};
}
static synthetic_proof_binding binding(unsigned n,enum fact_type t)
{
    const bool observation=t==PRESERVATION || t==GOAL;
    return (synthetic_proof_binding){.key={.owner_namespace={id(40,observation?2:1)},.record={id(9,n)}},
        .owner_kind=observation?SYNTHETIC_PROOF_K07:SYNTHETIC_PROOF_K05,.owner_instance=id(41,observation?2:1),
        .role=observation?SYNTHETIC_PROOF_OBSERVATION:SYNTHETIC_PROOF_EXECUTION,
        .purpose=t==PRESERVATION?SYNTHETIC_PROOF_PRESERVATION:t==GOAL?SYNTHETIC_PROOF_PREDICATE:SYNTHETIC_PROOF_WAIT,
        .subject={.kind=SYNTHETIC_PROOF_ATTEMPT,.runtime={{23}},.outcome=key(1),.plan={id(2,1)},.scope={id(5,1)},
            .node={id(6,1)},.attempt={id(7,1)},.operation={id(8,1)}},.revision=1};
}
static admission_submission submit(unsigned n,enum fact_type t,uint64_t seq)
{
    admission_submission a={.binding=binding(n,t),.fact={.event={.key=key(1),.sequence=seq,.record={id(9,n)}},
        .scope={id(5,1)},.detail=t==OPTIONAL?FWK_MEM_DETAIL_DIAGNOSTIC_ONLY:FWK_MEM_DETAIL_REQUIRED}};
    switch (t) {
    case NEUTRAL: case OPTIONAL: a.fact.event.kind=FWK_EV_EVENT_NEUTRAL; a.fact.cause=FWK_MEM_CAUSE_NONE; break;
    case REPORT: a.fact.event.kind=FWK_EV_EVENT_ANOMALY; a.fact.cause=FWK_MEM_CAUSE_REPORT; a.fact.relevant_anomaly=true; break;
    case PRESERVATION: a.fact.event.kind=FWK_EV_EVENT_FAILURE; a.fact.cause=FWK_MEM_CAUSE_PRESERVATION; a.fact.known_preservation_violation=true; break;
    case GOAL: a.fact.event.kind=FWK_EV_EVENT_FAILURE; a.fact.cause=FWK_MEM_CAUSE_GOAL; a.fact.known_goal_unmet=true; break;
    case UNCERTAIN: a.fact.event.kind=FWK_EV_EVENT_UNCERTAINTY; a.fact.cause=FWK_MEM_CAUSE_EFFECT; a.fact.required_unresolved=true; break;
    case OBLIGATION: a.fact.event.kind=FWK_EV_EVENT_UNCERTAINTY; a.fact.cause=FWK_MEM_CAUSE_OBLIGATION; a.fact.outstanding_obligation=true; break;
    }
    return a;
}
typedef struct {
    outcome_owner_ledger ledger;
    outcome_owner_context c,neighbor_context;
    outcome_owner_outcome *out,*neighbor;
    outcome_owner_trace trace;
    backing_pin_registry pins;
    synthetic_proof_registry proofs;
    admission_environment env;
    unsigned char ledger_snapshot[sizeof(outcome_owner_ledger)],neighbor_snapshot[sizeof(outcome_owner_outcome)];
} fixture;
static void setup(fixture *f,size_t r,size_t d,size_t m,int prior,enum fact_type first,enum fact_type second)
{
    *f=(fixture){0};
    f->ledger=(outcome_owner_ledger){.pool={id(20,1)},.runtime_epoch={{{23}}},.cap={65536,2}};
    f->c=context(&f->ledger,1); f->neighbor_context=context(&f->ledger,2);
    fwk_mem_outcome_limits n={.byte_limit=65536},l={r,d,m,65536};
    assert(outcome_owner_prepare(&f->neighbor_context,&f->neighbor_context.value.request,7,&n,&f->neighbor,&f->trace)==OK);
    assert(outcome_owner_prepare(&f->c,&f->c.value.request,prior,&l,&f->out,&f->trace)==OK);
    /* Explicit fixture seam, not production activation. */
    f->out->life=FWK_MEM_LIVE;
    f->pins.pool=(fwk_mem_pool_id){id(33,1)};
    f->proofs.owners_used=2; f->proofs.rows_used=2;
    f->proofs.owners[0]=(synthetic_proof_owner){.ns={id(40,1)},.kind=SYNTHETIC_PROOF_K05,.instance=id(41,1),.runtime={{23}},.current_revision=1};
    f->proofs.owners[1]=(synthetic_proof_owner){.ns={id(40,2)},.kind=SYNTHETIC_PROOF_K07,.instance=id(41,2),.runtime={{23}},.current_revision=1};
    f->env.proofs=&f->proofs; f->env.pins=&f->pins;
    const enum fact_type types[2]={first,second};
    for (unsigned i=0;i<2;++i) {
        f->proofs.rows[i].binding=binding(i+1,types[i]);
        f->proofs.rows[i].binding.content.length=8;
        memcpy(f->proofs.rows[i].binding.content.bytes,payloads[types[i]],8);
        assert(backing_pin_publish(&f->pins,(fwk_mem_handle){0},payloads[types[i]],8,false,&f->env.backing[i])==OK);
    }
    assert(synthetic_proof_registry_validate(&f->proofs)==SYNTHETIC_PROOF_OK);
    memcpy(f->ledger_snapshot,&f->ledger,sizeof f->ledger);
    memcpy(f->neighbor_snapshot,f->neighbor,sizeof *f->neighbor);
}
static void preserve(const fixture *f)
{
    assert(!memcmp(f->ledger_snapshot,&f->ledger,sizeof f->ledger));
    assert(!memcmp(f->neighbor_snapshot,f->neighbor,sizeof *f->neighbor));
    assert(f->pins.allocations==2 && !f->pins.frees);
    assert(f->c.value.owned_outcomes==1 && f->neighbor_context.value.owned_outcomes==1);
}
static void teardown(fixture *f)
{
    preserve(f);
    for (size_t i=0;i<f->out->summary.membership_used;++i) assert(backing_pin_release(&f->pins,&f->out->membership[i].backing)==OK);
    /* Test-only teardown; never a legitimate LIVE->DRAFT product transition. */
    f->out->life=FWK_MEM_DRAFT;
    assert(outcome_owner_dispose_draft(&f->out,&f->trace)==OK);
    assert(outcome_owner_dispose_draft(&f->neighbor,&f->trace)==OK);
    assert(!f->ledger.held.slots && !f->ledger.held.object_bytes);
    for (size_t i=0;i<2;++i) {
        fwk_mem_handle h=f->env.backing[i];
        if (!f->pins.objects[i].retired) assert(backing_pin_retire(&f->pins,h)==OK);
        assert(backing_pin_reclaim(&f->pins,h,true)==OK);
    }
    assert(f->pins.allocations==f->pins.frees);
}
/* Independent literal expected post-state, not computed from model helpers. */
typedef struct {
    uint64_t cursor;
    fwk_ev_primary_kind primary;
    int code;
    unsigned primary_record,flags;
    bool loss,omitted;
    size_t r,d,m;
    uint64_t dropped,diag_dropped,miss;
} expected;
static void post(const fixture *f,expected x)
{
    const fwk_mem_outcome_summary *s=&f->out->summary;
    assert(s->causal.last_sequence==x.cursor && s->causal.primary.kind==x.primary && s->causal.primary.daemon_code==x.code);
    assert(s->primary_fact_valid==(x.primary==EVENT));
    assert(s->causal.primary.event.record.value.serial==x.primary_record);
    if (x.primary==EVENT) {
        assert(s->primary_fact.event.record.value.serial==x.primary_record);
        assert(s->primary_fact.event.sequence==s->causal.primary.event.sequence);
        assert(s->primary_fact.event.kind==s->causal.primary.event.kind);
        assert(s->primary_fact.event.sequence>0 && s->primary_fact.event.sequence<=x.cursor);
    }
    unsigned flags=(s->ever_goal_unmet?G:0)|(s->ever_preservation_violation?P:0)|(s->ever_required_unresolved?U:0)|
        (s->ever_outstanding_obligation?O:0)|(s->ever_relevant_anomaly?A:0);
    assert(flags==x.flags);
    assert(s->required_evidence_lost==x.loss && s->causal.order_lost==x.loss && s->fence_escalation_required==x.loss);
    assert(s->diagnostic_omitted==x.omitted && s->required_used==x.r && s->diagnostic_used==x.d && s->membership_used==x.m);
    assert(s->required_dropped.value==x.dropped && s->diagnostic_dropped.value==x.diag_dropped && s->membership_miss_attempts.value==x.miss);
    assert(!s->required_dropped.saturated && !s->diagnostic_dropped.saturated && !s->membership_miss_attempts.saturated);
    size_t pins=0;
    for (size_t i=0;i<BACKING_PIN_OBJECTS;++i) pins+=f->pins.objects[i].pins;
    assert(pins==x.m);
    for (size_t i=0;i<x.m;++i) {
        fwk_mem_view v;
        const fwk_mem_membership_entry *entry=&f->out->membership[i];
        assert(backing_pin_view(&f->pins,entry->backing,(fwk_mem_slice){0,8},&v)==OK);
        const unsigned n=(unsigned)entry->key.record.value.serial;
        assert(n>=1 && n<=2 && v.length==8);
        assert(!memcmp(v.data,f->proofs.rows[n-1].binding.content.bytes,8));
        assert(entry->key.owner_namespace.value.serial==f->proofs.rows[n-1].binding.key.owner_namespace.value.serial);
    }
    preserve(f);
}
/* Receipt action bits: cursor=1 membership=2 detail=4 fold=8. */
static unsigned allocation_calls, free_calls;
/* GNU ld --wrap: actual malloc/free calls from linked test objects are counted. */
void *__real_malloc(size_t);
void __real_free(void *);
void *__wrap_malloc(size_t n) { ++allocation_calls; return __real_malloc(n); }
void __wrap_free(void *p) { ++free_calls; __real_free(p); }
static void step(fixture *f,admission_submission in,bool unordered,fwk_mem_status want,
                 fwk_mem_admission_disposition disp,unsigned actions,expected x)
{
    fwk_mem_admission_receipt r={.disposition=STORED,.cursor_advanced=true,.membership_inserted=true};
    unsigned char input[sizeof in],proofs[sizeof f->proofs];
    const fwk_mem_outcome_summary *summary=&f->out->summary;
    const size_t nr=summary->required_used,nd=summary->diagnostic_used,nm=summary->membership_used;
    unsigned char required[2*sizeof(fwk_mem_stored_fact)],diagnostic[2*sizeof(fwk_mem_stored_fact)],membership[2*sizeof(fwk_mem_membership_entry)];
    unsigned char primary[sizeof summary->causal.primary],primary_fact[sizeof summary->primary_fact];
    const bool preserve_primary=summary->causal.primary.kind!=NONE;
    assert(nr<=2 && nd<=2 && nm<=2);
    if(nr) memcpy(required,f->out->required,nr*sizeof(fwk_mem_stored_fact));
    if(nd) memcpy(diagnostic,f->out->diagnostic,nd*sizeof(fwk_mem_stored_fact));
    if(nm) memcpy(membership,f->out->membership,nm*sizeof(fwk_mem_membership_entry));
    memcpy(primary,&summary->causal.primary,sizeof primary);
    memcpy(primary_fact,&summary->primary_fact,sizeof primary_fact);
    memcpy(input,&in,sizeof in); memcpy(proofs,&f->proofs,sizeof f->proofs);
    unsigned ac=allocation_calls,fc=free_calls;
    assert(admission_admit(f->out,&f->env,&in,unordered,&r)==want);
    assert(allocation_calls==ac && free_calls==fc);
    if(nr) assert(!memcmp(required,f->out->required,nr*sizeof(fwk_mem_stored_fact)));
    if(nd) assert(!memcmp(diagnostic,f->out->diagnostic,nd*sizeof(fwk_mem_stored_fact)));
    if(nm) assert(!memcmp(membership,f->out->membership,nm*sizeof(fwk_mem_membership_entry)));
    if(preserve_primary) {
        assert(!memcmp(primary,&summary->causal.primary,sizeof primary));
        assert(!memcmp(primary_fact,&summary->primary_fact,sizeof primary_fact));
    }
    assert(!memcmp(input,&in,sizeof in) && !memcmp(proofs,&f->proofs,sizeof f->proofs));
    assert(r.disposition==disp && r.cursor_advanced==!!(actions&1) && r.membership_inserted==!!(actions&2) &&
        r.detail_appended==!!(actions&4) && r.facts_folded==!!(actions&8));
    assert(r.trusted_cursor==x.cursor && r.required_evidence_lost==x.loss && r.order_lost==x.loss && r.escalation_required==x.loss);
    post(f,x);
}
static expected first_report(void) { return (expected){.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A,.r=1,.m=1}; }
static expected gap_state(void) { return (expected){.primary=UNAVAILABLE,.code=1,.loss=true}; }
static void gap(fixture *f) { step(f,submit(1,REPORT,2),false,CONTRA,NOADM,0,gap_state()); }
static expected loss_both(void) { return (expected){.cursor=2,.primary=EVENT,.code=1,.primary_record=1,.flags=A|P,.loss=true,.r=1,.m=2,.dropped=1}; }
static void full_detail(fixture *f)
{
    step(f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
    step(f,submit(2,PRESERVATION,2),false,LIMIT,OMITTED,11,loss_both());
    assert(f->out->required[0].fact.event.record.value.serial==1);
    assert(f->out->membership[1].key.record.value.serial==2);
}
static void focus_trace(const fixture *f,const char *phase)
{
    const fwk_mem_outcome_summary *s=&f->out->summary;
    printf("FOCUS\t%s\t%llu\t%llu\t%zu\t%zu\t%llu\t%zu\t%llu\t%llu\t%u\t%u\n",
        phase,(unsigned long long)s->causal.last_sequence,(unsigned long long)s->causal.primary.event.sequence,
        s->required_used,s->membership_used,(unsigned long long)s->required_dropped.value,
        f->pins.objects[0].pins+f->pins.objects[1].pins,(unsigned long long)f->pins.ticket_serial,
        (unsigned long long)s->membership_miss_attempts.value,(unsigned)s->required_evidence_lost,(unsigned)f->pins.objects[1].retired);
}
static void duplicate(fixture *f)
{
    step(f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
    focus_trace(f,"A_STORED");
    step(f,submit(2,PRESERVATION,2),false,LIMIT,OMITTED,11,loss_both());
    focus_trace(f,"B_DETAIL_OMITTED");
    unsigned char core[sizeof *f->out],members[2*sizeof(fwk_mem_membership_entry)],registry[sizeof f->pins];
    assert(f->pins.ticket_serial==2);
    unsigned char detail[sizeof *f->out->required]; memcpy(detail,f->out->required,sizeof detail);
    memcpy(core,f->out,sizeof core); memcpy(members,f->out->membership,sizeof members); memcpy(registry,&f->pins,sizeof registry);
    /* Retire backing record B while its membership pin remains live. */
    assert(backing_pin_retire(&f->pins,f->env.backing[1])==OK);
    assert(backing_pin_reclaim(&f->pins,f->env.backing[1],true)==FWK_MEM_BUSY);
    memcpy(registry,&f->pins,sizeof registry);
    focus_trace(f,"B_RETIRED_RECLAIM_BUSY");
    for (unsigned i=0;i<3;++i) {
        step(f,submit(2,PRESERVATION,0),true,OK,DUP,0,loss_both());
        assert(!memcmp(core,f->out,sizeof core) && !memcmp(members,f->out->membership,sizeof members) && !memcmp(registry,&f->pins,sizeof registry) && !memcmp(detail,f->out->required,sizeof detail));
        focus_trace(f,"B_UNORDERED_DUPLICATE");
    }
    printf("DUPLICATE_AFTER_DETAIL_LOSS=3/3 PASS; backing_retired_live_pin; cursor=2 dropped=1 pins=2 serial=2\n");
}
static void run_mo(unsigned n)
{
    fixture f;
    const char *label="OK";
    switch(n) {
    case 28: setup(&f,1,0,1,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report()); break;
    case 29: setup(&f,0,0,1,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,LIMIT,OMITTED,11,(expected){.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A,.loss=true,.m=1,.dropped=1}); label="LIMIT"; break;
    case 30: setup(&f,1,0,2,0,REPORT,PRESERVATION); full_detail(&f); label="LIMIT"; break;
    case 31: setup(&f,0,0,1,0,NEUTRAL,PRESERVATION); step(&f,submit(1,NEUTRAL,1),false,LIMIT,OMITTED,11,(expected){.cursor=1,.primary=UNAVAILABLE,.code=1,.loss=true,.m=1,.dropped=1}); label="LIMIT"; break;
    case 32: setup(&f,0,0,1,7,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,LIMIT,OMITTED,11,(expected){.cursor=1,.primary=PRIOR,.code=7,.flags=A,.loss=true,.m=1,.dropped=1}); label="LIMIT"; break;
    case 33: case 43:
        setup(&f,0,0,0,0,NEUTRAL,PRESERVATION); step(&f,submit(1,OPTIONAL,1),false,LIMIT,OMITTED,9,(expected){.cursor=1,.primary=NONE,.omitted=true,.diag_dropped=1});
        if(n==43) {assert(admission_all_current_verified(&f.out->summary)==FWK_COMPLETE_CLEAN); label="COMPLETE_CLEAN eligible";} else label="LIMIT"; break;
    case 34: {
        setup(&f,1,1,1,0,REPORT,PRESERVATION); admission_submission a=submit(1,REPORT,1); a.fact.detail=FWK_MEM_DETAIL_DIAGNOSTIC_ONLY;
        step(&f,a,false,CONTRA,NOADM,0,gap_state()); label="CONTRADICTION"; break; }
    case 35: {
        setup(&f,1,0,2,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
        admission_submission a=submit(2,PRESERVATION,2); a.fact.event.key.request.value.serial=2;
        expected x=first_report(); x.loss=true; step(&f,a,false,MISMATCH,NOADM,0,x); teardown(&f);
        setup(&f,1,0,2,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
        step(&f,submit(2,PRESERVATION,1),false,CONTRA,NOADM,0,x); teardown(&f);
        setup(&f,1,0,2,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
        step(&f,submit(2,PRESERVATION,3),false,CONTRA,NOADM,0,x); label="MISMATCH/CONTRADICTION"; break; }
    case 36: setup(&f,1,0,2,0,REPORT,PRESERVATION); full_detail(&f); step(&f,submit(2,PRESERVATION,3),false,LOST,NOTADM,0,loss_both()); label="ORDER_LOST"; break;
    case 37: case 51:
        setup(&f,1,0,2,0,REPORT,PRESERVATION); gap(&f); step(&f,submit(2,PRESERVATION,0),true,OK,USTORED,14,(expected){.primary=UNAVAILABLE,.code=1,.flags=P,.loss=true,.r=1,.m=1});
        if(n==51) {fwk_mem_stored_fact got; assert(admission_at(f.out,FWK_MEM_DETAIL_REQUIRED,0,&got)==OK && got.order==FWK_MEM_RECORD_UNORDERED && got.fact.event.sequence==0 && got.fact.known_preservation_violation);} break;
    case 38: setup(&f,0,0,2,0,REPORT,PRESERVATION); gap(&f); step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,10,(expected){.primary=UNAVAILABLE,.code=1,.flags=P,.loss=true,.m=1,.dropped=1}); label="LIMIT"; break;
    case 39: {setup(&f,1,0,2,0,REPORT,PRESERVATION); gap(&f); admission_submission a=submit(2,PRESERVATION,0); a.fact.event.key.owner.value.bytes[0]=99; step(&f,a,true,MISMATCH,NOTADM,0,gap_state()); label="MISMATCH"; break;}
    case 40: case 41: {
        fwk_mem_counter c={UINT64_MAX-1,false}; admission_increment(&c); assert(c.value==UINT64_MAX&&!c.saturated);
        if(n==41) {admission_increment(&c); assert(c.value==UINT64_MAX&&c.saturated); admission_increment(&c); assert(c.value==UINT64_MAX&&c.saturated);}
        printf("MO-%02u\tOK\tPASS\n",n); return; }
    case 42: setup(&f,1,0,2,0,REPORT,PRESERVATION); full_detail(&f); assert(admission_all_current_verified(&f.out->summary)==FWK_INCOMPLETE_UNRESOLVED); label="INCOMPLETE_UNRESOLVED"; break;
    case 44: {setup(&f,1,0,1,0,PRESERVATION,GOAL); step(&f,submit(1,PRESERVATION,1),false,OK,STORED,15,(expected){.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=P,.r=1,.m=1});
        /* Independently supplied current-all-verified premise; history is not rewritten. */
        unsigned char before[sizeof *f.out]; memcpy(before,f.out,sizeof before);
        assert(admission_all_current_verified(&f.out->summary)==FWK_GOAL_VERIFIED_WITH_ANOMALY); assert(!memcmp(before,f.out,sizeof before)); label="GOAL_VERIFIED_WITH_ANOMALY eligible"; break;}
    case 50: {setup(&f,1,0,1,0,REPORT,PRESERVATION); fwk_mem_stored_fact got={.order=FWK_MEM_RECORD_ORDERED};
        assert(admission_at(f.out,FWK_MEM_DETAIL_REQUIRED,0,&got)==INVALID && got.order==FWK_MEM_RECORD_ORDER_INVALID && !got.fact.event.sequence); label="INVALID"; break;}
    case 54: setup(&f,1,0,2,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,0),true,CONTRA,NOTADM,0,(expected){0}); gap(&f); step(&f,submit(2,PRESERVATION,1),true,CONTRA,NOTADM,0,gap_state()); label="CONTRADICTION"; break;
    default: assert(0);
    }
    teardown(&f); printf("MO-%02u\t%s\tPASS\n",n,label);
}
static void run_f2(unsigned n)
{
    fixture f; const char *label="";
    switch(n) {
    case 13: setup(&f,1,0,1,0,REPORT,PRESERVATION); f.c.value.state=FWK_MEM_CONTEXT_DRAINING; step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report()); label="OK/ADMITTED_STORED"; break;
    case 22: setup(&f,1,0,2,0,REPORT,PRESERVATION); full_detail(&f); label="LIMIT/ADMITTED_DETAIL_OMITTED"; break;
    case 23: setup(&f,0,0,0,0,NEUTRAL,PRESERVATION); step(&f,submit(1,OPTIONAL,1),false,LIMIT,OMITTED,9,(expected){.cursor=1,.primary=NONE,.omitted=true,.diag_dropped=1}); label="LIMIT/ADMITTED_DETAIL_OMITTED"; break;
    case 24: setup(&f,1,0,1,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report()); step(&f,submit(2,PRESERVATION,2),false,LIMIT,NOADM,8,(expected){.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A|P,.loss=true,.r=1,.m=1,.miss=1}); label="LIMIT/ORDER_LOST_NO_ADMISSION"; break;
    case 25: setup(&f,1,0,2,0,REPORT,PRESERVATION); duplicate(&f); label="OK/UNORDERED_DUPLICATE"; break;
    case 26: {setup(&f,1,0,2,0,REPORT,PRESERVATION); full_detail(&f); admission_submission a=submit(2,PRESERVATION,0); a.fact.required_unresolved=true; step(&f,a,true,CONTRA,NOTADM,0,loss_both()); label="CONTRADICTION/NOT_ADMITTED"; break;}
    case 27: setup(&f,1,0,0,0,REPORT,PRESERVATION); gap(&f); step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,8,(expected){.primary=UNAVAILABLE,.code=1,.flags=P,.loss=true,.miss=1}); label="LIMIT/UNORDERED_LOSS"; break;
    case 28: setup(&f,1,0,0,0,REPORT,PRESERVATION); gap(&f); step(&f,submit(3,PRESERVATION,0),true,LIMIT,ULOSS,0,gap_state()); label="LIMIT/UNORDERED_LOSS"; break;
    case 29: {setup(&f,1,0,1,0,REPORT,PRESERVATION); admission_submission a=submit(1,REPORT,1); unsigned char before[sizeof *f.out]; memcpy(before,f.out,sizeof before); assert(admission_admit(f.out,&f.env,&a,false,NULL)==INVALID && !memcmp(before,f.out,sizeof before)); post(&f,(expected){0}); label="INVALID"; break;}
    default: assert(0);
    }
    teardown(&f); printf("F2-%02u\t%s\tPASS\n",n,label);
}
static void supplemental(void)
{
    fixture f;
    /* Same required record submitted with fresh ordered sequence must not be admitted. */
    setup(&f,2,0,2,0,REPORT,PRESERVATION); step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
    expected x=first_report(); x.loss=true; step(&f,submit(1,REPORT,2),false,CONTRA,NOADM,0,x); teardown(&f);
    /* No backing pin can be acquired on an ineligible retired record, even though proof resolves. */
    setup(&f,1,0,1,0,REPORT,PRESERVATION); assert(backing_pin_retire(&f.pins,f.env.backing[1])==OK);
    step(&f,submit(2,PRESERVATION,1),false,LIMIT,NOADM,8,(expected){.primary=UNAVAILABLE,.code=1,.flags=P,.loss=true,.miss=1}); teardown(&f);
    /* Record A and B have independent identities; a foreign proof binding is rejected. */
    setup(&f,1,0,1,0,REPORT,PRESERVATION); admission_submission a=submit(1,REPORT,1); a.binding.subject.attempt.value.serial=2;
    step(&f,a,false,MISMATCH,NOADM,0,gap_state()); teardown(&f);
    /* Actual arena content differs from independent trusted proof: no counted fold. */
    setup(&f,1,0,1,0,REPORT,PRESERVATION); f.env.backing[0]=f.env.backing[1];
    step(&f,submit(1,REPORT,1),false,CONTRA,NOADM,0,gap_state()); assert(f.pins.ticket_serial==1);
    f.env.backing[0]=(fwk_mem_handle){.pool=f.pins.pool,.object=f.pins.objects[0].id}; teardown(&f);
    /* Optional stored, then omitted, without membership. */
    setup(&f,0,1,0,0,NEUTRAL,PRESERVATION); step(&f,submit(1,OPTIONAL,1),false,OK,STORED,13,(expected){.cursor=1,.d=1});
    step(&f,submit(2,OPTIONAL,2),false,LIMIT,OMITTED,9,(expected){.cursor=2,.d=1,.omitted=true,.diag_dropped=1}); teardown(&f);
    /* Required membership full retains all historical flags independently of current state. */
    setup(&f,1,0,0,0,GOAL,OBLIGATION); step(&f,submit(1,GOAL,1),false,LIMIT,NOADM,8,(expected){.primary=UNAVAILABLE,.code=1,.flags=G,.loss=true,.miss=1});
    step(&f,submit(2,OBLIGATION,0),true,LIMIT,ULOSS,8,(expected){.primary=UNAVAILABLE,.code=1,.flags=G|O,.loss=true,.miss=2}); teardown(&f);
    /* Unknown proof on ordered admission. */
    setup(&f,1,0,1,0,REPORT,PRESERVATION); step(&f,submit(3,PRESERVATION,1),false,LIMIT,NOADM,0,gap_state()); teardown(&f);
    /* Sequence exhaustion: synthetic high-water seam, no real 2^64 events. */
    setup(&f,1,0,1,7,REPORT,PRESERVATION); f.out->summary.causal.last_sequence=UINT64_MAX;
    step(&f,submit(1,REPORT,0),false,CONTRA,NOADM,0,(expected){.cursor=UINT64_MAX,.primary=PRIOR,.code=7,.loss=true}); teardown(&f);
    /* Pin table exhaustion despite available membership. Two independently held pins. */
    setup(&f,1,0,2,0,REPORT,PRESERVATION); fwk_mem_pin external[2]={0};
    assert(backing_pin_acquire(&f.pins,f.env.backing[0],&external[0])==OK);
    assert(backing_pin_acquire(&f.pins,f.env.backing[1],&external[1])==OK);
    a=submit(2,PRESERVATION,1); fwk_mem_admission_receipt receipt;
    unsigned char before_pins[sizeof f.pins]; memcpy(before_pins,&f.pins,sizeof before_pins);
    assert(admission_admit(f.out,&f.env,&a,false,&receipt)==LIMIT);
    assert(receipt.disposition==NOADM && !receipt.cursor_advanced && !receipt.membership_inserted &&
        !receipt.detail_appended && receipt.facts_folded && receipt.required_evidence_lost && receipt.order_lost && receipt.escalation_required);
    assert(!memcmp(before_pins,&f.pins,sizeof before_pins));
    assert(backing_pin_release(&f.pins,&external[0])==OK && backing_pin_release(&f.pins,&external[1])==OK);
    post(&f,(expected){.primary=UNAVAILABLE,.code=1,.flags=P,.loss=true,.miss=1}); teardown(&f);
    /* Unverified optional class cannot claim known failure; malformed required fields also rejected. */
    setup(&f,1,0,1,0,REPORT,PRESERVATION); a=submit(1,REPORT,1); a.fact.event.kind=FWK_EV_EVENT_INVALID;
    step(&f,a,false,INVALID,NOADM,0,gap_state()); a=submit(2,PRESERVATION,0); a.binding.revision=0;
    step(&f,a,true,INVALID,NOTADM,0,gap_state()); teardown(&f);
    /* DRAFT must not admit; invalid output receipt is reset. */
    setup(&f,1,0,1,0,REPORT,PRESERVATION); f.out->life=FWK_MEM_DRAFT; a=submit(1,REPORT,1);
    receipt=(fwk_mem_admission_receipt){.disposition=STORED,.cursor_advanced=true};
    assert(admission_admit(f.out,&f.env,&a,false,&receipt)==INVALID);
    assert(receipt.disposition==FWK_MEM_ADMISSION_INVALID && !receipt.cursor_advanced && !receipt.facts_folded);
    post(&f,(expected){0}); teardown(&f);
    /* Uncertainty retained independently of goal/obligation and anomaly. */
    setup(&f,1,0,0,0,UNCERTAIN,REPORT);
    step(&f,submit(1,UNCERTAIN,1),false,LIMIT,NOADM,8,(expected){.primary=UNAVAILABLE,.code=1,.flags=U,.loss=true,.miss=1}); teardown(&f);
    /* Fault seam: a copied backing token was wrongly consumed by an external owner.
     * Exact registry proof is not enough to claim successful dedup with dead pin. */
    setup(&f,1,0,2,0,REPORT,PRESERVATION); full_detail(&f);
    fwk_mem_pin stolen=f.out->membership[1].backing;
    assert(backing_pin_release(&f.pins,&stolen)==OK);
    unsigned char before[sizeof *f.out],members[2*sizeof(fwk_mem_membership_entry)];
    memcpy(before,f.out,sizeof before); memcpy(members,f.out->membership,sizeof members);
    memcpy(before_pins,&f.pins,sizeof before_pins);
    a=submit(2,PRESERVATION,0);
    assert(admission_admit(f.out,&f.env,&a,true,&receipt)==CONTRA && receipt.disposition==NOTADM);
    assert(!receipt.facts_folded && !receipt.cursor_advanced && !receipt.membership_inserted && !receipt.detail_appended);
    assert(receipt.required_evidence_lost && receipt.order_lost && receipt.escalation_required && receipt.trusted_cursor==2);
    assert(!memcmp(before,f.out,sizeof before) && !memcmp(members,f.out->membership,sizeof members) && !memcmp(before_pins,&f.pins,sizeof before_pins));
    /* Remove only deliberately corrupted row for test teardown; not a legal runtime operation. */
    f.out->summary.membership_used=1; teardown(&f);
    /* Equal numeric record ID across distinct namespaces must remain distinct. */
    setup(&f,1,0,2,0,REPORT,PRESERVATION);
    f.proofs.rows[1].binding.key.record.value.serial=1;
    assert(synthetic_proof_registry_validate(&f.proofs)==SYNTHETIC_PROOF_OK);
    step(&f,submit(1,REPORT,1),false,OK,STORED,15,first_report());
    a=submit(1,PRESERVATION,2);
    assert(admission_admit(f.out,&f.env,&a,false,&receipt)==LIMIT && receipt.disposition==OMITTED);
    assert(receipt.membership_inserted && receipt.cursor_advanced && receipt.facts_folded && !receipt.detail_appended);
    assert(f.out->summary.membership_used==2 && f.out->summary.ever_preservation_violation && f.out->summary.required_dropped.value==1);
    assert(f.out->membership[0].key.record.value.serial==1 && f.out->membership[1].key.record.value.serial==1);
    assert(f.out->membership[0].key.owner_namespace.value.serial==1 && f.out->membership[1].key.owner_namespace.value.serial==2);
    assert(f.out->membership[0].backing.ticket.value.serial==1 && f.out->membership[1].backing.ticket.value.serial==2);
    a.fact.event.sequence=0; memcpy(before,f.out,sizeof before); memcpy(members,f.out->membership,sizeof members);
    assert(admission_admit(f.out,&f.env,&a,true,&receipt)==OK && receipt.disposition==DUP);
    assert(!memcmp(before,f.out,sizeof before) && !memcmp(members,f.out->membership,sizeof members)); teardown(&f);
    printf("SUPPLEMENTAL_TRACES=14 PASS\n");
}
/* Literal oracle for three phases A, B and repeat B over 3x3 capacities.
 * Encoded states are independently specified, not model-derived. */
static void capacity_oracle(void)
{
    const expected a_none={.primary=UNAVAILABLE,.code=1,.flags=A,.loss=true,.miss=1};
    const expected a_omit={.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A,.loss=true,.m=1,.dropped=1};
    const expected a_store=first_report();
    const expected b_none={.primary=UNAVAILABLE,.code=1,.flags=A|P,.loss=true,.miss=2};
    const expected b_only_a_omit={.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A|P,.loss=true,.m=1,.dropped=1,.miss=1};
    const expected b_both_omit={.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A|P,.loss=true,.m=2,.dropped=2};
    const expected b_only_a_store={.cursor=1,.primary=EVENT,.code=1,.primary_record=1,.flags=A|P,.loss=true,.r=1,.m=1,.miss=1};
    const expected b_one_omit=loss_both();
    const expected b_both_store={.cursor=2,.primary=EVENT,.code=1,.primary_record=1,.flags=A|P,.r=2,.m=2};
    for(size_t r=0;r<=2;++r) for(size_t m=0;m<=2;++m) {
        fixture f; setup(&f,r,0,m,0,REPORT,PRESERVATION);
        if (!m) {
            step(&f,submit(1,REPORT,1),false,LIMIT,NOADM,8,a_none);
            step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,8,b_none);
            expected again=b_none; again.miss=3;
            step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,8,again);
        } else if (!r) {
            step(&f,submit(1,REPORT,1),false,LIMIT,OMITTED,11,a_omit);
            if(m==1) {
                step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,8,b_only_a_omit);
                expected again=b_only_a_omit; again.miss=2;
                step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,8,again);
            } else {
                step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,10,b_both_omit);
                step(&f,submit(2,PRESERVATION,0),true,OK,DUP,0,b_both_omit);
            }
        } else {
            step(&f,submit(1,REPORT,1),false,OK,STORED,15,a_store);
            if(m==1) {
                step(&f,submit(2,PRESERVATION,2),false,LIMIT,NOADM,8,b_only_a_store);
                expected again=b_only_a_store; again.miss=2;
                step(&f,submit(2,PRESERVATION,0),true,LIMIT,ULOSS,8,again);
            } else if(r==1) {
                step(&f,submit(2,PRESERVATION,2),false,LIMIT,OMITTED,11,b_one_omit);
                step(&f,submit(2,PRESERVATION,0),true,OK,DUP,0,b_one_omit);
            } else {
                step(&f,submit(2,PRESERVATION,2),false,OK,STORED,15,b_both_store);
                step(&f,submit(2,PRESERVATION,0),true,CONTRA,NOTADM,0,b_both_store);
            }
        }
        teardown(&f);
    }
    puts("CAPACITY_ORACLE=9 traces; 27 transitions PASS");
}
int main(void)
{
    for(unsigned n=28;n<=44;++n) run_mo(n);
    run_mo(50); run_mo(51); run_mo(54);
    run_f2(13); for(unsigned n=22;n<=29;++n) run_f2(n);
    supplemental(); capacity_oracle(); assert(allocation_calls==free_calls);
    printf("WRAPPED_ALLOC_FREE=%u/%u PASS; no allocation/free in checked admission steps\n",allocation_calls,free_calls);
    puts("ADMISSION_MODEL=PASS"); return 0;
}
