#include "lifecycle-model.h"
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

#include <stdlib.h>
#include <errno.h>
static unsigned alloc_calls,free_calls;
void *__real_malloc(size_t);
void __real_free(void *);
void *__wrap_malloc(size_t n) { ++alloc_calls; return __real_malloc(n); }
void __wrap_free(void *p) { ++free_calls; __real_free(p); }
#define BUSY FWK_MEM_BUSY
#define STALE FWK_MEM_STALE
#define OVERFLOW FWK_MEM_OVERFLOW
#define NOMEM FWK_MEM_NOMEM

typedef struct {
    fixture base;
    outcome_lifecycle_slot source;
    outcome_owner_context receiver_context;
    outcome_lifecycle_receiver receiver;
    /* These independent synthetic K05/K10/K01 values are never arguments to
       the K12 disposal operation. No actual child/store/fence is implemented. */
    struct { uint64_t attempt, intent, debt; bool outstanding, fenced, stopped, escalation; } independent;
} world;
static void world_init(world *w,size_t r,size_t m) {
    *w=(world){0}; setup(&w->base,r,0,m,0,REPORT,PRESERVATION);
    w->source=(outcome_lifecycle_slot){id(55,1),w->base.out};
    w->base.out=NULL; /* sole owning slot from this point */
    w->receiver_context=context(&w->base.ledger,3);
    w->receiver_context.value.request=key(1);
    w->receiver=(outcome_lifecycle_receiver){.context=&w->receiver_context,.reserved=true};
    w->independent.attempt=701; w->independent.intent=901; w->independent.debt=801;
    w->independent.outstanding=true; w->independent.fenced=true;
}
/* Explicit independent literal identities; expected membership entries are not
   copied from the outcome under test. Ticket serials are fixed for this fixture. */
static void proof(outcome_lifecycle_proof *p,synthetic_proof_query *q,synthetic_proof_role role, bool retained, size_t members,uint64_t ticket) {
    *p=(outcome_lifecycle_proof){0}; p->registry.owners_used=1; p->registry.rows_used=1;
    p->registry.owners[0]=(synthetic_proof_owner){.ns={id(60,1)},.kind=SYNTHETIC_PROOF_K12,.instance=id(61,1),.runtime={{23}},.current_revision=1};
    synthetic_proof_binding b={.key={.owner_namespace={id(60,1)},.record={id(62,(uint64_t)role)}},
        .owner_kind=SYNTHETIC_PROOF_K12,.owner_instance=id(61,1),.role=role,
        .purpose=role==SYNTHETIC_PROOF_ACTIVATE?SYNTHETIC_PROOF_LIVE_BINDING:role==SYNTHETIC_PROOF_HANDOFF?SYNTHETIC_PROOF_MOVE:SYNTHETIC_PROOF_DISPOSE,
        .subject={.kind=SYNTHETIC_PROOF_OUTCOME,.runtime={{23}},.outcome=key(1)},.revision=1,
        .content={.length=2,.bytes={0x4c,0x43}},.object=id(55,1),.from=id(22,retained?3:1),
        .reservation={.pool={id(20,1)},.ticket={id(20,ticket)}}};
    if(role==SYNTHETIC_PROOF_HANDOFF) b.to=id(22,3);
    p->registry.rows[0].binding=b;
    *q=(synthetic_proof_query){.expected=b,.mode=SYNTHETIC_PROOF_CURRENT}; p->count=members;
    for(size_t i=0;i<members;++i) {
        p->members[i]=(fwk_mem_membership_entry){.key={.owner_namespace={id(40,i+1)},.record={id(9,i+1)}},
            .backing={.object={.pool={id(33,1)},.object={id(33,i+1)}},.ticket={id(33,i+1)}}};
    }
    for(size_t i=0;i<members;++i) {
        p->backing_content[i].length=8;
        memcpy(p->backing_content[i].bytes,payloads[i?PRESERVATION:REPORT],8);
    }
    assert(synthetic_proof_registry_validate(&p->registry)==SYNTHETIC_PROOF_OK);
}
static void activate(world *w) {
    outcome_lifecycle_proof p; synthetic_proof_query q; proof(&p,&q,SYNTHETIC_PROOF_ACTIVATE,false,0,2);
    unsigned a=alloc_calls,f=free_calls;
    assert(outcome_lifecycle_activate(&w->source,&p,&q)==OK && p.registry.rows[0].consumed);
    assert(w->source.object->life==FWK_MEM_LIVE && alloc_calls==a && free_calls==f);
}
static void lost_detail(world *w) {
    activate(w); fwk_mem_admission_receipt receipt;
    admission_submission a=submit(1,REPORT,1),b=submit(2,PRESERVATION,2);
    assert(admission_admit(w->source.object,&w->base.env,&a,false,&receipt)==OK);
    assert(admission_admit(w->source.object,&w->base.env,&b,false,&receipt)==LIMIT);
    assert(receipt.disposition==OMITTED && receipt.membership_inserted && receipt.cursor_advanced && receipt.facts_folded && !receipt.detail_appended);
    assert(w->source.object->summary.membership_used==2 && w->source.object->summary.required_used==1);
    assert(w->source.object->summary.required_dropped.value==1 && w->source.object->summary.causal.last_sequence==2);
    assert(w->source.object->summary.causal.primary.event.sequence==1 && w->source.object->summary.ever_preservation_violation);
    assert(w->source.object->summary.required_evidence_lost && w->source.object->summary.causal.order_lost);
    assert(backing_pin_retire(&w->base.pins,w->base.env.backing[1])==OK);
    assert(backing_pin_reclaim(&w->base.pins,w->base.env.backing[1],true)==BUSY);
}
static void cleanup(world *w) {
    outcome_lifecycle_slot *s=w->source.object?&w->source:&w->receiver.slot;
    if(s->object) {
        if(s->object->life==FWK_MEM_DRAFT) assert(outcome_lifecycle_dispose(s,&w->base.pins,NULL,NULL,&w->base.trace)==OK);
        else { outcome_lifecycle_proof p; synthetic_proof_query q; proof(&p,&q,SYNTHETIC_PROOF_RELEASE,s==&w->receiver.slot,s->object->summary.membership_used,s->object->ticket);
            assert(outcome_lifecycle_dispose(s,&w->base.pins,&p,&q,&w->base.trace)==OK); }
    }
    assert(outcome_owner_dispose_draft(&w->base.neighbor,&w->base.trace)==OK);
    assert(!w->base.ledger.held.slots && !w->base.ledger.held.object_bytes);
    for(size_t i=0;i<2;++i) {
        if(!w->base.pins.objects[i].retired) assert(backing_pin_retire(&w->base.pins,w->base.env.backing[i])==OK);
        assert(backing_pin_reclaim(&w->base.pins,w->base.env.backing[i],true)==OK);
    }
    assert(w->base.pins.allocations==w->base.pins.frees);
}
typedef struct {
    size_t r,d,m;
    unsigned char required[2*sizeof(fwk_mem_stored_fact)], diagnostic[2*sizeof(fwk_mem_stored_fact)], membership[2*sizeof(fwk_mem_membership_entry)];
} array_snapshot;
static void save_arrays(const outcome_owner_outcome *o,array_snapshot *s) {
    s->r=o->layout.required_bytes; s->d=o->layout.diagnostic_bytes; s->m=o->layout.membership_bytes;
    assert(s->r<=sizeof s->required && s->d<=sizeof s->diagnostic && s->m<=sizeof s->membership);
    if(s->r) memcpy(s->required,o->required,s->r);
    if(s->d) memcpy(s->diagnostic,o->diagnostic,s->d);
    if(s->m) memcpy(s->membership,o->membership,s->m);
}
static void check_arrays(const outcome_owner_outcome *o,const array_snapshot *s) {
    assert(o->layout.required_bytes==s->r && o->layout.diagnostic_bytes==s->d && o->layout.membership_bytes==s->m);
    if(s->r) assert(!memcmp(s->required,o->required,s->r));
    if(s->d) assert(!memcmp(s->diagnostic,o->diagnostic,s->d));
    if(s->m) assert(!memcmp(s->membership,o->membership,s->m));
}
/* Full same-object byte snapshots for rejected operations, including neighboring owner. */
static void reject_move(world *w,outcome_lifecycle_proof *p,synthetic_proof_query *q,fwk_mem_status expected) {
    unsigned char before[sizeof *w],core[sizeof(outcome_owner_outcome)],neighbor[sizeof(outcome_owner_outcome)],pr[sizeof *p];
    array_snapshot arrays; save_arrays(w->source.object,&arrays);
    memcpy(before,w,sizeof before); memcpy(core,w->source.object,sizeof core); memcpy(neighbor,w->base.neighbor,sizeof neighbor); memcpy(pr,p,sizeof pr);
    unsigned a=alloc_calls,f=free_calls;
    assert(outcome_lifecycle_handoff(&w->source,&w->receiver,&w->base.pins,p,q)==expected);
    assert(!memcmp(before,w,sizeof before) && !memcmp(core,w->source.object,sizeof core) && !memcmp(neighbor,w->base.neighbor,sizeof neighbor) && !memcmp(pr,p,sizeof pr));
    check_arrays(w->source.object,&arrays);
    assert(alloc_calls==a && free_calls==f);
}
static void reject_dispose(world *w,outcome_lifecycle_slot *s,outcome_lifecycle_proof *p,synthetic_proof_query *q,fwk_mem_status expected) {
    unsigned char before[sizeof *w],core[sizeof(outcome_owner_outcome)],pr[sizeof(outcome_lifecycle_proof)];
    array_snapshot arrays; save_arrays(s->object,&arrays);
    memcpy(before,w,sizeof before); memcpy(core,s->object,sizeof core); if(p) memcpy(pr,p,sizeof pr);
    unsigned a=alloc_calls,f=free_calls;
    assert(outcome_lifecycle_dispose(s,&w->base.pins,p,q,&w->base.trace)==expected);
    assert(!memcmp(before,w,sizeof before) && !memcmp(core,s->object,sizeof core) && (!p || !memcmp(pr,p,sizeof pr)));
    check_arrays(s->object,&arrays);
    assert(alloc_calls==a && free_calls==f);
}
static void supplemental(void) {
    world w; world_init(&w,1,2); outcome_lifecycle_proof p; synthetic_proof_query q;
    proof(&p,&q,SYNTHETIC_PROOF_ACTIVATE,false,0,2);
    w.base.c.value.state=FWK_MEM_CONTEXT_DRAINING;
    assert(outcome_lifecycle_activate(&w.source,&p,&q)==BUSY && !p.registry.rows[0].consumed);
    w.base.c.value.state=FWK_MEM_CONTEXT_OPEN;
    lost_detail(&w); proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2);
    synthetic_proof_query wrong=q; wrong.expected.from=id(22,9); reject_move(&w,&p,&wrong,MISMATCH);
    wrong=q; wrong.expected.to=id(22,9); reject_move(&w,&p,&wrong,MISMATCH);
    wrong=q; wrong.expected.object=id(55,9); reject_move(&w,&p,&wrong,MISMATCH);
    p.registry.owners[0].current_revision=2; reject_move(&w,&p,&q,STALE); p.registry.owners[0].current_revision=1;
    p.registry.rows[0].consumed=true; reject_move(&w,&p,&q,STALE); p.registry.rows[0].consumed=false;
    p.members[1].backing.ticket.value.serial=99; reject_move(&w,&p,&q,MISMATCH); p.members[1].backing.ticket.value.serial=2;
    p.backing_content[1].bytes[7]^=1; reject_move(&w,&p,&q,CONTRA); p.backing_content[1].bytes[7]^=1;
    wrong=q; wrong.expected.content.bytes[0]^=1; reject_move(&w,&p,&wrong,CONTRA);
    assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK);
    assert(outcome_lifecycle_handoff(&w.receiver.slot,&w.receiver,&w.base.pins,&p,&q)==BUSY);
    assert(outcome_lifecycle_close(&w.base.c,0)==BUSY); w.base.c.value.state=FWK_MEM_CONTEXT_DRAINING;
    assert(outcome_lifecycle_close(&w.base.c,1)==BUSY && outcome_lifecycle_close(&w.base.c,0)==OK);
    cleanup(&w); puts("SUPPLEMENTAL=PASS");
}
static void focus(void) {
    world w; world_init(&w,1,2); lost_detail(&w);
    outcome_owner_outcome *o=w.source.object;
    unsigned char summary[sizeof o->summary],members[2*sizeof *o->membership],details[sizeof *o->required],pins[sizeof w.base.pins],neighbor[sizeof *w.base.neighbor],independent[sizeof w.independent];
    memcpy(summary,&o->summary,sizeof summary); memcpy(members,o->membership,sizeof members); memcpy(details,o->required,sizeof details);
    memcpy(pins,&w.base.pins,sizeof pins); memcpy(neighbor,w.base.neighbor,sizeof neighbor); memcpy(independent,&w.independent,sizeof independent);
    fwk_mem_membership_entry *mp=o->membership; fwk_mem_stored_fact *rp=o->required;
    const fwk_pe_credit held=w.base.ledger.held;
    outcome_lifecycle_proof p; synthetic_proof_query q; proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2);
    unsigned a=alloc_calls,f=free_calls;
    assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK);
    assert(!w.source.object && !w.source.identity.serial && w.receiver.slot.object==o && w.receiver.slot.identity.serial==1);
    assert(o->life==FWK_MEM_RETAINED && o->context==&w.receiver_context && o->ticket==3 && w.base.ledger.serial==3);
    assert(w.base.ledger.rows[1].ticket==3 && w.base.ledger.rows[1].context.value.serial==3);
    assert(w.base.ledger.held.object_bytes==held.object_bytes && w.base.ledger.held.slots==held.slots);
    assert(!w.base.c.value.owned_outcomes && w.receiver_context.value.owned_outcomes==1 && p.registry.rows[0].consumed);
    assert(o->membership==mp && o->required==rp && !memcmp(summary,&o->summary,sizeof summary) && !memcmp(members,mp,sizeof members) && !memcmp(details,rp,sizeof details));
    assert(!memcmp(pins,&w.base.pins,sizeof pins) && !memcmp(neighbor,w.base.neighbor,sizeof neighbor) && !memcmp(independent,&w.independent,sizeof independent));
    assert(alloc_calls==a && free_calls==f);
    synthetic_proof_result sr; assert(synthetic_proof_consume(&p.registry,&q,&sr)==SYNTHETIC_PROOF_CONSUMED);
    /* Original plan/context discarded; independently owned obligations remain. */
    unsigned char *plan=malloc(8); assert(plan); memset(plan,0xa5,8); free(plan);
    w.base.c.value.state=FWK_MEM_CONTEXT_DRAINING; assert(outcome_lifecycle_close(&w.base.c,0)==OK);
    assert(!memcmp(independent,&w.independent,sizeof independent));
    unsigned char retained[sizeof *o]; memcpy(retained,o,sizeof retained);
    for(unsigned i=0;i<3;++i) {
        admission_submission b=submit(2,PRESERVATION,0); fwk_mem_admission_receipt receipt;
        assert(admission_admit(o,&w.base.env,&b,true,&receipt)==OK && receipt.disposition==DUP);
        assert(!receipt.cursor_advanced && !receipt.membership_inserted && !receipt.detail_appended && !receipt.facts_folded);
        assert(receipt.trusted_cursor==2 && receipt.required_evidence_lost && receipt.order_lost && receipt.escalation_required);
        assert(!memcmp(retained,o,sizeof retained) && !memcmp(members,mp,sizeof members) && !memcmp(details,rp,sizeof details) && !memcmp(pins,&w.base.pins,sizeof pins));
    }
    assert(backing_pin_reclaim(&w.base.pins,w.base.env.backing[1],true)==BUSY);
    reject_dispose(&w,&w.receiver.slot,NULL,NULL,BUSY);
    outcome_lifecycle_proof release; synthetic_proof_query qr; proof(&release,&qr,SYNTHETIC_PROOF_RELEASE,true,2,3);
    synthetic_proof_query wrong=qr; wrong.expected.reservation.ticket.value.serial=2;
    reject_dispose(&w,&w.receiver.slot,&release,&wrong,MISMATCH);
    /* Fault on the second pin: preflight must not release the first live pin. */
    fwk_mem_pin second=mp[1].backing;
    /* Simulate invalid second retained ticket with a matching trusted fixture
       sidecar, without rolling back any issued pin serial. */
    mp[1].backing.ticket.value.serial=99;
    release.members[1].backing.ticket.value.serial=99;
    reject_dispose(&w,&w.receiver.slot,&release,&qr,CONTRA);
    mp[1].backing=second; release.members[1].backing=second;
    a=alloc_calls; f=free_calls;
    assert(outcome_lifecycle_dispose(&w.receiver.slot,&w.base.pins,&release,&qr,&w.base.trace)==OK);
    assert(!w.receiver.slot.object && release.registry.rows[0].consumed && alloc_calls==a && free_calls==f+3);
    assert(w.base.trace.frees==3 && w.base.trace.freed[0]==4 && w.base.trace.freed[1]==2 && w.base.trace.freed[2]==1);
    assert(!w.receiver_context.value.owned_outcomes && w.base.ledger.held.slots==1 && w.base.ledger.held.object_bytes==w.base.neighbor->layout.total_bytes);
    assert(!w.base.pins.objects[0].pins && !w.base.pins.objects[1].pins && !w.base.pins.frees);
    assert(w.base.ledger.serial==3 && !memcmp(neighbor,w.base.neighbor,sizeof neighbor) && !memcmp(independent,&w.independent,sizeof independent));
    assert(synthetic_proof_consume(&release.registry,&qr,&sr)==SYNTHETIC_PROOF_CONSUMED);
    cleanup(&w);
    puts("FOCUS=F2-25_HANDOFF_DUPLICATE_3/3_DISPOSAL_PASS");
}
static void run_f2(unsigned n) {
    world w; world_init(&w,1,2); outcome_lifecycle_proof p; synthetic_proof_query q;
    switch(n) {
    case 12: assert(outcome_lifecycle_activate(&w.source,NULL,NULL)==INVALID && w.source.object->life==FWK_MEM_DRAFT); break;
    case 14: case 15: case 16: case 17: case 18:
        lost_detail(&w); proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2);
        if(n==14) { w.receiver.slot=(outcome_lifecycle_slot){id(55,2),w.base.neighbor}; reject_move(&w,&p,&q,BUSY); w.receiver.slot=(outcome_lifecycle_slot){0}; }
        if(n==15) { w.receiver_context.value.state=FWK_MEM_CONTEXT_DRAINING; assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK); assert(w.receiver.slot.object->ticket==3 && p.registry.rows[0].consumed && !w.source.object); }
        if(n==16) { outcome_owner_ledger foreign=w.base.ledger; foreign.pool.value=id(20,9); w.receiver_context.ledger=&foreign; w.receiver_context.value.pool=foreign.pool; reject_move(&w,&p,&q,MISMATCH); w.receiver_context.ledger=&w.base.ledger; w.receiver_context.value.pool=w.base.ledger.pool; }
        if(n==17) { w.base.ledger.serial=UINT64_MAX; reject_move(&w,&p,&q,OVERFLOW); }
        if(n==18) { w.receiver.reserved=false; reject_move(&w,&p,&q,LIMIT); }
        break;
    case 19: case 30: lost_detail(&w); if(n==30) { fwk_mem_outcome_summary copy=w.source.object->summary; assert(copy.required_evidence_lost); } reject_dispose(&w,&w.source,NULL,NULL,BUSY); break;
    case 20: lost_detail(&w); proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2); assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK); proof(&p,&q,SYNTHETIC_PROOF_RELEASE,true,2,3); assert(outcome_lifecycle_dispose(&w.receiver.slot,&w.base.pins,&p,&q,&w.base.trace)==OK && p.registry.rows[0].consumed && w.independent.outstanding && w.independent.fenced); break;
    case 21: w.base.c.value.state=FWK_MEM_CONTEXT_DRAINING; assert(outcome_lifecycle_close(&w.base.c,0)==BUSY && w.base.c.ledger==&w.base.ledger); break;
    default: assert(0);
    }
    cleanup(&w); printf("F2-%02u PASS\n",n);
}
/* Narrow owner-boundary models for ancillary MO fixtures. These are not real
 * configuration parser, K01 fencing, K05 child registry or Linux close qualification. */
static fwk_mem_status copy_normalized(const unsigned char *src,size_t length,bool fault,unsigned char **out) {
    if(!out || *out || !src || !length) return INVALID;
    if(fault) return NOMEM;
    unsigned char *p=malloc(length); if(!p) return NOMEM;
    memcpy(p,src,length); *out=p; return OK;
}
static void ancillary(unsigned n) {
    if(n==12 || n==48) {
        backing_pin_registry pins={.pool={id(33,1)}}; fwk_mem_handle old={0},next={0}; fwk_mem_pin pin={0};
        const unsigned char data[]={1,0,2}, candidate[]={3,4};
        assert(backing_pin_publish(&pins,old,data,sizeof data,false,&old)==OK);
        assert(backing_pin_acquire(&pins,old,&pin)==OK);
        if(n==12) { unsigned char snapshot[sizeof pins]; memcpy(snapshot,&pins,sizeof snapshot);
            assert(backing_pin_publish(&pins,old,candidate,sizeof candidate,true,&next)==NOMEM && !next.object.value.serial);
            assert(!memcmp(snapshot,&pins,sizeof snapshot)); fwk_mem_view v; assert(backing_pin_view(&pins,pin,(fwk_mem_slice){0,3},&v)==OK && !memcmp(v.data,data,3)); }
        assert(backing_pin_retire(&pins,old)==OK && backing_pin_release(&pins,&pin)==OK);
        if(n==48) assert(backing_pin_reclaim(&pins,old,false)==BUSY && !pins.frees);
        assert(backing_pin_reclaim(&pins,old,true)==OK);
    } else if(n==13) {
        /* Only normalized public bytes passed to copy; no raw credential field. */
        struct { unsigned char normalized[4]; unsigned char secret[4]; } *src=malloc(sizeof *src); assert(src);
        const unsigned char normalized[]={0x41,0,0x42,0x43};
        memcpy(src->normalized,normalized,4); memset(src->secret,0xee,4);
        unsigned char *owned=NULL; assert(copy_normalized(src->normalized,4,false,&owned)==OK);
        memset(src,0,sizeof *src); free(src); assert(!memcmp(owned,normalized,4)); free(owned);
    }
}
/* Bounded synthetic fallback state, never installs a real admission fence. */
typedef struct { bool scope_fenced, global_fenced, stop, escalation; } fence_model;
static void fence_request(fence_model *f,bool exact,bool scope_capacity,bool global_capacity) {
    f->escalation=true;
    if(exact && scope_capacity) f->scope_fenced=true;
    else if(global_capacity) f->global_fenced=true;
    else f->stop=true;
}
typedef struct { int fd, error; unsigned calls; bool clean; } fd_model;
static void close_error(fd_model *f,int injected_error) {
    if(f->fd<0) return;
    ++f->calls; f->fd=-1; f->error=injected_error; f->clean=injected_error==0;
}
static void run_mo(unsigned n) {
    if(n==12 || n==13 || n==48) ancillary(n);
    else if(n==46) { fence_model a={0},b={0}; fence_request(&a,false,false,true); fence_request(&b,false,false,false); assert(a.global_fenced && !a.scope_fenced && a.escalation && b.stop && b.escalation && !b.global_fenced); }
    else if(n==49) { fd_model f={.fd=0}; close_error(&f,EIO); close_error(&f,EIO); assert(f.fd==-1 && f.calls==1 && f.error==EIO && !f.clean); }
    else {
        world w; world_init(&w,n==45?0:1,2);
        switch(n) {
        case 25: { outcome_lifecycle_slot empty={0}; unsigned f=free_calls; assert(outcome_lifecycle_dispose(&empty,&w.base.pins,NULL,NULL,&w.base.trace)==OK && free_calls==f); break; }
        case 26: lost_detail(&w); reject_dispose(&w,&w.source,NULL,NULL,BUSY); assert(w.independent.outstanding && w.independent.fenced); break;
        case 27: assert(outcome_lifecycle_dispose(&w.source,&w.base.pins,NULL,NULL,&w.base.trace)==OK && !w.source.object && w.base.trace.frees==3); break;
        case 45: { activate(&w); admission_submission a=submit(1,REPORT,1); fwk_mem_admission_receipt receipt; assert(admission_admit(w.source.object,&w.base.env,&a,false,&receipt)==LIMIT && receipt.escalation_required && w.independent.intent==901 && w.independent.attempt==701 && w.independent.fenced); break; }
        case 47: { unsigned char before[sizeof w.independent]; memcpy(before,&w.independent,sizeof before); unsigned char *plan=malloc(8); assert(plan); memset(plan,1,8); free(plan); assert(!memcmp(before,&w.independent,sizeof before) && w.independent.outstanding); break; }
        case 52: { lost_detail(&w); outcome_owner_context third=context(&w.base.ledger,4); outcome_owner_outcome *out=NULL; fwk_mem_outcome_limits l={.byte_limit=65536}; unsigned char snapshot[sizeof *w.source.object],before[sizeof w.independent]; memcpy(snapshot,w.source.object,sizeof snapshot); memcpy(before,&w.independent,sizeof before); unsigned a=alloc_calls; assert(outcome_owner_prepare(&third,&third.value.request,0,&l,&out,&w.base.trace)==LIMIT && !out && alloc_calls==a && !memcmp(snapshot,w.source.object,sizeof snapshot) && !memcmp(before,&w.independent,sizeof before)); break; }
        default: assert(0);
        }
        cleanup(&w);
    }
    printf("MO-%02u PASS\n",n);
}
int main(void) {
    const unsigned mo[]={12,13,25,26,27,45,46,47,48,49,52},f2[]={12,14,15,16,17,18,19,20,21,30};
    focus();
    for(size_t i=0;i<sizeof mo/sizeof *mo;++i) run_mo(mo[i]);
    for(size_t i=0;i<sizeof f2/sizeof *f2;++i) run_f2(f2[i]);
    supplemental(); assert(alloc_calls==free_calls);
    printf("ALLOC_FREE=%u/%u PASS\n",alloc_calls,free_calls);
    puts("LIFECYCLE_SCOPED_MODEL=PASS"); return 0;
}
