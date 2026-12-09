/* Test-only ownership invariants; reuse canonical fixture construction. */
#define main previous_lifecycle_main
#define __wrap_malloc inherited_wrap_malloc
#define __wrap_free inherited_wrap_free
#include "check-lifecycle.c"
#undef main
#undef __wrap_malloc
#undef __wrap_free
/* Observe the ledger before real free, never compare a dead pointer. */
static const outcome_owner_ledger *watched_ledger;
void *__wrap_malloc(size_t n) { return inherited_wrap_malloc(n); }
void __wrap_free(void *p)
{
    if(p && watched_ledger)
        for(size_t i=0;i<OUTCOME_OWNER_ROWS;++i)
            assert(watched_ledger->rows[i].instance!=(const void *)p);
    inherited_wrap_free(p);
}

static void bind_pair(world *w, outcome_lifecycle_slot *second)
{
    world_init(w,1,2);
    watched_ledger=&w->base.ledger;
    assert(outcome_owner_dispose_draft(&w->base.neighbor,&w->base.trace)==OK);
    const fwk_mem_outcome_limits limits={1,0,2,65536};
    assert(outcome_owner_prepare(&w->base.c,&w->base.c.value.request,0,&limits,
                      &w->base.neighbor,&w->base.trace)==OK);
    *second=(outcome_lifecycle_slot){id(55,2),w->base.neighbor};
    size_t a=OUTCOME_OWNER_ROWS,b=OUTCOME_OWNER_ROWS;
    assert(outcome_owner_check_outcome(w->source.object,&a)==OK);
    assert(outcome_owner_check_outcome(second->object,&b)==OK && a!=b);
    assert(w->base.ledger.rows[a].instance==w->source.object);
    assert(w->base.ledger.rows[b].instance==second->object);
    assert(w->base.ledger.rows[a].credit.object_bytes==w->base.ledger.rows[b].credit.object_bytes);
    assert(w->base.c.value.owned_outcomes==2 && w->source.object->ticket==2 && second->object->ticket==3);
}
static void own_proof(outcome_lifecycle_proof *p,synthetic_proof_query *q,synthetic_proof_role role,bool retained,
                      uint64_t object_id,uint64_t ticket)
{
    proof(p,q,role,retained,0,ticket);
    p->registry.rows[0].binding.object=id(55,object_id);
    q->expected.object=id(55,object_id);
    assert(synthetic_proof_registry_validate(&p->registry)==SYNTHETIC_PROOF_OK);
}
static void check_pair(bool reverse)
{
    world w; outcome_lifecycle_slot second; bind_pair(&w,&second);
    outcome_lifecycle_slot *s=reverse?&second:&w.source;
    outcome_owner_outcome *a=s->object,*b=reverse?w.source.object:second.object;
    const uint64_t own_ticket=a->ticket,object_id=reverse?2:1;
    outcome_lifecycle_proof p; synthetic_proof_query q;
    own_proof(&p,&q,SYNTHETIC_PROOF_ACTIVATE,false,object_id,own_ticket);
    /* Both live allocations stay valid. Reject non-owning reservations. */
    a->ticket=b->ticket;
    unsigned char ws[sizeof w],as[sizeof *a],bs[sizeof *b],ps[sizeof p],qs[sizeof q],ss[sizeof second];
    array_snapshot aa,bb; save_arrays(a,&aa); save_arrays(b,&bb);
    memcpy(ws,&w,sizeof w); memcpy(as,a,sizeof *a); memcpy(bs,b,sizeof *b);
    memcpy(ps,&p,sizeof p); memcpy(qs,&q,sizeof q); memcpy(ss,&second,sizeof second);
    unsigned ac=alloc_calls,fc=free_calls;
    size_t row=OUTCOME_OWNER_ROWS;
    assert(outcome_owner_check_outcome(a,&row)==CONTRA && row==OUTCOME_OWNER_ROWS);
    outcome_owner_outcome *draft=a; outcome_owner_trace trace={0};
    assert(outcome_owner_dispose_draft(&draft,&trace)==CONTRA && draft==a && !trace.calls && !trace.frees && !trace.allocs);
    assert(outcome_lifecycle_activate(s,&p,&q)==CONTRA);
    assert(outcome_lifecycle_dispose(s,&w.base.pins,NULL,NULL,&w.base.trace)==CONTRA);
    assert(!memcmp(ws,&w,sizeof w) && !memcmp(as,a,sizeof *a) && !memcmp(bs,b,sizeof *b));
    assert(!memcmp(ps,&p,sizeof p) && !memcmp(qs,&q,sizeof q) && !memcmp(ss,&second,sizeof second));
    check_arrays(a,&aa); check_arrays(b,&bb); assert(ac==alloc_calls && fc==free_calls);
    a->ticket=own_ticket;
    assert(outcome_lifecycle_activate(s,&p,&q)==OK && p.registry.rows[0].consumed);
    /* Positive control: normal admission/read for the correct owner. */
    admission_submission in=submit(1,REPORT,1); fwk_mem_admission_receipt receipt;
    assert(admission_admit(a,&w.base.env,&in,false,&receipt)==OK && receipt.membership_inserted);
    fwk_mem_stored_fact fact; assert(admission_at(a,FWK_MEM_DETAIL_REQUIRED,0,&fact)==OK);
    /* Lifecycle proof sidecars must contain the actual pin set. */
    proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,1,own_ticket);
    p.registry.rows[0].binding.object=id(55,object_id); q.expected.object=id(55,object_id);
    a->ticket=b->ticket;
    save_arrays(a,&aa); save_arrays(b,&bb); memcpy(ws,&w,sizeof w); memcpy(as,a,sizeof *a); memcpy(bs,b,sizeof *b);
    memcpy(ps,&p,sizeof p); memcpy(qs,&q,sizeof q); memcpy(ss,&second,sizeof second);
    ac=alloc_calls; fc=free_calls;
    unsigned char ins[sizeof in]; memcpy(ins,&in,sizeof in);
    assert(admission_admit(a,&w.base.env,&in,false,&receipt)==CONTRA);
    assert(receipt.disposition==FWK_MEM_NOT_ADMITTED && receipt.escalation_required && !receipt.cursor_advanced && !receipt.membership_inserted && !receipt.facts_folded && !receipt.detail_appended);
    assert(admission_at(a,FWK_MEM_DETAIL_REQUIRED,0,&fact)==CONTRA && fact.order==FWK_MEM_RECORD_ORDER_INVALID);
    assert(outcome_lifecycle_handoff(s,&w.receiver,&w.base.pins,&p,&q)==CONTRA);
    assert(!memcmp(ps,&p,sizeof p) && !memcmp(qs,&q,sizeof q));
    proof(&p,&q,SYNTHETIC_PROOF_RELEASE,false,1,own_ticket);
    p.registry.rows[0].binding.object=id(55,object_id); q.expected.object=id(55,object_id);
    memcpy(ps,&p,sizeof p); memcpy(qs,&q,sizeof q);
    assert(outcome_lifecycle_dispose(s,&w.base.pins,&p,&q,&w.base.trace)==CONTRA);
    assert(!memcmp(ps,&p,sizeof p) && !memcmp(qs,&q,sizeof q));
    assert(!memcmp(ws,&w,sizeof w) && !memcmp(as,a,sizeof *a) && !memcmp(bs,b,sizeof *b) && !memcmp(ss,&second,sizeof second));
    assert(!memcmp(ins,&in,sizeof in)); check_arrays(a,&aa); check_arrays(b,&bb);
    assert(ac==alloc_calls && fc==free_calls);
    a->ticket=own_ticket;
    /* Same object remains bound after the actual no-fail handoff. */
    proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,1,own_ticket);
    p.registry.rows[0].binding.object=id(55,object_id); q.expected.object=id(55,object_id);
    assert(outcome_lifecycle_handoff(s,&w.receiver,&w.base.pins,&p,&q)==OK);
    assert(w.receiver.slot.object==a && a->ticket==4 && !s->object);
    assert(outcome_owner_check_outcome(a,&row)==OK && w.base.ledger.rows[row].instance==a);
    proof(&p,&q,SYNTHETIC_PROOF_RELEASE,true,1,4);
    p.registry.rows[0].binding.object=id(55,object_id); q.expected.object=id(55,object_id);
    if(reverse) w.base.neighbor=NULL;
    assert(outcome_lifecycle_dispose(&w.receiver.slot,&w.base.pins,&p,&q,&w.base.trace)==OK);
    assert(!w.base.ledger.rows[row].ticket && !w.base.ledger.rows[row].instance);
    assert(outcome_owner_check_outcome(b,&row)==OK && w.base.ledger.rows[row].instance==b);
    cleanup(&w); watched_ledger=NULL;
    printf("OWN-PAIR-%s=PASS\n",reverse?"BA":"AB");
}
static void check_rows(void)
{
    world w; outcome_lifecycle_slot second; bind_pair(&w,&second);
    size_t a=OUTCOME_OWNER_ROWS,b=OUTCOME_OWNER_ROWS;
    assert(outcome_owner_check_outcome(w.source.object,&a)==OK);
    assert(outcome_owner_check_outcome(second.object,&b)==OK);
    outcome_owner_row saved=w.base.ledger.rows[b];
    w.base.ledger.rows[b].instance=w.base.ledger.rows[a].instance;
    assert(outcome_owner_check_context(&w.base.c,&w.base.c.value.request)==CONTRA);
    w.base.ledger.rows[b].instance=NULL;
    assert(outcome_owner_check_context(&w.base.c,&w.base.c.value.request)==CONTRA);
    w.base.ledger.rows[b]=saved;
    assert(outcome_owner_dispose_draft(&w.base.neighbor,&w.base.trace)==OK);
    assert(!w.base.ledger.rows[b].instance && !w.base.ledger.rows[b].ticket);
    w.base.ledger.rows[b].instance=w.source.object;
    assert(outcome_owner_check_context(&w.base.c,&w.base.c.value.request)==CONTRA);
    w.base.ledger.rows[b]=(outcome_owner_row){0};
    for(unsigned fail=1;fail<=4;++fail) {
        outcome_owner_outcome *extra=NULL; outcome_owner_trace trace={.fail_at=fail};
        fwk_mem_outcome_limits limits={1,1,1,65536};
        uint64_t serial=w.base.ledger.serial;
        assert(outcome_owner_prepare(&w.base.c,&w.base.c.value.request,0,&limits,&extra,&trace)==NOMEM);
        assert(!extra && !w.base.ledger.rows[b].instance && !w.base.ledger.rows[b].ticket);
        assert(w.base.ledger.serial==serial+1 && w.base.c.value.owned_outcomes==1);
        assert(w.base.ledger.rows[a].instance==w.source.object && outcome_owner_check_outcome(w.source.object,&a)==OK);
    }
    cleanup(&w); watched_ledger=NULL; puts("OWN-ROWS-ROLLBACK=PASS");
}
int main(void)
{
    check_pair(false); check_pair(true); check_rows();
    assert(alloc_calls==free_calls);
    printf("OWN-ALLOC-FREE=%u/%u PASS\n",alloc_calls,free_calls);
    puts("OWNERSHIP_SCOPED=PASS"); return 0;
}
