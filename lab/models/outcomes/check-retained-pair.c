/* Supplemental synthetic-only retained boundary qualification. */
#define main inherited_lifecycle_main
#define __wrap_malloc inherited_wrap_malloc
#define __wrap_free inherited_wrap_free
#include "check-lifecycle.c"
#undef main
#undef __wrap_malloc
#undef __wrap_free

static const outcome_owner_ledger *watch;
void *__wrap_malloc(size_t n) { return inherited_wrap_malloc(n); }
void __wrap_free(void *p) {
    if(p && watch) for(size_t i=0;i<OUTCOME_OWNER_ROWS;++i)
        assert(watch->rows[i].instance!=(const void *)p);
    inherited_wrap_free(p);
}

/* Fixture identities are independently specified, not extracted from tested objects. */
static void pair_proof(outcome_lifecycle_proof *p,synthetic_proof_query *q,synthetic_proof_role role,
                       unsigned which,unsigned receiver,uint64_t ticket) {
    proof(p,q,role,role==SYNTHETIC_PROOF_RELEASE,role==SYNTHETIC_PROOF_ACTIVATE?0:1,ticket);
    synthetic_proof_binding *b=&p->registry.rows[0].binding;
    b->object=id(55,which+1);
    if(role==SYNTHETIC_PROOF_HANDOFF) b->to=id(22,receiver);
    if(role==SYNTHETIC_PROOF_RELEASE) b->from=id(22,receiver);
    if(which && role!=SYNTHETIC_PROOF_ACTIVATE) {
        p->members[0]=(fwk_mem_membership_entry){.key={.owner_namespace={id(40,2)},.record={id(9,2)}},
            .backing={.object={.pool={id(33,1)},.object={id(33,2)}},.ticket={id(33,2)}}};
        memcpy(p->backing_content[0].bytes,payloads[PRESERVATION],8);
    }
    q->expected=*b;
    assert(synthetic_proof_registry_validate(&p->registry)==SYNTHETIC_PROOF_OK);
}

static void run_pair(bool shared,unsigned victim,unsigned first) {
    world w; world_init(&w,1,1); watch=&w.base.ledger;
    assert(outcome_owner_dispose_draft(&w.base.neighbor,&w.base.trace)==OK);
    outcome_lifecycle_slot source[2]={w.source,{.identity=id(55,2)}};
    w.source=(outcome_lifecycle_slot){0};
    const fwk_mem_outcome_limits limits={1,0,1,65536};
    assert(outcome_owner_prepare(&w.base.c,&w.base.c.value.request,0,&limits,&source[1].object,&w.base.trace)==OK);
    outcome_owner_context extra=context(&w.base.ledger,4); extra.value.request=key(1);
    outcome_lifecycle_receiver receiver[2]={{.context=&w.receiver_context,.reserved=true},
        {.context=shared?&w.receiver_context:&extra,.reserved=true}};
    outcome_owner_outcome *objects[2]={source[0].object,source[1].object};
    size_t rows[2]={OUTCOME_OWNER_ROWS,OUTCOME_OWNER_ROWS};
    for(unsigned i=0;i<2;++i) {
        outcome_lifecycle_proof p; synthetic_proof_query q;
        assert(objects[i]->ticket==i+2 && outcome_owner_check_outcome(objects[i],&rows[i])==OK);
        pair_proof(&p,&q,SYNTHETIC_PROOF_ACTIVATE,i,shared?3:3+i,i+2);
        assert(outcome_lifecycle_activate(&source[i],&p,&q)==OK);
        admission_submission in=submit(i+1,i?PRESERVATION:REPORT,1);
        fwk_mem_admission_receipt receipt;
        assert(admission_admit(objects[i],&w.base.env,&in,false,&receipt)==OK && receipt.membership_inserted);
    }
    assert(rows[0]!=rows[1]);
    for(unsigned i=0;i<2;++i) {
        outcome_lifecycle_proof p; synthetic_proof_query q;
        pair_proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,i,shared?3:3+i,i+2);
        assert(outcome_lifecycle_handoff(&source[i],&receiver[i],&w.base.pins,&p,&q)==OK);
        assert(!source[i].object && receiver[i].slot.object==objects[i]);
        assert(objects[i]->life==FWK_MEM_RETAINED && objects[i]->ticket==i+4);
        assert(w.base.ledger.rows[rows[i]].instance==objects[i]);
    }
    assert(!w.base.c.value.owned_outcomes && w.receiver_context.value.owned_outcomes==(shared?2u:1u));
    assert(extra.value.owned_outcomes==(shared?0u:1u));
    assert(w.base.ledger.serial==5 && w.base.ledger.held.slots==2);
    assert(w.base.ledger.rows[rows[0]].credit.object_bytes==w.base.ledger.rows[rows[1]].credit.object_bytes);
    for(unsigned i=0;i<2;++i) {
        fwk_mem_stored_fact fact; size_t row=OUTCOME_OWNER_ROWS;
        assert(outcome_owner_check_outcome(objects[i],&row)==OK && row==rows[i]);
        assert(admission_at(objects[i],FWK_MEM_DETAIL_REQUIRED,0,&fact)==OK);
    }
    /* Valid live allocations; check rejection of inconsistent reservation identity. */
    const unsigned other=1-victim;
    outcome_owner_outcome *o=objects[victim]; const uint64_t original=4+victim;
    o->ticket=4+other;
    unsigned char ws[sizeof w],es[sizeof extra],rs[sizeof receiver],os[2][sizeof(outcome_owner_outcome)];
    array_snapshot arrays[2];
    memcpy(ws,&w,sizeof w); memcpy(es,&extra,sizeof extra); memcpy(rs,receiver,sizeof receiver);
    for(unsigned i=0;i<2;++i) { memcpy(os[i],objects[i],sizeof *objects[i]); save_arrays(objects[i],&arrays[i]); }
    const unsigned a=alloc_calls,f=free_calls;
    size_t row=OUTCOME_OWNER_ROWS;
    assert(outcome_owner_check_outcome(o,&row)==CONTRA && row==OUTCOME_OWNER_ROWS);
    for(unsigned u=0;u<2;++u) {
        admission_submission in=submit(victim+1,victim?PRESERVATION:REPORT,u?0:2);
        fwk_mem_admission_receipt receipt;
        assert(admission_admit(o,&w.base.env,&in,u!=0,&receipt)==CONTRA);
        assert(receipt.disposition==NOTADM && receipt.escalation_required && !receipt.cursor_advanced &&
               !receipt.membership_inserted && !receipt.facts_folded && !receipt.detail_appended);
    }
    fwk_mem_stored_fact fact;
    assert(admission_at(o,FWK_MEM_DETAIL_REQUIRED,0,&fact)==CONTRA && fact.order==FWK_MEM_RECORD_ORDER_INVALID);
    outcome_lifecycle_proof p; synthetic_proof_query q; pair_proof(&p,&q,SYNTHETIC_PROOF_RELEASE,victim,shared?3:3+victim,original);
    unsigned char ps[sizeof p],qs[sizeof q]; memcpy(ps,&p,sizeof p); memcpy(qs,&q,sizeof q);
    assert(outcome_lifecycle_activate(&receiver[victim].slot,&p,&q)==CONTRA);
    assert(outcome_lifecycle_handoff(&receiver[victim].slot,&w.receiver,&w.base.pins,&p,&q)==CONTRA);
    assert(outcome_lifecycle_dispose(&receiver[victim].slot,&w.base.pins,&p,&q,&w.base.trace)==CONTRA);
    assert(!memcmp(ps,&p,sizeof p) && !memcmp(qs,&q,sizeof q));
    assert(!memcmp(ws,&w,sizeof w) && !memcmp(es,&extra,sizeof extra) && !memcmp(rs,receiver,sizeof receiver));
    for(unsigned i=0;i<2;++i) { assert(!memcmp(os[i],objects[i],sizeof *objects[i])); check_arrays(objects[i],&arrays[i]); }
    assert(alloc_calls==a && free_calls==f);
    o->ticket=original;
    memcpy(os[victim],o,sizeof *o);
    /* A genuine, independently bound proof for the other owner is not sufficient. */
    pair_proof(&p,&q,SYNTHETIC_PROOF_RELEASE,other,shared?3:3+other,4+other);
    memcpy(ps,&p,sizeof p); memcpy(qs,&q,sizeof q);
    assert(outcome_lifecycle_dispose(&receiver[victim].slot,&w.base.pins,&p,&q,&w.base.trace)==MISMATCH);
    assert(!memcmp(ps,&p,sizeof p) && !memcmp(qs,&q,sizeof q));
    assert(!memcmp(ws,&w,sizeof w) && !memcmp(es,&extra,sizeof extra) && !memcmp(rs,receiver,sizeof receiver));
    for(unsigned i=0;i<2;++i) { assert(!memcmp(os[i],objects[i],sizeof *objects[i])); check_arrays(objects[i],&arrays[i]); }
    assert(alloc_calls==a && free_calls==f);
    /* Correct current identity, but already-consumed independent authority. */
    pair_proof(&p,&q,SYNTHETIC_PROOF_RELEASE,victim,shared?3:3+victim,original);
    p.registry.rows[0].consumed=true;
    memcpy(ps,&p,sizeof p); memcpy(qs,&q,sizeof q);
    assert(outcome_lifecycle_dispose(&receiver[victim].slot,&w.base.pins,&p,&q,&w.base.trace)==STALE);
    assert(!memcmp(ps,&p,sizeof p) && !memcmp(qs,&q,sizeof q));
    assert(!memcmp(ws,&w,sizeof w) && !memcmp(es,&extra,sizeof extra) && !memcmp(rs,receiver,sizeof receiver));
    for(unsigned i=0;i<2;++i) { assert(!memcmp(os[i],objects[i],sizeof *objects[i])); check_arrays(objects[i],&arrays[i]); }
    assert(alloc_calls==a && free_calls==f);
    /* Release either owner first; independently verify the surviving owner and pin. */
    const unsigned survivor=1-first;
    unsigned char neighbor[sizeof(outcome_owner_outcome)]; array_snapshot neighbor_arrays;
    memcpy(neighbor,objects[survivor],sizeof neighbor); save_arrays(objects[survivor],&neighbor_arrays);
    unsigned char neighbor_row[sizeof(outcome_owner_row)]; memcpy(neighbor_row,&w.base.ledger.rows[rows[survivor]],sizeof neighbor_row);
    const size_t credit=w.base.ledger.rows[rows[survivor]].credit.object_bytes;
    pair_proof(&p,&q,SYNTHETIC_PROOF_RELEASE,first,shared?3:3+first,4+first);
    assert(outcome_lifecycle_dispose(&receiver[first].slot,&w.base.pins,&p,&q,&w.base.trace)==OK && p.registry.rows[0].consumed);
    objects[first]=NULL;
    assert(!receiver[first].slot.object && !w.base.ledger.rows[rows[first]].ticket && !w.base.ledger.rows[rows[first]].instance);
    assert(w.base.ledger.held.slots==1 && w.base.ledger.held.object_bytes==credit && w.base.ledger.serial==5);
    assert(!memcmp(neighbor_row,&w.base.ledger.rows[rows[survivor]],sizeof neighbor_row));
    assert(!memcmp(neighbor,objects[survivor],sizeof neighbor)); check_arrays(objects[survivor],&neighbor_arrays);
    assert(!w.base.pins.objects[first].pins && w.base.pins.objects[survivor].pins==1);
    fwk_mem_view v; assert(backing_pin_view(&w.base.pins,objects[survivor]->membership[0].backing,(fwk_mem_slice){0,8},&v)==OK);
    assert(v.length==8 && !memcmp(v.data,payloads[survivor?PRESERVATION:REPORT],8));
    assert(admission_at(objects[survivor],FWK_MEM_DETAIL_REQUIRED,0,&fact)==OK);
    row=OUTCOME_OWNER_ROWS; assert(outcome_owner_check_outcome(objects[survivor],&row)==OK && row==rows[survivor]);
    assert(w.receiver_context.value.owned_outcomes==(shared||survivor==0?1u:0u));
    assert(extra.value.owned_outcomes==(!shared&&survivor==1?1u:0u));
    pair_proof(&p,&q,SYNTHETIC_PROOF_RELEASE,survivor,shared?3:3+survivor,4+survivor);
    assert(outcome_lifecycle_dispose(&receiver[survivor].slot,&w.base.pins,&p,&q,&w.base.trace)==OK);
    objects[survivor]=NULL;
    assert(!w.base.ledger.held.slots && !w.base.ledger.held.object_bytes && w.base.ledger.serial==5);
    assert(!w.receiver_context.value.owned_outcomes && !extra.value.owned_outcomes);
    for(unsigned i=0;i<2;++i) {
        assert(!w.base.ledger.rows[rows[i]].ticket && !w.base.ledger.rows[rows[i]].instance);
        assert(!w.base.pins.objects[i].pins);
        assert(backing_pin_retire(&w.base.pins,w.base.env.backing[i])==OK);
        assert(backing_pin_reclaim(&w.base.pins,w.base.env.backing[i],true)==OK);
    }
    assert(w.base.pins.allocations==w.base.pins.frees); watch=NULL;
    printf("R3-PAIR context=%s direction=%u first_release=%u PASS\n",shared?"shared":"separate",victim,first);
}
int main(void) {
    for(unsigned shared=0;shared<2;++shared) for(unsigned direction=0;direction<2;++direction)
        for(unsigned first=0;first<2;++first) run_pair(shared!=0,direction,first);
    assert(alloc_calls==free_calls);
    printf("R3-ALLOC-FREE=%u/%u PASS\n",alloc_calls,free_calls);
    return 0;
}
