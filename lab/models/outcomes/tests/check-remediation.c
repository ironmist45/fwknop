/* Reuse accepted fixture setup, not a new implementation of the models. */
#define main previous_lifecycle_main
#include "check-lifecycle.c"
#undef main

/* 4 independent faults; precedence is the observed/proposed local contract,
 * not a claim that all multi-error precedence is frozen. */
static void move_matrix(void)
{
    for (unsigned mask=0;mask<16;++mask) {
        world w; world_init(&w,1,2); lost_detail(&w);
        outcome_lifecycle_proof p; synthetic_proof_query q; proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2);
        if (mask&1) w.receiver.reserved=false;
        if (mask&2) w.base.ledger.serial=UINT64_MAX;
        if (mask&4) p.registry.owners[0].current_revision=2;
        if (mask&8) {
            w.source.object->membership[1].backing.ticket.value.serial=99;
            p.members[1].backing.ticket.value.serial=99;
        }
        const fwk_mem_status expected=(mask&1)?LIMIT:(mask&2)?OVERFLOW:(mask&4)?STALE:(mask&8)?CONTRA:OK;
        if (mask) {
            reject_move(&w,&p,&q,expected);
            /* Restore synthetic corruption only; no issued serial is rewound. */
            if (mask&8) w.source.object->membership[1].backing.ticket.value.serial=2;
        } else {
            outcome_owner_outcome *original=w.source.object;
            unsigned char before[sizeof w.base.pins]; memcpy(before,&w.base.pins,sizeof before);
            unsigned a=alloc_calls,f=free_calls;
            assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK);
            assert(w.receiver.slot.object==original && !w.source.object && original->ticket==3);
            assert(!memcmp(before,&w.base.pins,sizeof before) && alloc_calls==a && free_calls==f);
        }
        cleanup(&w);
        printf("MOVE mask=%u status=%d PASS\n",mask,(int)expected);
    }
}
static void dispose_matrix(void)
{
    for (unsigned mask=0;mask<8;++mask) {
        world w; world_init(&w,1,2); lost_detail(&w);
        outcome_lifecycle_proof p; synthetic_proof_query q; proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2);
        assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK);
        proof(&p,&q,SYNTHETIC_PROOF_RELEASE,true,2,3);
        if(mask&1) q.expected.reservation.ticket.value.serial=2;
        if(mask&2) p.registry.owners[0].current_revision=2;
        if(mask&4) {
            w.receiver.slot.object->membership[1].backing.ticket.value.serial=99;
            p.members[1].backing.ticket.value.serial=99;
        }
        const fwk_mem_status expected=(mask&1)?MISMATCH:(mask&2)?STALE:(mask&4)?CONTRA:OK;
        if(mask) {
            reject_dispose(&w,&w.receiver.slot,&p,&q,expected);
            if(mask&4) w.receiver.slot.object->membership[1].backing.ticket.value.serial=2;
        } else {
            unsigned a=alloc_calls,f=free_calls;
            assert(outcome_lifecycle_dispose(&w.receiver.slot,&w.base.pins,&p,&q,&w.base.trace)==OK);
            assert(!w.receiver.slot.object && p.registry.rows[0].consumed && alloc_calls==a && free_calls==f+3);
            assert(!w.base.pins.objects[0].pins && !w.base.pins.objects[1].pins);
        }
        cleanup(&w);
        printf("DISPOSE mask=%u status=%d PASS\n",mask,(int)expected);
    }
}
/* All expectations are literal; never ask shared preflight for the oracle. */
static void reject_admission_unchanged(world *w,admission_submission a,fwk_mem_status want,bool unordered)
{
    outcome_owner_outcome *o=w->source.object?w->source.object:w->receiver.slot.object;
    unsigned char before[sizeof *w],core[sizeof *o],input[sizeof a];
    array_snapshot arrays; save_arrays(o,&arrays);
    memcpy(before,w,sizeof before); memcpy(core,o,sizeof core); memcpy(input,&a,sizeof a);
    unsigned ac=alloc_calls,fc=free_calls;
    fwk_mem_admission_receipt r={.cursor_advanced=true,.membership_inserted=true,.detail_appended=true,.facts_folded=true};
    assert(admission_admit(o,&w->base.env,&a,unordered,&r)==want);
    assert(r.disposition==NOTADM && r.escalation_required && !r.cursor_advanced && !r.membership_inserted && !r.detail_appended && !r.facts_folded);
    assert(!r.required_evidence_lost && !r.order_lost && r.trusted_cursor==0);
    assert(!memcmp(before,w,sizeof before) && !memcmp(core,o,sizeof core) && !memcmp(input,&a,sizeof a));
    check_arrays(o,&arrays); assert(alloc_calls==ac && free_calls==fc);
    fwk_mem_stored_fact out={.order=FWK_MEM_RECORD_ORDERED};
    assert(admission_at(o,FWK_MEM_DETAIL_REQUIRED,0,&out)==want && out.order==FWK_MEM_RECORD_ORDER_INVALID);
}
static void regressions(void)
{
    {
        world w; world_init(&w,1,2); activate(&w);
        w.base.c.value.request=key(99);
        reject_admission_unchanged(&w,submit(1,REPORT,1),MISMATCH,false);
        w.base.c.value.request=key(1); cleanup(&w);
        puts("GAP-C5-01 REJECTED PASS");
    }
    {
        world w; world_init(&w,1,2); activate(&w);
        w.source.object->ticket=99;
        reject_admission_unchanged(&w,submit(1,REPORT,1),STALE,false);
        w.source.object->ticket=2; cleanup(&w);
        puts("GAP-C5-02 REJECTED PASS");
    }
    {
        world w; world_init(&w,1,2); activate(&w);
        admission_submission a=submit(1,REPORT,1); fwk_mem_admission_receipt r;
        w.base.proofs.owners[0].runtime=(fwk_uuid){{99}};
        w.base.proofs.rows[0].binding.subject.runtime=(fwk_uuid){{99}};
        a.binding.subject.runtime=(fwk_uuid){{99}};
        assert(synthetic_proof_registry_validate(&w.base.proofs)==SYNTHETIC_PROOF_OK);
        unsigned char ledger[sizeof w.base.ledger],pins[sizeof w.base.pins],proofs[sizeof w.base.proofs];
        memcpy(ledger,&w.base.ledger,sizeof ledger); memcpy(pins,&w.base.pins,sizeof pins); memcpy(proofs,&w.base.proofs,sizeof proofs);
        unsigned ac=alloc_calls,fc=free_calls;
        assert(admission_admit(w.source.object,&w.base.env,&a,false,&r)==MISMATCH);
        assert(r.disposition==NOADM && !r.cursor_advanced && !r.membership_inserted && !r.facts_folded && !r.detail_appended);
        assert(r.required_evidence_lost && r.order_lost && r.escalation_required && r.trusted_cursor==0);
        assert(!w.source.object->summary.membership_used && !w.source.object->summary.required_used && !w.source.object->summary.ever_relevant_anomaly);
        assert(w.source.object->summary.causal.primary.kind==UNAVAILABLE);
        assert(!memcmp(ledger,&w.base.ledger,sizeof ledger) && !memcmp(pins,&w.base.pins,sizeof pins) && !memcmp(proofs,&w.base.proofs,sizeof proofs));
        assert(ac==alloc_calls && fc==free_calls); cleanup(&w);
        puts("GAP-C5-03 REJECTED PASS");
    }
    {
        world w; world_init(&w,1,2);
        assert(outcome_owner_dispose_draft(&w.base.neighbor,&w.base.trace)==OK);
        w.base.c.value.owned_outcomes=0;
        outcome_owner_outcome *extra=NULL; fwk_mem_outcome_limits l={.byte_limit=65536};
        unsigned char before[sizeof w],core[sizeof(outcome_owner_outcome)];
        memcpy(before,&w,sizeof before); memcpy(core,w.source.object,sizeof core);
        outcome_owner_trace trace={0}; unsigned ac=alloc_calls,fc=free_calls;
        assert(outcome_owner_prepare(&w.base.c,&w.base.c.value.request,0,&l,&extra,&trace)==CONTRA);
        assert(!extra && !trace.calls && !trace.allocs && !trace.frees && ac==alloc_calls && fc==free_calls);
        assert(!memcmp(before,&w,sizeof before) && !memcmp(core,w.source.object,sizeof core));
        w.base.c.value.owned_outcomes=1; cleanup(&w);
        puts("GAP-C5-04 REJECTED PASS");
    }
}
static void extra_controls(void)
{
    /* Actual lost-detail retained outcome, failure must preserve primary, pins, loss flags. */
    world w; world_init(&w,1,2); lost_detail(&w);
    outcome_lifecycle_proof p; synthetic_proof_query q; proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,2,2);
    assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK);
    outcome_owner_outcome *o=w.receiver.slot.object;
    w.receiver_context.value.owned_outcomes=0;
    reject_admission_unchanged(&w,submit(2,PRESERVATION,0),CONTRA,true);
    w.receiver_context.value.state=FWK_MEM_CONTEXT_DRAINING;
    assert(outcome_lifecycle_close(&w.receiver_context,0)==CONTRA);
    w.receiver_context.value.owned_outcomes=1;
    w.receiver_context.value.state=FWK_MEM_CONTEXT_OPEN;
    /* A mismatched typed credit with internally balanced totals must not pass. */
    w.base.ledger.rows[1].credit.slots=0; --w.base.ledger.held.slots;
    reject_admission_unchanged(&w,submit(2,PRESERVATION,0),CONTRA,true);
    w.base.ledger.rows[1].credit.slots=1; ++w.base.ledger.held.slots;
    ++o->layout.total_bytes;
    /* layout total altered, component extents untouched. */
    reject_admission_unchanged(&w,submit(2,PRESERVATION,0),CONTRA,true);
    --o->layout.total_bytes;
    /* Valid post-handoff duplicate after all probes. */
    fwk_mem_admission_receipt r; admission_submission a=submit(2,PRESERVATION,0);
    assert(admission_admit(o,&w.base.env,&a,true,&r)==OK && r.disposition==DUP && !r.facts_folded);
    cleanup(&w);
    puts("EXTRA_OWNER_BOUNDARY=PASS");
}
static void emergency(void)
{
    world w; world_init(&w,1,2); activate(&w);
    /* Independent fixed expectation, not copied from corrupted context or submitted record. */
    admission_emergency x={.expected=key(1),.runtime={{23}},.scope={id(5,1)}};
    w.base.c.value.request=key(99);
    admission_submission a=submit(2,PRESERVATION,1);
    reject_admission_unchanged(&w,a,MISMATCH,false);
    unsigned char before[sizeof w],core[sizeof(outcome_owner_outcome)];
    memcpy(before,&w,sizeof before); memcpy(core,w.source.object,sizeof core);
    unsigned ac=alloc_calls,fc=free_calls;
    admission_submission bad=a; bad.fact.known_goal_unmet=true;
    assert(admission_emergency_retain(&x,&w.base.env,&bad)==MISMATCH);
    assert(x.ownership_unresolved && x.stop_requested && !x.ever_preservation_violation && !x.ever_goal_unmet);
    bad=a; bad.binding.subject.runtime=(fwk_uuid){{99}};
    assert(admission_emergency_retain(&x,&w.base.env,&bad)==MISMATCH && !x.ever_preservation_violation);
    assert(admission_emergency_retain(&x,&w.base.env,&a)==OK && x.ever_preservation_violation);
    unsigned char saved[sizeof x]; memcpy(saved,&x,sizeof saved);
    assert(admission_emergency_retain(&x,&w.base.env,&a)==OK && !memcmp(saved,&x,sizeof saved));
    bad=a; bad.fact.event.key=key(99);
    assert(admission_emergency_retain(&x,&w.base.env,&bad)==MISMATCH && !memcmp(saved,&x,sizeof saved));
    assert(!memcmp(before,&w,sizeof before) && !memcmp(core,w.source.object,sizeof core) && ac==alloc_calls && fc==free_calls);
    w.base.c.value.request=key(1); cleanup(&w);
    puts("EMERGENCY_MONOTONIC=PASS");
}
int main(void)
{
    move_matrix(); dispose_matrix(); regressions(); extra_controls(); emergency();
    assert(alloc_calls==free_calls);
    printf("ALLOC_FREE=%u/%u\n",alloc_calls,free_calls);
    puts("CROSS_MATRIX=24/24 PASS; REGRESSIONS=4/4 PASS");
    puts("STATUS=REMEDIATION_MODEL_PASS");
    return 0;
}
