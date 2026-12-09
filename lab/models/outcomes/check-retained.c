/* Independent R.2 test-only oracle: normal handoff, retained reads, stale proof.
 * Fixture construction is inherited, expectations for this trace are explicit. */
#define main inherited_lifecycle_main
#include "check-lifecycle.c"
#undef main
int main(void)
{
    world w;
    world_init(&w,1,2);
    activate(&w);
    outcome_owner_outcome *owner=w.source.object;
    size_t index=OUTCOME_OWNER_ROWS;
    assert(outcome_owner_check_outcome(owner,&index)==OK);
    assert(w.base.ledger.rows[index].instance==owner);
    admission_submission in=submit(1,REPORT,1);
    fwk_mem_admission_receipt receipt;
    assert(admission_admit(owner,&w.base.env,&in,false,&receipt)==OK);
    outcome_lifecycle_proof p;
    synthetic_proof_query q;
    proof(&p,&q,SYNTHETIC_PROOF_HANDOFF,false,1,2);
    assert(outcome_lifecycle_handoff(&w.source,&w.receiver,&w.base.pins,&p,&q)==OK);
    assert(!w.source.object && w.receiver.slot.object==owner);
    assert(owner->life==FWK_MEM_RETAINED && owner->ticket==3);
    assert(w.base.ledger.rows[index].instance==owner);
    assert(w.base.ledger.rows[index].ticket==3);
    assert(!w.base.c.value.owned_outcomes && w.receiver_context.value.owned_outcomes==1);
    fwk_mem_stored_fact fact;
    assert(admission_at(owner,FWK_MEM_DETAIL_REQUIRED,0,&fact)==OK);
    /* A detached value snapshot is readable memory but is not a registered owner. */
    const outcome_owner_outcome snapshot=*owner;
    size_t unbound=OUTCOME_OWNER_ROWS;
    assert(outcome_owner_check_outcome(&snapshot,&unbound)==CONTRA && unbound==OUTCOME_OWNER_ROWS);
    assert(admission_at(&snapshot,FWK_MEM_DETAIL_REQUIRED,0,&fact)==CONTRA);
    proof(&p,&q,SYNTHETIC_PROOF_RELEASE,true,1,2);
    reject_dispose(&w,&w.receiver.slot,&p,&q,MISMATCH);
    assert(admission_at(owner,FWK_MEM_DETAIL_REQUIRED,0,&fact)==OK);
    proof(&p,&q,SYNTHETIC_PROOF_RELEASE,true,1,3);
    assert(outcome_lifecycle_dispose(&w.receiver.slot,&w.base.pins,&p,&q,&w.base.trace)==OK);
    assert(!w.base.ledger.rows[index].ticket && !w.base.ledger.rows[index].instance);
    assert(!w.receiver.slot.object && !w.receiver_context.value.owned_outcomes);
    assert(w.base.ledger.held.slots==1);
    cleanup(&w);
    assert(alloc_calls==free_calls);
    printf("R2-RETAINED-SNAPSHOT=PASS; ALLOC_FREE=%u/%u\n",alloc_calls,free_calls);
    return 0;
}
