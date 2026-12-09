#include "lifecycle-model.h"
#include <stdlib.h>
#include <string.h>

static bool uuid_eq(fwk_uuid a,fwk_uuid b) { return memcmp(a.bytes,b.bytes,16)==0; }
static bool id_eq(fwk_id a,fwk_id b) { return a.serial==b.serial && uuid_eq(a.incarnation,b.incarnation); }
static bool id_valid(fwk_id a) { return a.serial && !uuid_eq(a.incarnation,(fwk_uuid){{0}}); }
static bool key_eq(fwk_ev_outcome_key a,fwk_ev_outcome_key b) {
    return id_eq(a.request.value,b.request.value) && id_eq(a.generation.value,b.generation.value) && uuid_eq(a.owner.value,b.owner.value);
}
static bool pin_eq(fwk_mem_pin a,fwk_mem_pin b) {
    return id_eq(a.object.pool.value,b.object.pool.value) && id_eq(a.object.object.value,b.object.object.value) && id_eq(a.ticket.value,b.ticket.value);
}
static bool member_eq(fwk_mem_membership_entry a,fwk_mem_membership_entry b) {
    return id_eq(a.key.owner_namespace.value,b.key.owner_namespace.value) && id_eq(a.key.record.value,b.key.record.value) && pin_eq(a.backing,b.backing);
}
static fwk_mem_status owner_row(const outcome_lifecycle_slot *slot,size_t *row) {
    if(!slot || !slot->object || !id_valid(slot->identity)) return FWK_MEM_INVALID;
    return outcome_owner_check_outcome(slot->object,row);
}
static fwk_mem_status authorize(const outcome_lifecycle_slot *s,const outcome_owner_context *to,const outcome_lifecycle_proof *p,const synthetic_proof_query *q,synthetic_proof_role role,synthetic_proof_purpose purpose,outcome_lifecycle_proof *next) {
    if(!p || !q) return FWK_MEM_INVALID;
    const outcome_owner_outcome *o=s->object; const outcome_owner_context *c=o->context; const synthetic_proof_binding *b=&q->expected;
    fwk_id ticket={.incarnation=c->value.pool.value.incarnation,.serial=o->ticket};
    if(q->mode!=SYNTHETIC_PROOF_CURRENT || b->role!=role || b->purpose!=purpose || !id_eq(b->object,s->identity) ||
        !id_eq(b->from,c->value.owner.instance) || !id_eq(b->to,to?to->value.owner.instance:(fwk_id){0}) ||
        !id_eq(b->reservation.pool.value,c->value.pool.value) || !id_eq(b->reservation.ticket.value,ticket) ||
        !key_eq(b->subject.outcome,o->summary.causal.key) || !uuid_eq(b->subject.runtime,c->value.runtime_epoch.value)) return FWK_MEM_MISMATCH;
    if(p->count!=o->summary.membership_used || p->count>BACKING_PIN_TICKETS || p->count>o->limits.membership_entries || (p->count && !o->membership)) return FWK_MEM_MISMATCH;
    for(size_t i=0;i<p->count;++i) if(!member_eq(p->members[i],o->membership[i])) return FWK_MEM_MISMATCH;
    *next=*p; synthetic_proof_result result;
    switch(synthetic_proof_consume(&next->registry,q,&result)) {
    case SYNTHETIC_PROOF_OK: return FWK_MEM_OK;
    case SYNTHETIC_PROOF_STALE: case SYNTHETIC_PROOF_CONSUMED: case SYNTHETIC_PROOF_MISSING: return FWK_MEM_STALE;
    case SYNTHETIC_PROOF_MISMATCH: return FWK_MEM_MISMATCH;
    case SYNTHETIC_PROOF_CONFLICT: return FWK_MEM_CONTRADICTION;
    default: return FWK_MEM_INVALID;
    }
}
/* Stage releases on a bounded registry value copy. No frees occur in backing_pin_release.
 * The live registry is unchanged until the no-fail serialized commit. */
static fwk_mem_status stage_pins(const outcome_owner_outcome *o,const backing_pin_registry *pins,const outcome_lifecycle_proof *proof,backing_pin_registry *next) {
    if(!pins || o->summary.membership_used>BACKING_PIN_TICKETS || o->summary.membership_used>o->limits.membership_entries ||
       (o->summary.membership_used && !o->membership)) return FWK_MEM_CONTRADICTION;
    *next=*pins;
    if(!proof || proof->count!=o->summary.membership_used) return FWK_MEM_MISMATCH;
    for(size_t i=0;i<o->summary.membership_used;++i) {
        fwk_mem_pin copy=o->membership[i].backing;
        const synthetic_proof_content *expected=&proof->backing_content[i];
        fwk_mem_view v;
        if(!expected->length || expected->length>SYNTHETIC_PROOF_BYTES ||
           backing_pin_view(next,copy,(fwk_mem_slice){0,expected->length},&v)!=FWK_MEM_OK ||
           v.length!=expected->length || memcmp(v.data,expected->bytes,v.length)!=0 ||
           backing_pin_view(next,copy,(fwk_mem_slice){expected->length,1},&v)!=FWK_MEM_INVALID)
            return FWK_MEM_CONTRADICTION;
        if(backing_pin_release(next,&copy)!=FWK_MEM_OK) return FWK_MEM_CONTRADICTION;
    }
    return FWK_MEM_OK;
}
fwk_mem_status outcome_lifecycle_activate(outcome_lifecycle_slot *s,outcome_lifecycle_proof *p,const synthetic_proof_query *q) {
    size_t row; fwk_mem_status st=owner_row(s,&row); if(st!=FWK_MEM_OK) return st;
    if(s->object->life!=FWK_MEM_DRAFT || s->object->context->value.state!=FWK_MEM_CONTEXT_OPEN) return FWK_MEM_BUSY;
    if(s->object->summary.membership_used || s->object->summary.required_used || s->object->summary.diagnostic_used || s->object->summary.causal.last_sequence) return FWK_MEM_CONTRADICTION;
    outcome_lifecycle_proof next; st=authorize(s,NULL,p,q,SYNTHETIC_PROOF_ACTIVATE,SYNTHETIC_PROOF_LIVE_BINDING,&next); if(st!=FWK_MEM_OK) return st;
    *p=next; s->object->life=FWK_MEM_LIVE; return FWK_MEM_OK;
}
fwk_mem_status outcome_lifecycle_handoff(outcome_lifecycle_slot *s,outcome_lifecycle_receiver *r,backing_pin_registry *pins,outcome_lifecycle_proof *p,const synthetic_proof_query *q) {
    size_t row; fwk_mem_status st=owner_row(s,&row); if(st!=FWK_MEM_OK) return st;
    outcome_owner_outcome *o=s->object; outcome_owner_context *from=o->context;
    if(o->life!=FWK_MEM_LIVE) return FWK_MEM_BUSY;
    if(!r || !r->context) return FWK_MEM_INVALID;
    st=outcome_owner_check_context(r->context,&o->summary.causal.key); if(st!=FWK_MEM_OK) return st;
    outcome_owner_context *to=r->context; outcome_owner_ledger *l=from->ledger;
    if(to->ledger!=l || !key_eq(to->value.request,o->summary.causal.key) || id_eq(from->value.owner.instance,to->value.owner.instance) || id_eq(from->value.id.value,to->value.id.value)) return FWK_MEM_MISMATCH;
    if(r->slot.object || !id_eq(r->slot.identity,(fwk_id){0})) return FWK_MEM_BUSY;
    if(!r->reserved) return FWK_MEM_LIMIT;
    if(l->serial==UINT64_MAX || to->value.owned_outcomes==SIZE_MAX) return FWK_MEM_OVERFLOW;
    outcome_lifecycle_proof next; st=authorize(s,to,p,q,SYNTHETIC_PROOF_HANDOFF,SYNTHETIC_PROOF_MOVE,&next); if(st!=FWK_MEM_OK) return st;
    backing_pin_registry scratch; st=stage_pins(o,pins,p,&scratch); if(st!=FWK_MEM_OK) return st;
    /* Commit: no call that may fail, no allocation, no pin acquisition/release. */
    *p=next;
    l->rows[row].ticket=++l->serial; l->rows[row].context=to->value.id;
    --from->value.owned_outcomes; ++to->value.owned_outcomes;
    o->ticket=l->serial; o->context=to; o->life=FWK_MEM_RETAINED;
    r->slot=*s; *s=(outcome_lifecycle_slot){0}; return FWK_MEM_OK;
}
fwk_mem_status outcome_lifecycle_dispose(outcome_lifecycle_slot *s,backing_pin_registry *pins,outcome_lifecycle_proof *p,const synthetic_proof_query *q,outcome_owner_trace *t) {
    if(!s || !t) return FWK_MEM_INVALID;
    if(!s->object) return !p && !q && id_eq(s->identity,(fwk_id){0})?FWK_MEM_OK:FWK_MEM_INVALID;
    size_t row; fwk_mem_status st=owner_row(s,&row); if(st!=FWK_MEM_OK) return st;
    outcome_owner_outcome *o=s->object;
    if(o->life==FWK_MEM_DRAFT) {
        if(p || q || o->summary.membership_used || o->summary.required_used || o->summary.diagnostic_used || o->summary.causal.last_sequence) return FWK_MEM_INVALID;
        st=outcome_owner_dispose_draft(&s->object,t); if(st==FWK_MEM_OK) *s=(outcome_lifecycle_slot){0}; return st;
    }
    if(o->life!=FWK_MEM_LIVE && o->life!=FWK_MEM_RETAINED) return FWK_MEM_INVALID;
    if(!p || !q) return FWK_MEM_BUSY;
    outcome_lifecycle_proof next; st=authorize(s,NULL,p,q,SYNTHETIC_PROOF_RELEASE,SYNTHETIC_PROOF_DISPOSE,&next); if(st!=FWK_MEM_OK) return st;
    backing_pin_registry scratch; st=stage_pins(o,pins,p,&scratch); if(st!=FWK_MEM_OK) return st;
    outcome_owner_context *c=o->context; outcome_owner_ledger *l=c->ledger; fwk_pe_credit credit=l->rows[row].credit;
    /* Commit: exact preflight pin release, proof consumption and reverse frees. */
    *p=next; *pins=scratch; *t=(outcome_owner_trace){0};
    void *parts[4]={o,o->required,o->diagnostic,o->membership};
    l->held.object_bytes-=credit.object_bytes; l->held.slots-=credit.slots;
    l->rows[row]=(outcome_owner_row){0}; --c->value.owned_outcomes;
    *s=(outcome_lifecycle_slot){0};
    for(unsigned i=4;i>0;--i) if(parts[i-1]) { t->freed[t->frees++]=i; free(parts[i-1]); }
    return FWK_MEM_OK;
}
fwk_mem_status outcome_lifecycle_close(outcome_owner_context *c,size_t external_dependencies) {
    if(!c) return FWK_MEM_INVALID;
    fwk_mem_status st=outcome_owner_check_context(c,&c->value.request); if(st!=FWK_MEM_OK) return st;
    if(c->value.state!=FWK_MEM_CONTEXT_DRAINING || c->value.owned_outcomes || external_dependencies) return FWK_MEM_BUSY;
    *c=(outcome_owner_context){0}; return FWK_MEM_OK;
}
