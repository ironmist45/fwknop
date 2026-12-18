#include "admission-model.h"
#include <string.h>

static bool uuid_eq(fwk_uuid a, fwk_uuid b) { return memcmp(a.bytes,b.bytes,16)==0; }
static bool id_valid(fwk_id a) { return a.serial && !uuid_eq(a.incarnation,(fwk_uuid){{0}}); }
static bool id_eq(fwk_id a,fwk_id b) { return a.serial==b.serial && uuid_eq(a.incarnation,b.incarnation); }
static bool key_eq(fwk_ev_outcome_key a,fwk_ev_outcome_key b)
{
    return id_eq(a.request.value,b.request.value) && id_eq(a.generation.value,b.generation.value) && uuid_eq(a.owner.value,b.owner.value);
}
static bool membership_eq(fwk_mem_membership_key a,fwk_mem_membership_key b)
{
    return id_eq(a.owner_namespace.value,b.owner_namespace.value) && id_eq(a.record.value,b.record.value);
}
void admission_increment(fwk_mem_counter *c)
{
    if (c->value==UINT64_MAX) c->saturated=true;
    else ++c->value;
}
static void loss(fwk_mem_outcome_summary *s)
{
    s->required_evidence_lost=true; s->causal.order_lost=true; s->fence_escalation_required=true;
    if (s->causal.primary.kind==FWK_EV_PRIMARY_NONE) {
        s->causal.primary.kind=FWK_EV_PRIMARY_ORDER_UNAVAILABLE;
        s->causal.primary.daemon_code=1;
    }
}
static void history(fwk_mem_outcome_summary *s,const fwk_mem_event_fact *f)
{
    s->ever_goal_unmet |= f->known_goal_unmet;
    s->ever_preservation_violation |= f->known_preservation_violation;
    s->ever_required_unresolved |= f->required_unresolved;
    s->ever_outstanding_obligation |= f->outstanding_obligation;
    s->ever_relevant_anomaly |= f->relevant_anomaly;
}
static fwk_mem_status finish(const outcome_owner_outcome *o,fwk_mem_admission_receipt *r,fwk_mem_status st)
{
    r->required_evidence_lost=o->summary.required_evidence_lost;
    r->order_lost=o->summary.causal.order_lost;
    r->escalation_required=o->summary.fence_escalation_required;
    r->trusted_cursor=o->summary.causal.last_sequence;
    return st;
}
static fwk_mem_status reject(outcome_owner_outcome *o,fwk_mem_admission_receipt *r,bool unordered,fwk_mem_status st)
{
    r->disposition=FWK_MEM_NOT_ADMITTED;
    if (!unordered) { loss(&o->summary); r->disposition=FWK_MEM_ORDER_LOST_NO_ADMISSION; }
    return finish(o,r,st);
}
static fwk_mem_status unavailable(outcome_owner_outcome *o,fwk_mem_admission_receipt *r,bool unordered,
                                  const fwk_mem_event_fact *f,bool verified)
{
    if (verified) { history(&o->summary,f); r->facts_folded=true; admission_increment(&o->summary.membership_miss_attempts); }
    loss(&o->summary);
    r->disposition=unordered?FWK_MEM_UNORDERED_LOSS:FWK_MEM_ORDER_LOST_NO_ADMISSION;
    return finish(o,r,FWK_MEM_LIMIT);
}
static fwk_mem_status shape(const fwk_mem_event_fact *f,bool unordered)
{
    if (f->event.kind<FWK_EV_EVENT_NEUTRAL || f->event.kind>FWK_EV_EVENT_EVIDENCE_LOSS ||
        f->cause<FWK_MEM_CAUSE_NONE || f->cause>FWK_MEM_CAUSE_EVIDENCE_LOSS ||
        !id_valid(f->event.record.value) || !id_valid(f->scope.value) ||
        (f->detail!=FWK_MEM_DETAIL_REQUIRED && f->detail!=FWK_MEM_DETAIL_DIAGNOSTIC_ONLY)) return FWK_MEM_INVALID;
    if (f->detail==FWK_MEM_DETAIL_DIAGNOSTIC_ONLY && (unordered || f->event.kind!=FWK_EV_EVENT_NEUTRAL ||
        f->cause!=FWK_MEM_CAUSE_NONE || f->known_goal_unmet || f->known_preservation_violation ||
        f->required_unresolved || f->outstanding_obligation || f->relevant_anomaly)) return FWK_MEM_CONTRADICTION;
    /* Scoped model only: proof-backed records cover these fixture fact kinds. */
    if (f->event.kind==FWK_EV_EVENT_NEUTRAL && (f->known_goal_unmet || f->known_preservation_violation ||
        f->required_unresolved || f->outstanding_obligation || f->relevant_anomaly)) return FWK_MEM_CONTRADICTION;
    return FWK_MEM_OK;
}
/* Payload is explicit synthetic canonical encoding, not a production wire schema.
 * Sequence excluded: the same fact may later be retained unordered. */
static synthetic_proof_content fact_content(const fwk_mem_event_fact *f)
{
    return (synthetic_proof_content){.length=8,.bytes={(unsigned char)f->event.kind,0,(unsigned char)f->detail,
        (unsigned char)f->cause,f->known_goal_unmet,f->known_preservation_violation,
        f->required_unresolved,(unsigned char)((f->outstanding_obligation?1:0)|(f->relevant_anomaly?2:0))}};
}
static fwk_mem_status proof_query(const admission_environment *e,const admission_submission *in,synthetic_proof_content content,fwk_uuid runtime,size_t *row)
{
    const fwk_mem_event_fact *f=&in->fact;
    synthetic_proof_query q={.expected=in->binding,.mode=SYNTHETIC_PROOF_HISTORICAL};
    if (!uuid_eq(q.expected.subject.runtime,runtime) || !id_eq(q.expected.key.record.value,f->event.record.value) ||
        !key_eq(q.expected.subject.outcome,f->event.key) || !id_eq(q.expected.subject.scope.value,f->scope.value)) return FWK_MEM_MISMATCH;
    /* Limit accepted purposes to fixture semantics, not general producer authority. */
    if ((f->known_preservation_violation && q.expected.purpose!=SYNTHETIC_PROOF_PRESERVATION) ||
        (f->known_goal_unmet && q.expected.purpose!=SYNTHETIC_PROOF_PREDICATE)) return FWK_MEM_MISMATCH;
    q.expected.content=content;
    synthetic_proof_result result;
    const synthetic_proof_status s=synthetic_proof_resolve(e->proofs,&q,&result);
    switch (s) {
    case SYNTHETIC_PROOF_OK: *row=result.row; return FWK_MEM_OK;
    case SYNTHETIC_PROOF_MISSING: case SYNTHETIC_PROOF_LIMIT: return FWK_MEM_LIMIT;
    case SYNTHETIC_PROOF_MISMATCH: return FWK_MEM_MISMATCH;
    case SYNTHETIC_PROOF_CONFLICT: return FWK_MEM_CONTRADICTION;
    default: return FWK_MEM_INVALID;
    }
}
static bool backing_matches(const backing_pin_registry *p,fwk_mem_pin pin,synthetic_proof_content content)
{
    fwk_mem_view v;
    /* Exact payload extent: a valid prefix is insufficient. */
    if (backing_pin_view(p,pin,(fwk_mem_slice){0,content.length},&v)!=FWK_MEM_OK ||
        v.length!=content.length || memcmp(v.data,content.bytes,content.length)!=0) return false;
    return backing_pin_view(p,pin,(fwk_mem_slice){content.length,1},&v)==FWK_MEM_INVALID;
}
fwk_mem_status admission_admit(outcome_owner_outcome *o,const admission_environment *e,const admission_submission *in,bool unordered,
                        fwk_mem_admission_receipt *r)
{
    if (!r) return FWK_MEM_INVALID;
    *r=(fwk_mem_admission_receipt){0};
    if (!o || !e || !e->pins || !e->proofs || !in ||
        (o->life!=FWK_MEM_LIVE && o->life!=FWK_MEM_RETAINED)) return FWK_MEM_INVALID;
    size_t owner_index=0;
    fwk_mem_status owner_status=outcome_owner_check_outcome(o,&owner_index);
    if (owner_status!=FWK_MEM_OK) {
        /* No claim about corrupt owner snapshot; caller must route to emergency owner. */
        r->disposition=FWK_MEM_NOT_ADMITTED;
        r->escalation_required=true;
        return owner_status;
    }
    fwk_mem_outcome_summary *s=&o->summary;
    const fwk_mem_event_fact *f=&in->fact;
    r->disposition=FWK_MEM_NOT_ADMITTED;
    if (!unordered && s->causal.order_lost) return finish(o,r,FWK_MEM_ORDER_LOST);
    if (unordered && (!s->causal.order_lost || f->event.sequence)) return finish(o,r,FWK_MEM_CONTRADICTION);
    if (!key_eq(f->event.key,s->causal.key)) return reject(o,r,unordered,FWK_MEM_MISMATCH);
    fwk_mem_status st=shape(f,unordered);
    if (st!=FWK_MEM_OK) return reject(o,r,unordered,st);
    if (!unordered && (s->causal.last_sequence==UINT64_MAX || f->event.sequence!=s->causal.last_sequence+1))
        return reject(o,r,false,FWK_MEM_CONTRADICTION);
    if (s->membership_used>o->limits.membership_entries || s->required_used>o->limits.required_events ||
        s->diagnostic_used>o->limits.diagnostic_events) return reject(o,r,unordered,FWK_MEM_CONTRADICTION);
    const bool required=f->detail==FWK_MEM_DETAIL_REQUIRED;
    if (required) {
        size_t row=0;
        synthetic_proof_content content=fact_content(f);
        st=proof_query(e,in,content,o->context->value.runtime_epoch.value,&row);
        if (st==FWK_MEM_LIMIT) return unavailable(o,r,unordered,f,false);
        if (st!=FWK_MEM_OK) return reject(o,r,unordered,st);
        for (size_t i=0;i<s->membership_used;++i) {
            if (!membership_eq(o->membership[i].key,in->binding.key)) continue;
            if (!backing_matches(e->pins,o->membership[i].backing,content)) return reject(o,r,unordered,FWK_MEM_CONTRADICTION);
            if (!unordered) return reject(o,r,false,FWK_MEM_CONTRADICTION);
            r->disposition=FWK_MEM_UNORDERED_DUPLICATE;
            return finish(o,r,FWK_MEM_OK);
        }
        if (s->membership_used==o->limits.membership_entries) return unavailable(o,r,unordered,f,true);
        fwk_mem_pin pin={0};
        st=backing_pin_acquire(e->pins,e->backing[row],&pin);
        if (st==FWK_MEM_LIMIT || st==FWK_MEM_STALE || st==FWK_MEM_BUSY || st==FWK_MEM_OVERFLOW)
            return unavailable(o,r,unordered,f,true);
        if (st!=FWK_MEM_OK) return reject(o,r,unordered,st);
        if (!backing_matches(e->pins,pin,content)) {
            /* Newly issued pin consumed, never reissue its serial. No counted admission. */
            st=backing_pin_release(e->pins,&pin);
            if (st!=FWK_MEM_OK) return reject(o,r,unordered,FWK_MEM_CONTRADICTION);
            return reject(o,r,unordered,FWK_MEM_CONTRADICTION);
        }
        o->membership[s->membership_used++]=(fwk_mem_membership_entry){.key=in->binding.key,.backing=pin};
        r->membership_inserted=true;
    }
    if (!unordered && s->causal.primary.kind==FWK_EV_PRIMARY_NONE && f->event.kind!=FWK_EV_EVENT_NEUTRAL) {
        s->causal.primary=(fwk_ev_primary){.kind=FWK_EV_PRIMARY_EVENT,.daemon_code=1,.event=f->event};
        s->primary_fact=*f; s->primary_fact_valid=true;
    }
    history(s,f); r->facts_folded=true;
    if (!unordered) { s->causal.last_sequence=f->event.sequence; r->cursor_advanced=true; }
    size_t *used=required?&s->required_used:&s->diagnostic_used;
    size_t cap=required?o->limits.required_events:o->limits.diagnostic_events;
    fwk_mem_stored_fact *array=required?o->required:o->diagnostic;
    if (*used<cap) {
        array[(*used)++]=(fwk_mem_stored_fact){.fact=*f,.order=unordered?FWK_MEM_RECORD_UNORDERED:FWK_MEM_RECORD_ORDERED};
        r->detail_appended=true;
        r->disposition=unordered?FWK_MEM_UNORDERED_STORED:FWK_MEM_ADMITTED_STORED;
        return finish(o,r,FWK_MEM_OK);
    }
    if (required) { admission_increment(&s->required_dropped); loss(s); }
    else { admission_increment(&s->diagnostic_dropped); s->diagnostic_omitted=true; }
    r->disposition=unordered?FWK_MEM_UNORDERED_LOSS:FWK_MEM_ADMITTED_DETAIL_OMITTED;
    return finish(o,r,FWK_MEM_LIMIT);
}
/* Caller routes owner-preflight failure here, using an independent expected subject.
 * This bounded monotonic reserve has no causal cursor, membership or count. */
fwk_mem_status admission_emergency_retain(admission_emergency *x,const admission_environment *e,const admission_submission *in)
{
    if (!x || !id_valid(x->expected.request.value) || !id_valid(x->expected.generation.value) ||
        uuid_eq(x->expected.owner.value,(fwk_uuid){{0}}) || uuid_eq(x->runtime,(fwk_uuid){{0}}) ||
        !id_valid(x->scope.value)) return FWK_MEM_INVALID;
    x->ownership_unresolved=true;
    x->stop_requested=true;
    if (!e || !e->proofs || !in) return FWK_MEM_INVALID;
    const fwk_mem_event_fact *f=&in->fact;
    if (!key_eq(x->expected,f->event.key) || !id_eq(x->scope.value,f->scope.value)) return FWK_MEM_MISMATCH;
    fwk_mem_status st=shape(f,false);
    if (st!=FWK_MEM_OK) return st;
    if (f->detail!=FWK_MEM_DETAIL_REQUIRED) return FWK_MEM_INVALID;
    size_t row=0;
    st=proof_query(e,in,fact_content(f),x->runtime,&row);
    if (st!=FWK_MEM_OK) return st;
    x->ever_goal_unmet |= f->known_goal_unmet;
    x->ever_preservation_violation |= f->known_preservation_violation;
    x->ever_required_unresolved |= f->required_unresolved;
    x->ever_outstanding_obligation |= f->outstanding_obligation;
    x->ever_relevant_anomaly |= f->relevant_anomaly;
    return FWK_MEM_OK;
}
fwk_mem_status admission_at(const outcome_owner_outcome *o,fwk_mem_detail_class d,size_t index,fwk_mem_stored_fact *out)
{
    if (!out) return FWK_MEM_INVALID;
    *out=(fwk_mem_stored_fact){0};
    size_t row=0;
    fwk_mem_status st=outcome_owner_check_outcome(o,&row);
    if (st!=FWK_MEM_OK) return st;
    if (d==FWK_MEM_DETAIL_REQUIRED && index<o->summary.required_used && index<o->limits.required_events) *out=o->required[index];
    else if (d==FWK_MEM_DETAIL_DIAGNOSTIC_ONLY && index<o->summary.diagnostic_used && index<o->limits.diagnostic_events) *out=o->diagnostic[index];
    else return FWK_MEM_INVALID;
    return FWK_MEM_OK;
}
fwk_aggregate admission_all_current_verified(const fwk_mem_outcome_summary *s)
{
    if (s->required_evidence_lost || s->causal.order_lost) return FWK_INCOMPLETE_UNRESOLVED;
    if (s->ever_goal_unmet || s->ever_preservation_violation || s->ever_required_unresolved ||
        s->ever_outstanding_obligation || s->ever_relevant_anomaly) return FWK_GOAL_VERIFIED_WITH_ANOMALY;
    return FWK_COMPLETE_CLEAN;
}
