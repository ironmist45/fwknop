#include "synthetic-proof.h"
#include <string.h>

static bool uuid_eq(fwk_uuid a, fwk_uuid b) { return memcmp(a.bytes, b.bytes, 16u) == 0; }
static bool uuid_valid(fwk_uuid a) { const fwk_uuid z = {{0}}; return !uuid_eq(a, z); }
static bool id_eq(fwk_id a, fwk_id b) { return a.serial == b.serial && uuid_eq(a.incarnation, b.incarnation); }
static bool id_valid(fwk_id a) { return a.serial != 0 && uuid_valid(a.incarnation); }
static bool id_absent(fwk_id a) { return a.serial == 0 && !uuid_valid(a.incarnation); }
static bool key_eq(fwk_mem_membership_key a, fwk_mem_membership_key b)
{ return id_eq(a.owner_namespace.value, b.owner_namespace.value) && id_eq(a.record.value, b.record.value); }
static bool key_valid(fwk_mem_membership_key k)
{ return id_valid(k.owner_namespace.value) && id_valid(k.record.value); }
static bool role_ok(synthetic_proof_owner_kind owner, synthetic_proof_role role)
{
    switch (role) {
    case SYNTHETIC_PROOF_EXECUTION: return owner == SYNTHETIC_PROOF_K05;
    case SYNTHETIC_PROOF_OBSERVATION: return owner == SYNTHETIC_PROOF_K07;
    case SYNTHETIC_PROOF_DURABLE: return owner == SYNTHETIC_PROOF_K10;
    case SYNTHETIC_PROOF_HANDOFF: case SYNTHETIC_PROOF_RELEASE: case SYNTHETIC_PROOF_ACTIVATE: return owner == SYNTHETIC_PROOF_K12;
    default: return false;
    }
}
static bool purpose_ok(synthetic_proof_role r, synthetic_proof_purpose p)
{
    switch (r) {
    case SYNTHETIC_PROOF_EXECUTION: return p >= SYNTHETIC_PROOF_LAUNCH && p <= SYNTHETIC_PROOF_QUIESCENCE;
    case SYNTHETIC_PROOF_OBSERVATION: return p >= SYNTHETIC_PROOF_DELTA && p <= SYNTHETIC_PROOF_PRESERVATION;
    case SYNTHETIC_PROOF_DURABLE: return p == SYNTHETIC_PROOF_CLOSURE;
    case SYNTHETIC_PROOF_HANDOFF: return p == SYNTHETIC_PROOF_MOVE;
    case SYNTHETIC_PROOF_RELEASE: return p == SYNTHETIC_PROOF_DISPOSE;
    case SYNTHETIC_PROOF_ACTIVATE: return p == SYNTHETIC_PROOF_LIVE_BINDING;
    default: return false;
    }
}
static bool one_use(synthetic_proof_role role)
{ return role == SYNTHETIC_PROOF_HANDOFF || role == SYNTHETIC_PROOF_RELEASE || role == SYNTHETIC_PROOF_ACTIVATE; }
static bool subject_valid(const synthetic_proof_subject *s)
{
    if (!uuid_valid(s->runtime) || !id_valid(s->outcome.request.value) ||
        !id_valid(s->outcome.generation.value) || !uuid_valid(s->outcome.owner.value)) return false;
    switch (s->kind) {
    case SYNTHETIC_PROOF_ATTEMPT:
        return id_valid(s->plan.value) && id_valid(s->scope.value) && id_valid(s->node.value) &&
            id_valid(s->attempt.value) && id_valid(s->operation.value) && id_absent(s->goal.value);
    case SYNTHETIC_PROOF_GOAL:
        return id_valid(s->plan.value) && id_valid(s->scope.value) && id_valid(s->goal.value) &&
            id_absent(s->node.value) && id_absent(s->attempt.value) && id_absent(s->operation.value);
    case SYNTHETIC_PROOF_OUTCOME:
        return id_absent(s->plan.value) && id_absent(s->scope.value) && id_absent(s->node.value) &&
            id_absent(s->attempt.value) && id_absent(s->operation.value) && id_absent(s->goal.value);
    default: return false;
    }
}
static bool subject_eq(const synthetic_proof_subject *a, const synthetic_proof_subject *b)
{
    return a->kind == b->kind && uuid_eq(a->runtime, b->runtime) &&
        id_eq(a->outcome.request.value,b->outcome.request.value) &&
        id_eq(a->outcome.generation.value,b->outcome.generation.value) &&
        uuid_eq(a->outcome.owner.value,b->outcome.owner.value) &&
        id_eq(a->plan.value,b->plan.value) && id_eq(a->scope.value,b->scope.value) &&
        id_eq(a->node.value,b->node.value) && id_eq(a->attempt.value,b->attempt.value) &&
        id_eq(a->operation.value,b->operation.value) && id_eq(a->goal.value,b->goal.value);
}
static bool binding_valid(const synthetic_proof_binding *b)
{
    if (!key_valid(b->key) || !id_valid(b->owner_instance) || !role_ok(b->owner_kind,b->role) ||
        !purpose_ok(b->role,b->purpose) || !subject_valid(&b->subject) || b->revision == 0 || b->content.length > SYNTHETIC_PROOF_BYTES) return false;
    if (one_use(b->role)) {
        if (b->subject.kind != SYNTHETIC_PROOF_OUTCOME || !id_valid(b->object) || !id_valid(b->from) ||
            !id_valid(b->reservation.pool.value) || !id_valid(b->reservation.ticket.value)) return false;
        return b->role == SYNTHETIC_PROOF_HANDOFF ? id_valid(b->to) && !id_eq(b->from,b->to) : id_absent(b->to);
    }
    if (b->role == SYNTHETIC_PROOF_EXECUTION && b->subject.kind != SYNTHETIC_PROOF_ATTEMPT) return false;
    if (b->role == SYNTHETIC_PROOF_OBSERVATION && b->subject.kind == SYNTHETIC_PROOF_OUTCOME) return false;
    return id_absent(b->object) && id_absent(b->from) && id_absent(b->to) &&
        id_absent(b->reservation.pool.value) && id_absent(b->reservation.ticket.value);
}
static bool binding_eq(const synthetic_proof_binding *a, const synthetic_proof_binding *b)
{
    return key_eq(a->key,b->key) && a->owner_kind == b->owner_kind &&
        id_eq(a->owner_instance,b->owner_instance) && a->role == b->role && a->purpose == b->purpose &&
        subject_eq(&a->subject,&b->subject) && a->revision == b->revision &&
        id_eq(a->object,b->object) && id_eq(a->from,b->from) && id_eq(a->to,b->to) &&
        id_eq(a->reservation.pool.value,b->reservation.pool.value) &&
        id_eq(a->reservation.ticket.value,b->reservation.ticket.value);
}
static const synthetic_proof_owner *find_owner(const synthetic_proof_registry *r, fwk_mem_record_namespace ns)
{
    for (size_t i=0;i<r->owners_used;i++) if (id_eq(r->owners[i].ns.value,ns.value)) return &r->owners[i];
    return NULL;
}
synthetic_proof_status synthetic_proof_registry_validate(const synthetic_proof_registry *r)
{
    if (!r) return SYNTHETIC_PROOF_INVALID;
    if (r->owners_used > SYNTHETIC_PROOF_OWNERS || r->rows_used > SYNTHETIC_PROOF_ROWS) return SYNTHETIC_PROOF_LIMIT;
    for (size_t i=0;i<r->owners_used;i++) {
        const synthetic_proof_owner *o=&r->owners[i];
        if (!id_valid(o->ns.value) || !id_valid(o->instance) || !uuid_valid(o->runtime) ||
            o->kind <= SYNTHETIC_PROOF_OWNER_INVALID || o->kind > SYNTHETIC_PROOF_K12 || o->current_revision == 0) return SYNTHETIC_PROOF_INVALID;
        for (size_t j=0;j<i;j++) if (id_eq(o->ns.value,r->owners[j].ns.value)) return SYNTHETIC_PROOF_CONFLICT;
    }
    for (size_t i=0;i<r->rows_used;i++) {
        const synthetic_proof_binding *b=&r->rows[i].binding;
        if (!binding_valid(b) || (r->rows[i].consumed && !one_use(b->role))) return SYNTHETIC_PROOF_INVALID;
        const synthetic_proof_owner *o=find_owner(r,b->key.owner_namespace);
        if (!o || o->kind != b->owner_kind || !id_eq(o->instance,b->owner_instance) ||
            !uuid_eq(o->runtime,b->subject.runtime) || b->revision > o->current_revision) return SYNTHETIC_PROOF_MISMATCH;
        for (size_t j=0;j<i;j++) if (key_eq(b->key,r->rows[j].binding.key)) return SYNTHETIC_PROOF_CONFLICT;
    }
    return SYNTHETIC_PROOF_OK;
}
synthetic_proof_status synthetic_proof_resolve(const synthetic_proof_registry *r, const synthetic_proof_query *q, synthetic_proof_result *out)
{
    if (!out) return SYNTHETIC_PROOF_INVALID;
    *out=(synthetic_proof_result){0};
    if (!q || !binding_valid(&q->expected) || (q->mode != SYNTHETIC_PROOF_CURRENT && q->mode != SYNTHETIC_PROOF_HISTORICAL)) return SYNTHETIC_PROOF_INVALID;
    const synthetic_proof_status valid=synthetic_proof_registry_validate(r);
    if (valid != SYNTHETIC_PROOF_OK) return valid;
    for (size_t i=0;i<r->rows_used;i++) {
        const synthetic_proof_row *row=&r->rows[i];
        const synthetic_proof_binding *b=&row->binding;
        if (!key_eq(b->key,q->expected.key)) continue;
        if (!binding_eq(b,&q->expected)) return SYNTHETIC_PROOF_MISMATCH;
        if (b->content.length != q->expected.content.length ||
            memcmp(b->content.bytes,q->expected.content.bytes,b->content.length) != 0) return SYNTHETIC_PROOF_CONFLICT;
        const synthetic_proof_owner *o=find_owner(r,b->key.owner_namespace);
        const bool current=b->revision == o->current_revision;
        if (q->mode == SYNTHETIC_PROOF_CURRENT && !current) return SYNTHETIC_PROOF_STALE;
        if (q->mode == SYNTHETIC_PROOF_CURRENT && row->consumed) return SYNTHETIC_PROOF_CONSUMED;
        *out=(synthetic_proof_result){true,true,current && !row->consumed,row->consumed,i};
        return SYNTHETIC_PROOF_OK;
    }
    return SYNTHETIC_PROOF_MISSING;
}
synthetic_proof_status synthetic_proof_consume(synthetic_proof_registry *r, const synthetic_proof_query *q, synthetic_proof_result *out)
{
    if (!out) return SYNTHETIC_PROOF_INVALID;
    *out=(synthetic_proof_result){0};
    if (!q || q->mode != SYNTHETIC_PROOF_CURRENT || !one_use(q->expected.role)) return SYNTHETIC_PROOF_INVALID;
    const synthetic_proof_status st=synthetic_proof_resolve(r,q,out);
    if (st != SYNTHETIC_PROOF_OK) return st;
    /* Only test ledger state is changed. Immutable binding remains intact. */
    r->rows[out->row].consumed=true;
    out->current=false;
    out->consumed=true;
    return SYNTHETIC_PROOF_OK;
}
