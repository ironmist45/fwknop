#include "attempt-obligation-model.h"
#include <string.h>
struct attempt_registry {
    owned_copy_allocator alloc;
    uint64_t incarnation, serial, ceiling;
    attempt_registry_caps cap, used;
    attempt_registry_attempt attempts[ATTEMPT_REGISTRY_MAX_ROWS];
    attempt_registry_intent intents[ATTEMPT_REGISTRY_MAX_ROWS];
    attempt_registry_obligation obligations[ATTEMPT_REGISTRY_MAX_ROWS];
};
static bool equal(attempt_registry_id a, attempt_registry_id b)
{
    return a.incarnation == b.incarnation && a.serial == b.serial;
}
static bool valid_id(const attempt_registry *r, attempt_registry_id id)
{
    return id.incarnation == r->incarnation && id.serial != 0 && id.serial <= r->serial;
}
static attempt_registry_id next_id(attempt_registry *r)
{
    attempt_registry_id id = {r->incarnation, ++r->serial};
    return id;
}
static bool valid_caps(attempt_registry_caps c)
{
    return c.attempts && c.attempts <= ATTEMPT_REGISTRY_MAX_ROWS && c.intents && c.intents <= ATTEMPT_REGISTRY_MAX_ROWS && c.obligations && c.obligations <= ATTEMPT_REGISTRY_MAX_ROWS;
}
attempt_registry_status attempt_registry_open(owned_copy_allocator a, uint64_t incarnation, uint64_t ceiling, attempt_registry_caps caps, attempt_registry **out)
{
    attempt_registry *r;
    if (!out || *out || !a.alloc || !a.release || !incarnation || !ceiling || !valid_caps(caps)) return ATTEMPT_REGISTRY_INVALID;
    r = a.alloc(a.ctx, sizeof *r);
    if (!r) return ATTEMPT_REGISTRY_NOMEM;
    memset(r, 0, sizeof *r);
    r->alloc = a; r->incarnation = incarnation; r->ceiling = ceiling; r->cap = caps;
    *out = r;
    return ATTEMPT_REGISTRY_OK;
}
attempt_registry_status attempt_registry_enroll(attempt_registry *r, const request_plan *plan, attempt_registry_refs *out)
{
    size_t fields = 0;
    attempt_registry_refs refs;
    attempt_registry_attempt *a;
    attempt_registry_intent *i;
    attempt_registry_obligation *o;
    if (!r || !plan || !out || request_plan_evidence(plan, &fields) != OWNED_COPY_OK || fields != REQUEST_PLAN_FIELD_COUNT) return ATTEMPT_REGISTRY_INVALID;
    if (r->used.attempts >= r->cap.attempts || r->used.intents >= r->cap.intents || r->used.obligations >= r->cap.obligations) return ATTEMPT_REGISTRY_LIMIT;
    if (r->ceiling - r->serial < UINT64_C(4)) return ATTEMPT_REGISTRY_OVERFLOW;
    refs.plan = next_id(r); refs.attempt = next_id(r); refs.intent = next_id(r); refs.obligation = next_id(r);
    a = &r->attempts[r->used.attempts++]; i = &r->intents[r->used.intents++]; o = &r->obligations[r->used.obligations++];
    a->refs = refs;
    i->id = refs.intent; i->plan = refs.plan; i->attempt = refs.attempt; i->obligation = refs.obligation;
    o->id = refs.obligation; o->plan = refs.plan; o->attempt = refs.attempt; o->intent = refs.intent;
    o->unresolved = true;
    *out = refs;
    return ATTEMPT_REGISTRY_OK;
}
static size_t find_attempt(const attempt_registry *r, attempt_registry_id id)
{
    size_t n;
    for (n = 0; n < r->used.attempts; ++n) if (equal(r->attempts[n].refs.attempt, id)) break;
    return n;
}
static size_t find_intent(const attempt_registry *r, attempt_registry_id id)
{
    size_t n;
    for (n = 0; n < r->used.intents; ++n) if (equal(r->intents[n].id, id)) break;
    return n;
}
static size_t find_obligation(const attempt_registry *r, attempt_registry_id id)
{
    size_t n;
    for (n = 0; n < r->used.obligations; ++n) if (equal(r->obligations[n].id, id)) break;
    return n;
}
attempt_registry_status attempt_registry_read_attempt(const attempt_registry *r, attempt_registry_id id, attempt_registry_attempt *out)
{
    size_t n;
    if (!r || !out) return ATTEMPT_REGISTRY_INVALID;
    if (!valid_id(r, id) || (n = find_attempt(r, id)) == r->used.attempts) return ATTEMPT_REGISTRY_STALE;
    *out = r->attempts[n]; return ATTEMPT_REGISTRY_OK;
}
attempt_registry_status attempt_registry_read_intent(const attempt_registry *r, attempt_registry_id id, attempt_registry_intent *out)
{
    size_t n;
    if (!r || !out) return ATTEMPT_REGISTRY_INVALID;
    if (!valid_id(r, id) || (n = find_intent(r, id)) == r->used.intents) return ATTEMPT_REGISTRY_STALE;
    *out = r->intents[n]; return ATTEMPT_REGISTRY_OK;
}
attempt_registry_status attempt_registry_read_obligation(const attempt_registry *r, attempt_registry_id id, attempt_registry_obligation *out)
{
    size_t n;
    if (!r || !out) return ATTEMPT_REGISTRY_INVALID;
    if (!valid_id(r, id) || (n = find_obligation(r, id)) == r->used.obligations) return ATTEMPT_REGISTRY_STALE;
    *out = r->obligations[n]; return ATTEMPT_REGISTRY_OK;
}
attempt_registry_status attempt_registry_note_event(attempt_registry *r, attempt_registry_refs refs, attempt_registry_report *out)
{
    size_t ai, ii, oi;
    attempt_registry_attempt *a;
    const attempt_registry_intent *i;
    attempt_registry_obligation *o;
    void *detail;
    attempt_registry_report report = {true, false, false, true};
    if (!r || !out) return ATTEMPT_REGISTRY_INVALID;
    ai = find_attempt(r, refs.attempt); ii = find_intent(r, refs.intent); oi = find_obligation(r, refs.obligation);
    if (ai == r->used.attempts || ii == r->used.intents || oi == r->used.obligations) return ATTEMPT_REGISTRY_STALE;
    a = &r->attempts[ai]; i = &r->intents[ii]; o = &r->obligations[oi];
    if (!equal(a->refs.plan, refs.plan) || !equal(a->refs.intent, refs.intent) || !equal(a->refs.obligation, refs.obligation) ||
        !equal(i->plan, refs.plan) || !equal(i->attempt, refs.attempt) || !equal(i->obligation, refs.obligation) ||
        !equal(o->plan, refs.plan) || !equal(o->attempt, refs.attempt) || !equal(o->intent, refs.intent)) return ATTEMPT_REGISTRY_MISMATCH;
    if (a->event_recorded) return ATTEMPT_REGISTRY_BUSY;
    /* The event and requirement for a barrier are recorded before optional detail. */
    a->event_recorded = true; o->fence_required = true;
    detail = r->alloc.alloc(r->alloc.ctx, sizeof report);
    if (!detail) {
        a->detail_lost = true; o->escalation_required = true;
        report.representation_lost = true; report.escalation_required = true;
        *out = report; return ATTEMPT_REGISTRY_NOMEM;
    }
    /* Successful representation is not verified outcome/settlement. */
    memcpy(detail, &report, sizeof report);
    r->alloc.release(r->alloc.ctx, detail);
    *out = report; return ATTEMPT_REGISTRY_OK;
}
void attempt_registry_destroy_test_world(attempt_registry **slot)
{
    if (slot && *slot) {
        attempt_registry *r = *slot;
        owned_copy_allocator a = r->alloc;
        *slot = NULL;
        a.release(a.ctx, r);
    }
}
attempt_registry_status attempt_registry_close(attempt_registry **slot)
{
    if (!slot) return ATTEMPT_REGISTRY_INVALID;
    if (!*slot) return ATTEMPT_REGISTRY_OK;
    if ((*slot)->used.attempts || (*slot)->used.intents || (*slot)->used.obligations) return ATTEMPT_REGISTRY_BUSY;
    attempt_registry_destroy_test_world(slot); return ATTEMPT_REGISTRY_OK;
}
