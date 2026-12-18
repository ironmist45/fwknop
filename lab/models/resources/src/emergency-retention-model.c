#include "emergency-retention-model.h"
#include <string.h>
struct emergency_retention_world {
    owned_copy_allocator alloc;
    emergency_retention_caps cap;
    emergency_retention_summary s;
    emergency_retention_record ordinary[EMERGENCY_RETENTION_MAX_ROWS], emergency, global;
    uint64_t labels[EMERGENCY_RETENTION_MAX_ROWS];
};
static bool eq(attempt_registry_id a, attempt_registry_id b)
{
    return a.incarnation == b.incarnation && a.serial == b.serial;
}
static bool refs_eq(attempt_registry_refs a, attempt_registry_refs b)
{
    return eq(a.plan,b.plan) && eq(a.attempt,b.attempt) && eq(a.intent,b.intent) && eq(a.obligation,b.obligation);
}
static bool resolve(const attempt_registry *r, attempt_registry_refs refs, uint64_t label, emergency_retention_record *out)
{
    attempt_registry_attempt a;
    attempt_registry_intent i;
    attempt_registry_obligation o;
    if (attempt_registry_read_attempt(r,refs.attempt,&a)!=ATTEMPT_REGISTRY_OK ||
        attempt_registry_read_intent(r,refs.intent,&i)!=ATTEMPT_REGISTRY_OK ||
        attempt_registry_read_obligation(r,refs.obligation,&o)!=ATTEMPT_REGISTRY_OK) return false;
    if (!refs_eq(a.refs,refs) || !eq(i.id,refs.intent) || !eq(i.plan,refs.plan) ||
        !eq(i.attempt,refs.attempt) || !eq(i.obligation,refs.obligation) ||
        !eq(o.id,refs.obligation) || !eq(o.plan,refs.plan) ||
        !eq(o.attempt,refs.attempt) || !eq(o.intent,refs.intent) ||
        !a.event_recorded || !o.unresolved || !o.fence_required) return false;
    *out=(emergency_retention_record){refs,label,a.detail_lost,o.escalation_required};
    return true;
}
emergency_retention_status emergency_retention_open(owned_copy_allocator a, emergency_retention_caps cap, emergency_retention_world **out)
{
    emergency_retention_world *w;
    if (!out || *out || !a.alloc || !a.release || cap.ordinary>EMERGENCY_RETENTION_MAX_ROWS || cap.scopes>EMERGENCY_RETENTION_MAX_ROWS) return EMERGENCY_RETENTION_INVALID;
    w=a.alloc(a.ctx,sizeof *w);
    if (!w) return EMERGENCY_RETENTION_NOMEM;
    memset(w,0,sizeof *w); w->alloc=a; w->cap=cap; *out=w;
    return EMERGENCY_RETENTION_OK;
}
static bool known(const emergency_retention_world *w,attempt_registry_id id)
{
    size_t i;
    for (i=0;i<w->s.ordinary_used;++i) if (eq(w->ordinary[i].refs.obligation,id)) return true;
    return (w->s.emergency_used && eq(w->emergency.refs.obligation,id)) ||
           (w->s.global_used && eq(w->global.refs.obligation,id));
}
static bool has_label(const emergency_retention_world *w,uint64_t label)
{
    size_t i;
    for (i=0;i<w->s.scopes_used;++i) if (w->labels[i]==label) return true;
    return false;
}
static emergency_retention_status coarse(emergency_retention_world *w,emergency_retention_record rec)
{
    w->s.stopped=true;
    if (!w->cap.fallback_succeeds || w->s.global_used) return EMERGENCY_RETENTION_UNREPRESENTED;
    w->global=rec;
    w->s.global_used=true;
    return EMERGENCY_RETENTION_COARSE;
}
emergency_retention_status emergency_retention_retain(emergency_retention_world *w,const attempt_registry *r,attempt_registry_refs refs,uint64_t label)
{
    emergency_retention_record rec;
    bool existing;
    if (!w || !r || !label) return EMERGENCY_RETENTION_INVALID;
    if (!resolve(r,refs,label,&rec)) return EMERGENCY_RETENTION_UNVERIFIED;
    if (known(w,refs.obligation)) return EMERGENCY_RETENTION_DUPLICATE;
    existing=has_label(w,label);
    if (!existing && w->s.scopes_used==w->cap.scopes) return coarse(w,rec);
    if (w->s.ordinary_used<w->cap.ordinary) {
        w->ordinary[w->s.ordinary_used++]=rec;
    } else if (!w->s.emergency_used) {
        w->emergency=rec;
        w->s.emergency_used=true;
        /* Conservative fixture policy: ordinary exhaustion stops all new work. */
        w->s.stopped=true;
    } else {
        return coarse(w,rec);
    }
    if (!existing) w->labels[w->s.scopes_used++]=label;
    return EMERGENCY_RETENTION_OK;
}
emergency_retention_check emergency_retention_local_check(const emergency_retention_world *w,uint64_t label)
{
    if (!w || !label) return EMERGENCY_RETENTION_CHECK_INVALID;
    if (w->s.stopped) return EMERGENCY_RETENTION_ALL_BLOCKED;
    return has_label(w,label) ? EMERGENCY_RETENTION_LOCAL_BLOCKED : EMERGENCY_RETENTION_LOCAL_CLEAR;
}
emergency_retention_status emergency_retention_snapshot(const emergency_retention_world *w,emergency_retention_summary *out)
{
    if (!w || !out) return EMERGENCY_RETENTION_INVALID;
    *out=w->s; return EMERGENCY_RETENTION_OK;
}
emergency_retention_status emergency_retention_read_ordinary(const emergency_retention_world *w,size_t i,emergency_retention_record *out)
{
    if (!w || !out || i>=w->s.ordinary_used) return EMERGENCY_RETENTION_INVALID;
    *out=w->ordinary[i]; return EMERGENCY_RETENTION_OK;
}
emergency_retention_status emergency_retention_read_emergency(const emergency_retention_world *w,emergency_retention_record *out)
{
    if (!w || !out || !w->s.emergency_used) return EMERGENCY_RETENTION_INVALID;
    *out=w->emergency; return EMERGENCY_RETENTION_OK;
}
emergency_retention_status emergency_retention_read_global(const emergency_retention_world *w,emergency_retention_record *out)
{
    if (!w || !out || !w->s.global_used) return EMERGENCY_RETENTION_INVALID;
    *out=w->global; return EMERGENCY_RETENTION_OK;
}
void emergency_retention_destroy_test_world(emergency_retention_world **slot)
{
    emergency_retention_world *w;
    if (!slot || !*slot) return;
    w=*slot; *slot=NULL; w->alloc.release(w->alloc.ctx,w);
}
emergency_retention_status emergency_retention_close(emergency_retention_world **slot)
{
    if (!slot || !*slot) return EMERGENCY_RETENTION_INVALID;
    if ((*slot)->s.ordinary_used || (*slot)->s.emergency_used || (*slot)->s.global_used || (*slot)->s.stopped) return EMERGENCY_RETENTION_BUSY;
    emergency_retention_destroy_test_world(slot); return EMERGENCY_RETENTION_OK;
}
