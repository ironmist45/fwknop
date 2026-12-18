#include "pin-model.h"
#include <stdlib.h>
#include <string.h>

static bool uuid_valid(fwk_uuid v)
{
    const fwk_uuid zero = {{0}};
    return memcmp(v.bytes, zero.bytes, sizeof v.bytes) != 0;
}
static bool id_valid(fwk_id v) { return uuid_valid(v.incarnation) && v.serial != 0; }
static bool id_empty(fwk_id v) { return !uuid_valid(v.incarnation) && v.serial == 0; }
static bool equal(fwk_id a, fwk_id b)
{
    return id_valid(a) && id_valid(b) && a.serial == b.serial &&
        memcmp(a.incarnation.bytes, b.incarnation.bytes, sizeof a.incarnation.bytes) == 0;
}
static bool handle_empty(fwk_mem_handle h)
{
    return id_empty(h.pool.value) && id_empty(h.object.value);
}
static bool handle_valid(fwk_mem_handle h)
{
    return id_valid(h.pool.value) && id_valid(h.object.value);
}
static bool pin_empty(fwk_mem_pin p)
{
    return handle_empty(p.object) && id_empty(p.ticket.value);
}
static bool pin_valid(fwk_mem_pin p)
{
    return handle_valid(p.object) && id_valid(p.ticket.value);
}
static size_t object_at(const backing_pin_registry *r, fwk_mem_handle h)
{
    size_t i;
    if (!equal(r->pool.value,h.pool.value)) return BACKING_PIN_OBJECTS;
    for (i=0;i<BACKING_PIN_OBJECTS;++i)
        if (equal(r->objects[i].id.value,h.object.value)) return i;
    return BACKING_PIN_OBJECTS;
}
static size_t ticket_at(const backing_pin_registry *r, fwk_mem_pin p)
{
    size_t i;
    for (i=0;i<BACKING_PIN_TICKETS;++i) {
        fwk_mem_pin t=r->tickets[i];
        if (equal(t.object.pool.value,p.object.pool.value) &&
            equal(t.object.object.value,p.object.object.value) &&
            equal(t.ticket.value,p.ticket.value)) return i;
    }
    return BACKING_PIN_TICKETS;
}
/* Structural registry validation, including exact counts. No arena reads. */
static fwk_mem_status validate(const backing_pin_registry *r)
{
    size_t i,j,counts[BACKING_PIN_OBJECTS]={0},live=0;
    if (!r || !id_valid(r->pool.value)) return FWK_MEM_INVALID;
    for (i=0;i<BACKING_PIN_OBJECTS;++i) {
        const backing_pin_object *o=&r->objects[i];
        if (id_empty(o->id.value)) {
            if (o->arena || o->extent || o->pins || o->retired || o->retired_pin_eligible)
                return FWK_MEM_CONTRADICTION;
            continue;
        }
        ++live;
        if (!id_valid(o->id.value) || o->id.value.serial>r->object_serial ||
            memcmp(o->id.value.incarnation.bytes,r->pool.value.incarnation.bytes,16)!=0 ||
            !o->arena || !o->extent || o->extent>(size_t)PTRDIFF_MAX ||
            (!o->retired && o->retired_pin_eligible)) return FWK_MEM_CONTRADICTION;
        for (j=0;j<i;++j)
            if (equal(o->id.value,r->objects[j].id.value)) return FWK_MEM_CONTRADICTION;
    }
    if (r->frees>r->allocations || r->allocations-r->frees!=live)
        return FWK_MEM_CONTRADICTION;
    for (i=0;i<BACKING_PIN_TICKETS;++i) {
        fwk_mem_pin p=r->tickets[i];
        if (pin_empty(p)) continue;
        if (!pin_valid(p) || p.ticket.value.serial>r->ticket_serial ||
            memcmp(p.ticket.value.incarnation.bytes,r->pool.value.incarnation.bytes,16)!=0)
            return FWK_MEM_CONTRADICTION;
        j=object_at(r,p.object);
        if (j==BACKING_PIN_OBJECTS) return FWK_MEM_CONTRADICTION;
        ++counts[j];
        for (j=0;j<i;++j)
            if (equal(p.ticket.value,r->tickets[j].ticket.value)) return FWK_MEM_CONTRADICTION;
    }
    for (i=0;i<BACKING_PIN_OBJECTS;++i)
        if (r->objects[i].pins!=counts[i]) return FWK_MEM_CONTRADICTION;
    return FWK_MEM_OK;
}
fwk_mem_status backing_pin_publish(backing_pin_registry *r, fwk_mem_handle old,
                          const unsigned char *src, size_t n, bool fault,
                          fwk_mem_handle *out)
{
    size_t i,prev=BACKING_PIN_OBJECTS;
    unsigned char *p;
    backing_pin_object obj={0};
    fwk_mem_status s;
    if (!out || !handle_empty(*out) || !src || !n) return FWK_MEM_INVALID;
    s=validate(r); if (s!=FWK_MEM_OK) return s;
    if (!handle_empty(old)) {
        if (!handle_valid(old)) return FWK_MEM_INVALID;
        prev=object_at(r,old);
        if (prev==BACKING_PIN_OBJECTS) return FWK_MEM_STALE;
        if (r->objects[prev].retired) return FWK_MEM_BUSY;
    }
    for (i=0;i<BACKING_PIN_OBJECTS;++i) if (id_empty(r->objects[i].id.value)) break;
    if (i==BACKING_PIN_OBJECTS || n>(size_t)PTRDIFF_MAX) return FWK_MEM_LIMIT;
    if (r->object_serial==UINT64_MAX || r->allocations==SIZE_MAX) return FWK_MEM_OVERFLOW;
    if (fault) return FWK_MEM_NOMEM;
    p=malloc(n); if (!p) return FWK_MEM_NOMEM;
    memcpy(p,src,n);
    obj.id.value.incarnation=r->pool.value.incarnation;
    obj.id.value.serial=r->object_serial+1;
    obj.arena=p; obj.extent=n;
    r->objects[i]=obj; ++r->object_serial; ++r->allocations;
    if (prev!=BACKING_PIN_OBJECTS) r->objects[prev].retired=true;
    out->pool=r->pool; out->object=obj.id;
    return FWK_MEM_OK;
}
fwk_mem_status backing_pin_retire(backing_pin_registry *r, fwk_mem_handle h)
{
    size_t i;
    fwk_mem_status s=validate(r); if (s!=FWK_MEM_OK) return s;
    if (!handle_valid(h)) return FWK_MEM_INVALID;
    i=object_at(r,h); if (i==BACKING_PIN_OBJECTS) return FWK_MEM_STALE;
    if (r->objects[i].retired) return FWK_MEM_BUSY;
    r->objects[i].retired=true;
    return FWK_MEM_OK;
}
fwk_mem_status backing_pin_reclaim(backing_pin_registry *r, fwk_mem_handle h, bool eligible)
{
    size_t i;
    fwk_mem_status s=validate(r); if (s!=FWK_MEM_OK) return s;
    if (!handle_valid(h)) return FWK_MEM_INVALID;
    i=object_at(r,h); if (i==BACKING_PIN_OBJECTS) return FWK_MEM_STALE;
    if (!r->objects[i].retired || r->objects[i].pins || !eligible) return FWK_MEM_BUSY;
    free(r->objects[i].arena);
    r->objects[i]=(backing_pin_object){0}; ++r->frees;
    return FWK_MEM_OK;
}
fwk_mem_status backing_pin_acquire(backing_pin_registry *r, fwk_mem_handle h, fwk_mem_pin *out)
{
    size_t i,j;
    fwk_mem_pin token={0};
    fwk_mem_status s;
    if (!out || !pin_empty(*out) || !handle_valid(h)) return FWK_MEM_INVALID;
    s=validate(r); if (s!=FWK_MEM_OK) return s;
    i=object_at(r,h); if (i==BACKING_PIN_OBJECTS) return FWK_MEM_STALE;
    if (r->objects[i].retired && !r->objects[i].retired_pin_eligible) return FWK_MEM_BUSY;
    for (j=0;j<BACKING_PIN_TICKETS;++j) if (pin_empty(r->tickets[j])) break;
    if (j==BACKING_PIN_TICKETS) return FWK_MEM_LIMIT;
    if (r->ticket_serial==UINT64_MAX) return FWK_MEM_OVERFLOW;
    token.object=h;
    token.ticket.value.incarnation=r->pool.value.incarnation;
    token.ticket.value.serial=r->ticket_serial+1;
    r->tickets[j]=token; ++r->ticket_serial; ++r->objects[i].pins;
    *out=token;
    return FWK_MEM_OK;
}
fwk_mem_status backing_pin_release(backing_pin_registry *r, fwk_mem_pin *pin)
{
    size_t i,j;
    fwk_mem_status s;
    if (!pin || !pin_valid(*pin)) return FWK_MEM_INVALID;
    s=validate(r); if (s!=FWK_MEM_OK) return s;
    j=ticket_at(r,*pin); if (j==BACKING_PIN_TICKETS) return FWK_MEM_STALE;
    i=object_at(r,pin->object); if (i==BACKING_PIN_OBJECTS) return FWK_MEM_CONTRADICTION;
    r->tickets[j]=(fwk_mem_pin){0}; --r->objects[i].pins;
    *pin=(fwk_mem_pin){0};
    return FWK_MEM_OK;
}
fwk_mem_status backing_pin_view(const backing_pin_registry *r, fwk_mem_pin p, fwk_mem_slice slice, fwk_mem_view *out)
{
    size_t i;
    const backing_pin_object *o;
    fwk_mem_status s;
    if (!out) return FWK_MEM_INVALID;
    *out=(fwk_mem_view){0};
    if (!pin_valid(p)) return FWK_MEM_INVALID;
    s=validate(r); if (s!=FWK_MEM_OK) return s;
    if (ticket_at(r,p)==BACKING_PIN_TICKETS) return FWK_MEM_STALE;
    i=object_at(r,p.object); if (i==BACKING_PIN_OBJECTS) return FWK_MEM_CONTRADICTION;
    o=&r->objects[i];
    if (slice.offset>o->extent || slice.length>o->extent-slice.offset) return FWK_MEM_INVALID;
    if (slice.length) { out->data=o->arena+slice.offset; out->length=slice.length; }
    return FWK_MEM_OK;
}
