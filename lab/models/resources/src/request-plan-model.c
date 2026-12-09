#include "request-plan-model.h"
#include <stdint.h>
#include <string.h>

typedef struct { unsigned char *data; size_t len; } request_plan_owned;
typedef struct { owned_copy_allocator a; request_plan_owned fields[REQUEST_PLAN_FIELD_COUNT]; } request_plan_record;
struct access_request_snapshot { request_plan_record record; };
struct request_plan { request_plan_record record; };

static owned_copy_status charge(size_t *total, size_t n, size_t limit)
{
    if (n > SIZE_MAX - *total || n > (size_t)PTRDIFF_MAX) return OWNED_COPY_OVERFLOW;
    if (*total + n > limit) return OWNED_COPY_LIMIT;
    *total += n;
    return OWNED_COPY_OK;
}
static owned_copy_status preflight(owned_copy_allocator a, owned_copy_limits l, size_t bytes, size_t *total)
{
    if (!a.alloc || !a.release) return OWNED_COPY_INVALID;
    if (l.max_entries < REQUEST_PLAN_FIELD_COUNT) return OWNED_COPY_LIMIT;
    return charge(total, bytes, l.max_total_bytes);
}
static void record_clear(request_plan_record *r)
{
    size_t i;
    for (i = REQUEST_PLAN_FIELD_COUNT; i > 0; --i) {
        if (r->fields[i-1].data) r->a.release(r->a.ctx, r->fields[i-1].data);
        r->fields[i-1] = (request_plan_owned){0};
    }
}
static owned_copy_status record_read(const request_plan_record *r, request_plan_field field, owned_copy_span *out)
{
    if (!out) return OWNED_COPY_INVALID;
    *out = (owned_copy_span){0};
    if (!r || (unsigned)field >= REQUEST_PLAN_FIELD_COUNT) return OWNED_COPY_INVALID;
    *out = (owned_copy_span){r->fields[field].data, r->fields[field].len};
    return OWNED_COPY_OK;
}
static owned_copy_status record_fill(request_plan_record *r, owned_copy_limits l, size_t total,
                              request_plan_getter getter, void *ctx, const request_plan_record *source)
{
    size_t i;
    for (i = 0; i < REQUEST_PLAN_FIELD_COUNT; ++i) {
        owned_copy_span view = {0};
        owned_copy_status s;
        if ((source ? record_read(source, (request_plan_field)i, &view) != OWNED_COPY_OK :
                      !getter(ctx, (request_plan_field)i, &view)) || !view.data || !view.len)
            return OWNED_COPY_INVALID;
        if (view.len > l.max_field_bytes) return OWNED_COPY_LIMIT;
        s = charge(&total, view.len, l.max_total_bytes);
        if (s != OWNED_COPY_OK) return s;
        r->fields[i].data = r->a.alloc(r->a.ctx, view.len);
        if (!r->fields[i].data) return OWNED_COPY_NOMEM;
        memcpy(r->fields[i].data, view.data, view.len);
        r->fields[i].len = view.len;
    }
    return OWNED_COPY_OK;
}
void access_request_snapshot_dispose(access_request_snapshot **slot)
{
    access_request_snapshot *r;
    if (!slot || !*slot) return;
    r = *slot;
    *slot = NULL;
    record_clear(&r->record);
    r->record.a.release(r->record.a.ctx, r);
}
owned_copy_status access_request_snapshot_prepare(owned_copy_allocator a, owned_copy_limits l, request_plan_getter getter,
                                void *ctx, access_request_snapshot **out)
{
    access_request_snapshot *r;
    size_t total = 0;
    owned_copy_status s;
    if (!out || *out || !getter) return OWNED_COPY_INVALID;
    s = preflight(a, l, sizeof(*r), &total);
    if (s != OWNED_COPY_OK) return s;
    r = a.alloc(a.ctx, sizeof(*r));
    if (!r) return OWNED_COPY_NOMEM;
    *r = (access_request_snapshot){0};
    r->record.a = a;
    s = record_fill(&r->record, l, total, getter, ctx, NULL);
    if (s != OWNED_COPY_OK) { access_request_snapshot_dispose(&r); return s; }
    *out = r;
    return OWNED_COPY_OK;
}
owned_copy_status access_request_snapshot_read(const access_request_snapshot *r, request_plan_field f, owned_copy_span *out)
{
    return record_read(r ? &r->record : NULL, f, out);
}
void request_plan_dispose(request_plan **slot)
{
    request_plan *p;
    if (!slot || !*slot) return;
    p = *slot;
    *slot = NULL;
    record_clear(&p->record);
    p->record.a.release(p->record.a.ctx, p);
}
owned_copy_status request_plan_prepare(owned_copy_allocator a, owned_copy_limits l, const access_request_snapshot *r,
                             request_plan **out)
{
    request_plan *p;
    size_t total = 0;
    owned_copy_status s;
    if (!out || *out || !r) return OWNED_COPY_INVALID;
    s = preflight(a, l, sizeof(*p), &total);
    if (s != OWNED_COPY_OK) return s;
    p = a.alloc(a.ctx, sizeof(*p));
    if (!p) return OWNED_COPY_NOMEM;
    *p = (request_plan){0};
    p->record.a = a;
    s = record_fill(&p->record, l, total, NULL, NULL, &r->record);
    if (s != OWNED_COPY_OK) { request_plan_dispose(&p); return s; }
    *out = p;
    return OWNED_COPY_OK;
}
owned_copy_status request_plan_read(const request_plan *p, request_plan_field f, owned_copy_span *out)
{
    return record_read(p ? &p->record : NULL, f, out);
}
owned_copy_status request_plan_evidence(const request_plan *p, size_t *field_count)
{
    if (!field_count) return OWNED_COPY_INVALID;
    *field_count = 0;
    if (!p) return OWNED_COPY_INVALID;
    *field_count = REQUEST_PLAN_FIELD_COUNT;
    return OWNED_COPY_OK;
}
