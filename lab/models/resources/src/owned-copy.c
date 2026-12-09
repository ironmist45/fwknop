#include "owned-copy.h"
#include <stdint.h>
#include <string.h>

typedef struct { unsigned char *data; size_t len; } owned_span;
typedef struct { owned_span name, value; } owned_entry;
struct owned_copy_generation { owned_copy_allocator a; size_t count; owned_entry *entries; };
struct owned_copy_request { owned_copy_allocator a; owned_span subject, operation; };

static bool allocator_valid(owned_copy_allocator a)
{
    return a.alloc && a.release;
}
static owned_copy_status charge(size_t *total, size_t n, size_t limit)
{
    if (n > SIZE_MAX - *total || n > (size_t)PTRDIFF_MAX)
        return OWNED_COPY_OVERFLOW;
    if (*total + n > limit) return OWNED_COPY_LIMIT;
    *total += n;
    return OWNED_COPY_OK;
}
static owned_copy_status measure_span(owned_copy_span s, owned_copy_limits l, size_t *total)
{
    if ((s.data == NULL) != (s.len == 0)) return OWNED_COPY_INVALID;
    if (s.len > l.max_field_bytes) return OWNED_COPY_LIMIT;
    return charge(total, s.len, l.max_total_bytes);
}
static bool copy_span(owned_copy_allocator a, owned_copy_span src, owned_span *out)
{
    if (!src.len) return true;
    out->data = a.alloc(a.ctx, src.len);
    if (!out->data) return false;
    memcpy(out->data, src.data, src.len);
    out->len = src.len;
    return true;
}
static void free_span(owned_copy_allocator a, owned_span *s)
{
    if (s->data) a.release(a.ctx, s->data);
    *s = (owned_span){0};
}
static owned_copy_span view(owned_span s)
{
    return (owned_copy_span){s.data, s.len};
}
void owned_copy_generation_dispose(owned_copy_generation **slot)
{
    owned_copy_generation *g;
    size_t i;
    if (!slot || !*slot) return;
    g = *slot;
    *slot = NULL;
    if (g->entries) {
        for (i = g->count; i > 0; --i) {
            free_span(g->a, &g->entries[i-1].value);
            free_span(g->a, &g->entries[i-1].name);
        }
        g->a.release(g->a.ctx, g->entries);
    }
    g->a.release(g->a.ctx, g);
}
owned_copy_status owned_copy_generation_prepare(owned_copy_allocator a, owned_copy_limits l,
    const owned_copy_entry *src, size_t n, owned_copy_generation **out)
{
    size_t i, total = 0, bytes;
    owned_copy_status s;
    owned_copy_generation *g;
    if (!out || *out || !allocator_valid(a) || ((src == NULL) != (n == 0))) return OWNED_COPY_INVALID;
    if (n > SIZE_MAX / sizeof(owned_entry)) return OWNED_COPY_OVERFLOW;
    if (n > l.max_entries) return OWNED_COPY_LIMIT;
    bytes = n * sizeof(owned_entry);
    s = charge(&total, sizeof(*g), l.max_total_bytes);
    if (s != OWNED_COPY_OK) return s;
    s = charge(&total, bytes, l.max_total_bytes);
    if (s != OWNED_COPY_OK) return s;
    for (i = 0; i < n; ++i) {
        if (!src[i].name.len) return OWNED_COPY_INVALID;
        s = measure_span(src[i].name, l, &total);
        if (s != OWNED_COPY_OK) return s;
        s = measure_span(src[i].value, l, &total);
        if (s != OWNED_COPY_OK) return s;
    }
    g = a.alloc(a.ctx, sizeof(*g));
    if (!g) return OWNED_COPY_NOMEM;
    *g = (owned_copy_generation){a, n, NULL};
    if (bytes) {
        g->entries = a.alloc(a.ctx, bytes);
        if (!g->entries) goto fail;
        for (i = 0; i < n; ++i) g->entries[i] = (owned_entry){0};
        for (i = 0; i < n; ++i) {
            if (!copy_span(a, src[i].name, &g->entries[i].name) ||
                !copy_span(a, src[i].value, &g->entries[i].value)) goto fail;
        }
    }
    *out = g;
    return OWNED_COPY_OK;
fail:
    owned_copy_generation_dispose(&g);
    return OWNED_COPY_NOMEM;
}
owned_copy_status owned_copy_generation_at(const owned_copy_generation *g, size_t i, owned_copy_entry *out)
{
    if (!out) return OWNED_COPY_INVALID;
    *out = (owned_copy_entry){0};
    if (!g || i >= g->count) return OWNED_COPY_INVALID;
    *out = (owned_copy_entry){view(g->entries[i].name), view(g->entries[i].value)};
    return OWNED_COPY_OK;
}
void owned_copy_request_dispose(owned_copy_request **slot)
{
    owned_copy_request *r;
    if (!slot || !*slot) return;
    r = *slot;
    *slot = NULL;
    free_span(r->a, &r->operation);
    free_span(r->a, &r->subject);
    r->a.release(r->a.ctx, r);
}
owned_copy_status owned_copy_request_prepare(owned_copy_allocator a, owned_copy_limits l,
    const owned_copy_normalized *src, owned_copy_request **out)
{
    size_t total = 0;
    owned_copy_status s;
    owned_copy_request *r;
    if (!out || *out || !allocator_valid(a) || !src || !src->complete ||
        !src->subject.len || !src->operation.len) return OWNED_COPY_INVALID;
    s = charge(&total, sizeof(*r), l.max_total_bytes);
    if (s != OWNED_COPY_OK) return s;
    s = measure_span(src->subject, l, &total);
    if (s != OWNED_COPY_OK) return s;
    s = measure_span(src->operation, l, &total);
    if (s != OWNED_COPY_OK) return s;
    r = a.alloc(a.ctx, sizeof(*r));
    if (!r) return OWNED_COPY_NOMEM;
    *r = (owned_copy_request){a, {0}, {0}};
    if (!copy_span(a, src->subject, &r->subject) ||
        !copy_span(a, src->operation, &r->operation)) {
        owned_copy_request_dispose(&r);
        return OWNED_COPY_NOMEM;
    }
    *out = r;
    return OWNED_COPY_OK;
}
/* Do not accumulate borrowed getter results: the next call may replace
 * the source storage. Only publish after both fields are independently owned. */
owned_copy_status owned_copy_request_prepare_getters(owned_copy_allocator a, owned_copy_limits l,
    owned_copy_getter get, void *ctx, owned_copy_request **out)
{
    size_t total = 0;
    owned_copy_status s;
    owned_copy_request *r;
    owned_copy_span borrowed = {0};
    if (!out || *out || !allocator_valid(a) || !get) return OWNED_COPY_INVALID;
    s = charge(&total, sizeof(*r), l.max_total_bytes);
    if (s != OWNED_COPY_OK) return s;
    r = a.alloc(a.ctx, sizeof(*r));
    if (!r) return OWNED_COPY_NOMEM;
    *r = (owned_copy_request){a, {0}, {0}};
    if (!get(ctx, OWNED_COPY_FIELD_SUBJECT, &borrowed) || !borrowed.len) {
        s = OWNED_COPY_INVALID;
        goto fail;
    }
    s = measure_span(borrowed, l, &total);
    if (s != OWNED_COPY_OK) goto fail;
    if (!copy_span(a, borrowed, &r->subject)) {
        s = OWNED_COPY_NOMEM;
        goto fail;
    }
    borrowed = (owned_copy_span){0};
    if (!get(ctx, OWNED_COPY_FIELD_OPERATION, &borrowed) || !borrowed.len) {
        s = OWNED_COPY_INVALID;
        goto fail;
    }
    s = measure_span(borrowed, l, &total);
    if (s != OWNED_COPY_OK) goto fail;
    if (!copy_span(a, borrowed, &r->operation)) {
        s = OWNED_COPY_NOMEM;
        goto fail;
    }
    *out = r;
    return OWNED_COPY_OK;
fail:
    owned_copy_request_dispose(&r);
    return s;
}
owned_copy_status owned_copy_request_read(const owned_copy_request *r, owned_copy_normalized *out)
{
    if (!out) return OWNED_COPY_INVALID;
    *out = (owned_copy_normalized){0};
    if (!r) return OWNED_COPY_INVALID;
    *out = (owned_copy_normalized){view(r->subject), view(r->operation), true};
    return OWNED_COPY_OK;
}
