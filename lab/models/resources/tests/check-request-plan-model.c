#include "request-plan-model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { void *live[16]; size_t n, calls, fail, allocs, frees; } track;
static void *allocate(void *ctx, size_t bytes)
{
    track *t = ctx;
    void *p;
    ++t->calls;
    if (t->calls == t->fail) return NULL;
    assert(bytes && t->n < 16);
    p = malloc(bytes);
    assert(p);
    t->live[t->n++] = p;
    ++t->allocs;
    return p;
}
static void release(void *ctx, void *p)
{
    track *t = ctx;
    assert(t->n && t->live[t->n-1] == p);
    --t->n;
    t->live[t->n] = NULL;
    ++t->frees;
    free(p);
}
static owned_copy_allocator allocator(track *t)
{
    return (owned_copy_allocator){t, allocate, release};
}
static const owned_copy_limits limits = {3, 32, 4096};
static const unsigned char expected[3][4] = {{'a',0,'b','c'}, {'d','e','f','g'}, {'h','i','j','k'}};
typedef struct { unsigned char scratch[4], excluded[16]; size_t calls, reject; unsigned mode; } source;
static bool getter(void *ctx, request_plan_field f, owned_copy_span *out)
{
    source *s = ctx;
    assert((size_t)f == s->calls && (unsigned)f < REQUEST_PLAN_FIELD_COUNT);
    ++s->calls;
    memcpy(s->scratch, expected[f], sizeof(s->scratch));
    *out = (owned_copy_span){s->scratch, sizeof(s->scratch)};
    if (s->calls != s->reject) return true;
    switch (s->mode) {
    case 0: return false;
    case 1: out->data = NULL; break;
    case 2: out->len = 0; break;
    case 3: out->len = 33; break;
    default: assert(0);
    }
    return true;
}
static void check_request(const access_request_snapshot *r)
{
    size_t i;
    for (i = 0; i < REQUEST_PLAN_FIELD_COUNT; ++i) {
        owned_copy_span v = {0};
        assert(access_request_snapshot_read(r, (request_plan_field)i, &v) == OWNED_COPY_OK);
        assert(v.len == 4 && !memcmp(v.data, expected[i], 4));
    }
}
static void check_plan(const request_plan *p)
{
    size_t i, count = 0;
    for (i = 0; i < REQUEST_PLAN_FIELD_COUNT; ++i) {
        owned_copy_span v = {0};
        assert(request_plan_read(p, (request_plan_field)i, &v) == OWNED_COPY_OK);
        assert(v.len == 4 && !memcmp(v.data, expected[i], 4));
    }
    assert(request_plan_evidence(p, &count) == OWNED_COPY_OK && count == 3);
}
int main(void)
{
    track a = {0}, b = {0};
    access_request_snapshot *r = NULL;
    request_plan *p = NULL;
    size_t i, j;
    source *s = malloc(sizeof(*s));
    assert(s);
    for (i = 1; i <= 4; ++i) {
        *s = (source){0}; a.calls = 0; a.fail = i;
        assert(access_request_snapshot_prepare(allocator(&a), limits, getter, s, &r) == OWNED_COPY_NOMEM);
        assert(!r && !a.n && a.allocs == a.frees);
    }
    a.fail = 0;
    for (i = 1; i <= 3; ++i) {
        for (j = 0; j < 4; ++j) {
            *s = (source){0}; s->reject = i; s->mode = (unsigned)j;
            assert(access_request_snapshot_prepare(allocator(&a), limits, getter, s, &r) == (j == 3 ? OWNED_COPY_LIMIT : OWNED_COPY_INVALID));
            assert(!r && !a.n && a.allocs == a.frees && s->calls == i);
        }
    }
    *s = (source){0}; memset(s->excluded, 0x7f, sizeof(s->excluded));
    assert(access_request_snapshot_prepare(allocator(&a), limits, getter, s, &r) == OWNED_COPY_OK);
    assert(s->calls == 3);
    memset(s, 0x55, sizeof(*s)); free(s);
    check_request(r);
    for (i = 1; i <= 4; ++i) {
        owned_copy_span before[3], after = {0};
        for (j = 0; j < 3; ++j) assert(access_request_snapshot_read(r, (request_plan_field)j, &before[j]) == OWNED_COPY_OK);
        b.calls = 0; b.fail = i;
        assert(request_plan_prepare(allocator(&b), limits, r, &p) == OWNED_COPY_NOMEM);
        assert(!p && !b.n && b.allocs == b.frees);
        check_request(r);
        for (j = 0; j < 3; ++j) {
            assert(access_request_snapshot_read(r, (request_plan_field)j, &after) == OWNED_COPY_OK);
            assert(after.data == before[j].data && after.len == before[j].len);
        }
    }
    b.fail = 0;
    assert(request_plan_prepare(allocator(&b), (owned_copy_limits){2,32,4096}, r, &p) == OWNED_COPY_LIMIT && !p);
    assert(request_plan_prepare(allocator(&b), (owned_copy_limits){3,3,4096}, r, &p) == OWNED_COPY_LIMIT && !p);
    assert(request_plan_prepare(allocator(&b), (owned_copy_limits){3,32,1}, r, &p) == OWNED_COPY_LIMIT && !p);
    assert(request_plan_prepare(allocator(&b), limits, r, &p) == OWNED_COPY_OK);
    for (j = 0; j < 3; ++j) {
        owned_copy_span x = {0}, y = {0};
        assert(access_request_snapshot_read(r, (request_plan_field)j, &x) == OWNED_COPY_OK);
        assert(request_plan_read(p, (request_plan_field)j, &y) == OWNED_COPY_OK);
        assert(x.data != y.data && x.len == y.len);
    }
    { request_plan *saved = p; assert(request_plan_prepare(allocator(&b), limits, r, &p) == OWNED_COPY_INVALID && p == saved); }
    access_request_snapshot_dispose(&r); access_request_snapshot_dispose(&r);
    assert(!r && !a.n && a.allocs == a.frees);
    check_plan(p);
    { owned_copy_span v = {expected[0],4}; assert(request_plan_read(p, REQUEST_PLAN_FIELD_COUNT, &v) == OWNED_COPY_INVALID && !v.data && !v.len); }
    request_plan_dispose(&p); request_plan_dispose(&p);
    assert(!p && !b.n && b.allocs == b.frees);
    printf("REQUEST_FAILPOINTS=4 PLAN_FAILPOINTS=4 GETTER_REJECTIONS=12 PLAN_LIMIT_REJECTIONS=3 ALLOC_FREE=%zu/%zu\n", a.allocs+b.allocs, a.frees+b.frees);
    puts("STATUS=C5C1B_MODEL_PASS");
    return 0;
}
