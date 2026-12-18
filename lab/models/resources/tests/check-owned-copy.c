#include "owned-copy.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { size_t calls, fail, allocs, frees, live; void *stack[16]; } tracker;
static void *allocate(void *ctx, size_t n)
{
    tracker *t = ctx;
    void *p;
    assert(n && t->live < sizeof(t->stack)/sizeof(t->stack[0]));
    if (++t->calls == t->fail) return NULL;
    p = malloc(n);
    assert(p);
    t->stack[t->live++] = p;
    ++t->allocs;
    return p;
}
static void release(void *ctx, void *p)
{
    tracker *t = ctx;
    assert(t->live && t->stack[t->live-1] == p);
    t->stack[--t->live] = NULL;
    ++t->frees;
    free(p);
}
static owned_copy_allocator allocator(tracker *t)
{
    return (owned_copy_allocator){t, allocate, release};
}
static const owned_copy_limits limits = {8, 64, 4096};
static void same(owned_copy_span a, const unsigned char *data, size_t n)
{
    assert(a.len == n && a.data && !memcmp(a.data, data, n));
}
static void config(void)
{
    unsigned char name[] = {'n'}, value[] = {'a',0,'b'}, name2[] = {'m'}, value2[] = {'x'};
    owned_copy_entry src[] = {{{name,1},{value,3}},{{name2,1},{value2,1}}};
    const unsigned char old[] = {'a',0,'b'};
    tracker t = {0};
    owned_copy_generation *active = NULL, *candidate = NULL, *original;
    owned_copy_entry oldview, oldsecond, v;
    size_t i, baseline, count;
    assert(owned_copy_generation_prepare(allocator(&t),limits,src,2,&active)==OWNED_COPY_OK);
    original=active;
    baseline=t.live;
    count=t.calls;
    assert(count==6 && baseline==6);
    assert(owned_copy_generation_at(active,0,&oldview)==OWNED_COPY_OK);
    assert(oldview.value.data!=value);
    assert(owned_copy_generation_at(active,1,&oldsecond)==OWNED_COPY_OK);
    assert(oldview.name.data!=name && oldsecond.name.data!=name2 && oldsecond.value.data!=value2);
    value[0]='c';
    for(i=1;i<=count;++i) {
        t.calls=0; t.fail=i;
        assert(owned_copy_generation_prepare(allocator(&t),limits,src,2,&candidate)==OWNED_COPY_NOMEM);
        assert(!candidate && active==original && t.live==baseline && t.calls==i);
        assert(owned_copy_generation_at(active,0,&v)==OWNED_COPY_OK);
        assert(v.value.data==oldview.value.data);
        same(v.value,old,3);
        assert(v.name.data==oldview.name.data);
        same(v.name,(const unsigned char *)"n",1);
        assert(owned_copy_generation_at(active,1,&v)==OWNED_COPY_OK);
        assert(v.name.data==oldsecond.name.data && v.value.data==oldsecond.value.data);
        same(v.name,(const unsigned char *)"m",1);
        same(v.value,(const unsigned char *)"x",1);
    }
    t.fail=0; t.calls=0;
    assert(owned_copy_generation_prepare(allocator(&t),limits,src,2,&candidate)==OWNED_COPY_OK);
    assert(candidate!=active);
    memset(value,'z',sizeof value);
    name[0]='q'; name2[0]='q'; value2[0]='q';
    assert(owned_copy_generation_at(candidate,0,&v)==OWNED_COPY_OK);
    assert(v.value.data!=value && v.value.data!=oldview.value.data);
    same(v.value,(const unsigned char[]){'c',0,'b'},3);
    same(v.name,(const unsigned char *)"n",1);
    assert(owned_copy_generation_at(candidate,1,&v)==OWNED_COPY_OK);
    same(v.name,(const unsigned char *)"m",1);
    same(v.value,(const unsigned char *)"x",1);
    assert(owned_copy_generation_at(active,0,&v)==OWNED_COPY_OK);
    same(v.value,old,3);
    same(v.name,(const unsigned char *)"n",1);
    assert(owned_copy_generation_at(active,1,&v)==OWNED_COPY_OK);
    same(v.name,(const unsigned char *)"m",1);
    same(v.value,(const unsigned char *)"x",1);
    owned_copy_generation_dispose(&candidate);
    owned_copy_generation_dispose(&active);
    assert(!active && !candidate && !t.live && t.allocs==t.frees);
    printf("MO12_DEEP_COPY_ORDINALS=6/6 alloc=%zu free=%zu\n",t.allocs,t.frees);
}
static void request(void)
{
    struct { unsigned char subject[3], operation[2], raw[6], rejected[3]; } *source=malloc(sizeof *source);
    tracker t={0}; owned_copy_request *r=NULL;
    owned_copy_normalized input, output;
    size_t i;
    assert(source);
    memcpy(source->subject,"abc",3); memcpy(source->operation,"op",2);
    memcpy(source->raw,"SECRET",6); memcpy(source->rejected,"bad",3);
    input=(owned_copy_normalized){{source->subject,3},{source->operation,2},true};
    for(i=1;i<=3;++i) {
        t.calls=0;t.fail=i;
        assert(owned_copy_request_prepare(allocator(&t),limits,&input,&r)==OWNED_COPY_NOMEM);
        assert(!r && !t.live && t.calls==i);
    }
    t.calls=0;t.fail=0;
    input.complete=false;
    assert(owned_copy_request_prepare(allocator(&t),limits,&input,&r)==OWNED_COPY_INVALID);
    assert(!r && !t.calls);
    input.complete=true;
    assert(owned_copy_request_prepare(allocator(&t),limits,&input,&r)==OWNED_COPY_OK);
    assert(owned_copy_request_read(r,&output)==OWNED_COPY_OK);
    assert(output.subject.data!=source->subject && output.operation.data!=source->operation);
    memset(source,0x55,sizeof *source);
    assert(owned_copy_request_read(r,&output)==OWNED_COPY_OK);
    same(output.subject,(const unsigned char *)"abc",3);
    same(output.operation,(const unsigned char *)"op",2);
    free(source); input=(owned_copy_normalized){0};
    assert(owned_copy_request_read(r,&output)==OWNED_COPY_OK);
    same(output.subject,(const unsigned char *)"abc",3);
    same(output.operation,(const unsigned char *)"op",2);
    owned_copy_request_dispose(&r); owned_copy_request_dispose(&r);
    assert(!r && !t.live && t.allocs==t.frees);
    assert(owned_copy_request_read(NULL,&output)==OWNED_COPY_INVALID);
    assert(!output.complete && !output.subject.data && !output.operation.data);
    printf("MO13_DEEP_COPY_ORDINALS=3/3 alloc=%zu free=%zu\n",t.allocs,t.frees);
}
typedef struct {
    unsigned char scratch[3];
    size_t calls, fail, invalid, oversized, empty;
} getter_source;
static bool get_field(void *ctx, owned_copy_field field, owned_copy_span *out)
{
    getter_source *g = ctx;
    ++g->calls;
    assert(g->calls <= 2);
    assert(field == (g->calls == 1 ? OWNED_COPY_FIELD_SUBJECT : OWNED_COPY_FIELD_OPERATION));
    /* Both getters reuse the same storage; even failure changes the bytes. */
    memcpy(g->scratch, g->calls == 1 ? "abc" : "xyz", 3);
    *out = (owned_copy_span){g->scratch, 3};
    if (g->calls == g->invalid) out->data = NULL;
    if (g->calls == g->oversized) out->len = 65;
    if (g->calls == g->empty) *out = (owned_copy_span){0};
    return g->calls != g->fail;
}
static void getters(void)
{
    tracker t = {0};
    getter_source g = {0};
    owned_copy_request *r = NULL;
    owned_copy_normalized output = {0};
    size_t i;
    for (i = 1; i <= 2; ++i) {
        g = (getter_source){.fail=i}; t.calls=0;
        assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_INVALID);
        assert(!r && !t.live && g.calls==i && t.allocs==t.frees);
        g = (getter_source){.invalid=i}; t.calls=0;
        assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_INVALID);
        assert(!r && !t.live && g.calls==i && t.allocs==t.frees);
        g = (getter_source){.oversized=i}; t.calls=0;
        assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_LIMIT);
        assert(!r && !t.live && g.calls==i && t.allocs==t.frees);
        g = (getter_source){.empty=i}; t.calls=0;
        assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_INVALID);
        assert(!r && !t.live && g.calls==i && t.allocs==t.frees);
    }
    for (i = 1; i <= 3; ++i) {
        g = (getter_source){0}; t.calls=0; t.fail=i;
        assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_NOMEM);
        assert(!r && !t.live && t.calls==i && g.calls==i-1 && t.allocs==t.frees);
    }
    g = (getter_source){0}; t.calls=0; t.fail=0;
    assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_OK);
    assert(g.calls==2 && t.live==3);
    memset(g.scratch,0,sizeof g.scratch);
    assert(owned_copy_request_read(r,&output)==OWNED_COPY_OK);
    same(output.subject,(const unsigned char *)"abc",3);
    same(output.operation,(const unsigned char *)"xyz",3);
    assert(owned_copy_request_prepare_getters(allocator(&t),limits,get_field,&g,&r)==OWNED_COPY_INVALID);
    assert(g.calls==2 && t.calls==3 && t.live==3);
    owned_copy_request_dispose(&r);
    assert(!r && !t.live && t.allocs==t.frees);
    printf("MO13_GETTERS=PASS failure_cases=8 allocation_failures=3 alloc=%zu free=%zu\n",t.allocs,t.frees);
}
static void bounds(void)
{
    tracker t={0}; owned_copy_generation *g=NULL; owned_copy_request *r=NULL;
    const unsigned char x='x';
    owned_copy_entry e={{&x,1},{NULL,0}}, v;
    owned_copy_normalized input={{&x,1},{&x,1},true};
    owned_copy_limits small={0,0,0};
    assert(owned_copy_generation_prepare(allocator(&t),limits,&e,SIZE_MAX,&g)==OWNED_COPY_OVERFLOW);
    assert(owned_copy_generation_prepare(allocator(&t),small,&e,1,&g)==OWNED_COPY_LIMIT);
    assert(owned_copy_request_prepare(allocator(&t),small,&input,&r)==OWNED_COPY_LIMIT);
    assert(!t.calls && !g && !r);
    assert(owned_copy_generation_prepare(allocator(&t),limits,&e,1,&g)==OWNED_COPY_OK);
    assert(owned_copy_generation_at(g,0,&v)==OWNED_COPY_OK && !v.value.data && !v.value.len);
    assert(owned_copy_generation_prepare(allocator(&t),limits,&e,1,&g)==OWNED_COPY_INVALID);
    assert(owned_copy_generation_at(g,1,&v)==OWNED_COPY_INVALID && !v.name.data);
    owned_copy_generation_dispose(&g);
    assert(t.allocs==t.frees && !t.live);
    puts("BOUNDS_AND_OUTPUT_SLOT=PASS");
}
int main(void)
{
    config(); request(); getters(); bounds(); puts("OWNED_COPY_COPY_MODEL=PASS"); return 0;
}
