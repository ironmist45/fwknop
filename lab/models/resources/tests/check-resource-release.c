#include "resource-release-model.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { size_t allocs, frees; } tracker;
static void *allocate(void *ctx, size_t n)
{
    tracker *t = ctx;
    void *p = malloc(n);
    assert(p);
    ++t->allocs;
    return p;
}
static void release(void *ctx, void *p)
{
    tracker *t = ctx;
    assert(p && t->frees < t->allocs);
    ++t->frees;
    free(p);
}
static bool equal(generation_registry_id a, generation_registry_id b)
{
    return a.incarnation == b.incarnation && a.serial == b.serial;
}
typedef struct { resource_release_authority a; size_t reclaim_calls; } fixture;
static bool gate(void *ctx, generation_registry_gate_kind kind, generation_registry_id target, generation_registry_id active)
{
    fixture *f = ctx;
    if (kind != GENERATION_REGISTRY_GATE_RECLAIM) return true; /* unrelated fixture transitions */
    ++f->reclaim_calls;
    return resource_release_reclaim_gate(&f->a, kind, target, active);
}
static void publish(generation_registry *r, generation_registry_id id, generation_registry_id old)
{
    assert(generation_registry_validate(r,id) == GENERATION_REGISTRY_OK);
    assert(generation_registry_publish(r,id,old) == GENERATION_REGISTRY_OK);
}
static void check_state(generation_registry *r, generation_registry_id id, generation_registry_state expected, size_t n)
{
    generation_registry_state state;
    size_t pins;
    assert(generation_registry_inspect(r,id,&state,&pins) == GENERATION_REGISTRY_OK);
    assert(state == expected && pins == n);
}
static void authority_cases(void)
{
    tracker t = {0};
    fixture f = {0};
    generation_registry *r = NULL;
    generation_registry_id a = {0}, b = {0}, active = {0};
    generation_registry_pin pin = {0}, neighbor = {0};
    const unsigned char n[] = {'n'}, v[] = {'x',0,'z'};
    const owned_copy_entry e = {{n,sizeof n},{v,sizeof v}};
    owned_copy_entry view;
    generation_registry_limits l = {3,3,4096,UINT64_MAX,{8,64,4096}};
    resource_release_authority good;
    size_t i, frees, allocs, calls;
    assert(generation_registry_open((owned_copy_allocator){&t,allocate,release},l,17,gate,&f,&r) == GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(r,&e,1,&a) == GENERATION_REGISTRY_OK);
    publish(r,a,(generation_registry_id){0});
    assert(generation_registry_pin_active(r,a,&pin) == GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(r,&e,1,&b) == GENERATION_REGISTRY_OK);
    publish(r,b,a);
    assert(generation_registry_pin_active(r,b,&neighbor) == GENERATION_REGISTRY_OK);
    good = (resource_release_authority){{a,b,9,12,true},{a,b,9,12,true,true,true}};
    f.a = good;
    frees = t.frees; allocs = t.allocs;
    assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_BUSY && !f.reclaim_calls);
    check_state(r,a,GENERATION_REGISTRY_RETIRED_RETAINED,1);
    assert(generation_registry_read(r,pin,0,&view) == GENERATION_REGISTRY_OK && view.value.len == sizeof v);
    assert(!memcmp(view.value.data,v,sizeof v));
    assert(generation_registry_unpin(r,&pin) == GENERATION_REGISTRY_OK);
    for (i=0;i<14;++i) {
        f.a = good;
        switch(i) {
        case 0: f.a.proof.present=false; break;
        case 1: f.a.expected.available=false; break;
        case 2: f.a.proof.qualified=false; break;
        case 3: f.a.proof.redacted_context_complete=false; break;
        case 4: f.a.proof.epoch=8; break;
        case 5: f.a.proof.revision=11; break;
        case 6: f.a.proof.revision=13; break;
        case 7: f.a.proof.generation=b; break;
        case 8: f.a.proof.generation.incarnation=18; break;
        case 9: f.a.proof.active=a; break;
        case 10: f.a.expected.generation=b; f.a.proof.generation=b; break;
        case 11: f.a.expected.active=a; f.a.proof.active=a; break;
        case 12: f.a.expected.epoch=0; f.a.proof.epoch=0; break;
        case 13: f.a.expected.revision=0; f.a.proof.revision=0; break;
        default: assert(0);
        }
        calls=f.reclaim_calls;
        assert(generation_registry_reclaim(r,a) == GENERATION_REGISTRY_DENIED && f.reclaim_calls == calls+1);
        assert(t.allocs==allocs && t.frees==frees);
        check_state(r,a,GENERATION_REGISTRY_RETIRED_RETAINED,0);
        check_state(r,b,GENERATION_REGISTRY_ACTIVE,1);
        assert(generation_registry_active(r,&active)==GENERATION_REGISTRY_OK && equal(active,b));
        assert(generation_registry_read(r,neighbor,0,&view)==GENERATION_REGISTRY_OK && view.value.len==sizeof v);
        assert(!memcmp(view.value.data,v,sizeof v));
    }
    f.a=good;
    assert(generation_registry_reclaim(r,b)==GENERATION_REGISTRY_STATE);
    assert(generation_registry_reclaim(r,a)==GENERATION_REGISTRY_OK && t.frees>frees && t.allocs==allocs);
    frees=t.frees;
    assert(generation_registry_reclaim(r,a)==GENERATION_REGISTRY_STALE && t.frees==frees);
    check_state(r,b,GENERATION_REGISTRY_ACTIVE,1);
    assert(generation_registry_read(r,neighbor,0,&view)==GENERATION_REGISTRY_OK && !memcmp(view.value.data,v,sizeof v));
    assert(generation_registry_unpin(r,&neighbor)==GENERATION_REGISTRY_OK);
    assert(generation_registry_retire(r,b)==GENERATION_REGISTRY_OK);
    assert(generation_registry_reclaim(r,b)==GENERATION_REGISTRY_DENIED && t.frees==frees);
    f.a=(resource_release_authority){{b,{0},9,13,true},{b,{0},9,13,true,true,true}};
    assert(generation_registry_reclaim(r,b)==GENERATION_REGISTRY_OK);
    assert(generation_registry_close(&r)==GENERATION_REGISTRY_OK && !r && t.allocs==t.frees);
    printf("AUTHORITY_REJECTIONS=15 PIN_BUSY=1 RECLAIM_OK=2 ALLOC=%zu FREE=%zu PASS\n",t.allocs,t.frees);
}
typedef struct { int *slot, fd, raw, error; size_t calls; } close_fixture;
static int adapter(void *ctx,int fd)
{
    close_fixture *f=ctx;
    assert(*f->slot==-1 && fd==f->fd && !f->calls);
    ++f->calls;
    errno=f->error;
    return f->raw;
}
static void fd_cases(void)
{
    const int fds[]={0,9};
    const int errors[]={0,EIO,EINTR,EBADF,ENOSPC};
    size_t i,j;
    int slot;
    close_fixture f;
    resource_release_close_result r;
    for(i=0;i<2;++i) for(j=0;j<5;++j) {
        slot=fds[i];
        f=(close_fixture){&slot,slot,j ? -1 : 0,errors[j],0};
        errno=EDOM;
        r=resource_release_fd(&slot,adapter,&f);
        assert(r.attempted && r.fd==fds[i] && r.raw_result==f.raw);
        assert(r.status==(j ? RESOURCE_RELEASE_CLOSE_ERROR : RESOURCE_RELEASE_CLOSED));
        assert(r.error_number==errors[j] && errno==EDOM && slot==-1 && f.calls==1);
        r=resource_release_fd(&slot,adapter,&f);
        assert(r.status==RESOURCE_RELEASE_EMPTY && !r.attempted && f.calls==1 && errno==EDOM);
    }
    slot=0; f=(close_fixture){&slot,0,-1,0,0};
    r=resource_release_fd(&slot,adapter,&f);
    assert(r.status==RESOURCE_RELEASE_ADAPTER_ERROR && r.attempted && slot==-1 && f.calls==1);
    slot=0; f=(close_fixture){&slot,0,1,EIO,0};
    r=resource_release_fd(&slot,adapter,&f);
    assert(r.status==RESOURCE_RELEASE_ADAPTER_ERROR && r.raw_result==1 && r.error_number==EIO && slot==-1);
    slot=-2;
    assert(resource_release_fd(&slot,adapter,&f).status==RESOURCE_RELEASE_INVALID && slot==-2);
    slot=0;
    assert(resource_release_fd(&slot,NULL,&f).status==RESOURCE_RELEASE_INVALID && slot==0);
    assert(resource_release_fd(NULL,adapter,&f).status==RESOURCE_RELEASE_INVALID);
    printf("FD_TRACES=10 ADAPTER_ERRORS=2 INVALID=3 PASS\n");
}
int main(void)
{
    authority_cases(); fd_cases(); return 0;
}
