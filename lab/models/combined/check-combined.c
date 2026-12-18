#include "resource-release-model.h"
#include "emergency-retention-model.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef struct { size_t allocs, frees; } counter;
static void *allocate(void *ctx, size_t size)
{
    counter *c = ctx;
    void *p = malloc(size);
    assert(p);
    ++c->allocs;
    return p;
}
static void release(void *ctx, void *p)
{
    counter *c = ctx;
    assert(p && c->frees < c->allocs);
    ++c->frees;
    free(p);
}
static bool gate(void *ctx, generation_registry_gate_kind kind, generation_registry_id target, generation_registry_id active)
{
    if (kind != GENERATION_REGISTRY_GATE_RECLAIM) return true;
    return resource_release_reclaim_gate(ctx, kind, target, active);
}
typedef struct { generation_registry *registry; generation_registry_pin pin; } source;
static bool getter(void *ctx, request_plan_field field, owned_copy_span *out)
{
    source *s = ctx;
    owned_copy_entry e;
    if (generation_registry_read(s->registry, s->pin, 0, &e) != GENERATION_REGISTRY_OK) return false;
    if (field == REQUEST_PLAN_SUBJECT) *out = e.name;
    else if (field == REQUEST_PLAN_OPERATION || field == REQUEST_PLAN_LABEL) *out = e.value;
    else return false;
    return true;
}
static int close_adapter(void *ctx, int fd)
{
    size_t *calls = ctx;
    assert(fd == 0);
    ++*calls;
    return 0;
}
int main(void)
{
    counter count = {0};
    owned_copy_allocator alloc = {&count, allocate, release};
    generation_registry *generations = NULL;
    attempt_registry *records = NULL;
    emergency_retention_world *retention = NULL;
    access_request_snapshot *request = NULL;
    request_plan *plan = NULL;
    generation_registry_id old = {0}, current = {0};
    resource_release_authority authority = {0};
    generation_registry_limits limits = {3,3,4096,UINT64_MAX,{8,64,4096}};
    owned_copy_limits copy = {3,64,4096};
    const unsigned char name[] = {'n'}, value[] = {'a',0,'b'}, newer[] = {'c'};
    owned_copy_entry e = {{name,sizeof name},{value,sizeof value}};
    owned_copy_entry next = {{name,sizeof name},{newer,sizeof newer}};
    source s = {0};
    owned_copy_span view;
    attempt_registry_refs refs = {0};
    attempt_registry_report report = {0};
    attempt_registry_obligation obligation = {0};
    emergency_retention_record retained = {0};
    int fd = 0;
    size_t calls = 0;
    assert(generation_registry_open(alloc,limits,101,gate,&authority,&generations)==GENERATION_REGISTRY_OK);
    assert(generation_registry_prepare(generations,&e,1,&old)==GENERATION_REGISTRY_OK);
    assert(generation_registry_validate(generations,old)==GENERATION_REGISTRY_OK);
    assert(generation_registry_publish(generations,old,(generation_registry_id){0})==GENERATION_REGISTRY_OK);
    s.registry=generations;
    assert(generation_registry_pin_active(generations,old,&s.pin)==GENERATION_REGISTRY_OK);
    assert(access_request_snapshot_prepare(alloc,copy,getter,&s,&request)==OWNED_COPY_OK);
    assert(request_plan_prepare(alloc,copy,request,&plan)==OWNED_COPY_OK);
    access_request_snapshot_dispose(&request);
    assert(generation_registry_prepare(generations,&next,1,&current)==GENERATION_REGISTRY_OK);
    assert(generation_registry_validate(generations,current)==GENERATION_REGISTRY_OK);
    assert(generation_registry_publish(generations,current,old)==GENERATION_REGISTRY_OK);
    assert(generation_registry_unpin(generations,&s.pin)==GENERATION_REGISTRY_OK);
    authority=(resource_release_authority){{old,current,1,1,true},{old,current,1,1,true,true,true}};
    assert(generation_registry_reclaim(generations,old)==GENERATION_REGISTRY_OK);
    assert(request_plan_read(plan,REQUEST_PLAN_OPERATION,&view)==OWNED_COPY_OK);
    assert(view.len==sizeof value && !memcmp(view.data,value,sizeof value));
    assert(attempt_registry_open(alloc,102,UINT64_MAX,(attempt_registry_caps){1,1,1},&records)==ATTEMPT_REGISTRY_OK);
    assert(attempt_registry_enroll(records,plan,&refs)==ATTEMPT_REGISTRY_OK);
    request_plan_dispose(&plan);
    assert(attempt_registry_note_event(records,refs,&report)==ATTEMPT_REGISTRY_OK);
    assert(emergency_retention_open(alloc,(emergency_retention_caps){1,1,true},&retention)==EMERGENCY_RETENTION_OK);
    assert(emergency_retention_retain(retention,records,refs,1)==EMERGENCY_RETENTION_OK);
    assert(emergency_retention_read_ordinary(retention,0,&retained)==EMERGENCY_RETENTION_OK);
    assert(retained.refs.obligation.serial==refs.obligation.serial);
    assert(resource_release_fd(&fd,close_adapter,&calls).status==RESOURCE_RELEASE_CLOSED);
    assert(fd==-1 && calls==1);
    assert(attempt_registry_read_obligation(records,refs.obligation,&obligation)==ATTEMPT_REGISTRY_OK);
    assert(obligation.unresolved && obligation.fence_required);
    assert(generation_registry_retire(generations,current)==GENERATION_REGISTRY_OK);
    authority=(resource_release_authority){{current,{0},1,2,true},{current,{0},1,2,true,true,true}};
    assert(generation_registry_reclaim(generations,current)==GENERATION_REGISTRY_OK);
    assert(generation_registry_close(&generations)==GENERATION_REGISTRY_OK);
    /* Explicit teardown of synthetic test state, not settlement. */
    emergency_retention_destroy_test_world(&retention);
    attempt_registry_destroy_test_world(&records);
    assert(!request && !plan && !generations && !retention && !records);
    assert(count.allocs==count.frees);
    printf("COMBINED_LIFETIME=PASS ALLOC_FREE=%zu/%zu\n",count.allocs,count.frees);
    return 0;
}
