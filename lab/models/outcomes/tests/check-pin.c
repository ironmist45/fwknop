#include "pin-model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const unsigned char old_bytes[]={0x61,0,0x62,0xff};
static const unsigned char new_bytes[]={0x63,0,0x64,0x01,0x02};
static backing_pin_registry fresh(void)
{
    backing_pin_registry r={0};
    r.pool.value.incarnation.bytes[0]=0x21;
    r.pool.value.serial=1;
    return r;
}
static fwk_mem_handle publish(backing_pin_registry *r)
{
    fwk_mem_handle h={0};
    assert(backing_pin_publish(r,(fwk_mem_handle){0},old_bytes,sizeof old_bytes,false,&h)==FWK_MEM_OK);
    assert(h.pool.value.serial==1 && h.object.value.serial==r->object_serial);
    assert(h.object.value.incarnation.bytes[0]==0x21);
    return h;
}
static void destroy(backing_pin_registry *r,fwk_mem_handle h)
{
    size_t i;
    for (i=0;i<BACKING_PIN_OBJECTS;++i) {
        if (r->objects[i].id.value.serial==h.object.value.serial) {
            if (!r->objects[i].retired) assert(backing_pin_retire(r,h)==FWK_MEM_OK);
            break;
        }
    }
    assert(backing_pin_reclaim(r,h,true)==FWK_MEM_OK);
}
static fwk_mem_pin acquire(backing_pin_registry *r,fwk_mem_handle h)
{
    fwk_mem_pin p={0};
    uint64_t prior=r->ticket_serial;
    assert(backing_pin_acquire(r,h,&p)==FWK_MEM_OK);
    assert(p.ticket.value.serial==prior+1 && r->ticket_serial==prior+1);
    assert(p.ticket.value.incarnation.bytes[0]==0x21);
    assert(p.object.object.value.serial==h.object.value.serial);
    return p;
}
static void reject_acquire(backing_pin_registry *r,fwk_mem_handle h,fwk_mem_pin *p,fwk_mem_status want)
{
    unsigned char before[sizeof *r], token[sizeof *p];
    memcpy(before,r,sizeof *r);
    if(p) memcpy(token,p,sizeof *p);
    assert(backing_pin_acquire(r,h,p)==want);
    assert(memcmp(before,r,sizeof *r)==0);
    if(p) assert(memcmp(token,p,sizeof *p)==0);
}
static void reject_release(backing_pin_registry *r,fwk_mem_pin *p,fwk_mem_status want)
{
    unsigned char before[sizeof *r], token[sizeof *p];
    memcpy(before,r,sizeof *r);
    if(p) memcpy(token,p,sizeof *p);
    assert(backing_pin_release(r,p)==want);
    assert(memcmp(before,r,sizeof *r)==0);
    if(p) assert(memcmp(token,p,sizeof *p)==0);
}
static void view_check(const backing_pin_registry *r,fwk_mem_pin p,fwk_mem_slice slice,
                       fwk_mem_status want,const unsigned char *expected)
{
    unsigned char before[sizeof *r];
    fwk_mem_view v={old_bytes,99};
    memcpy(before,r,sizeof *r);
    assert(backing_pin_view(r,p,slice,&v)==want);
    assert(memcmp(before,r,sizeof *r)==0);
    if(want!=FWK_MEM_OK || slice.length==0) assert(!v.data && v.length==0);
    else { assert(v.data && v.length==slice.length); assert(memcmp(v.data,expected,v.length)==0); }
}
static bool zero_id(fwk_id id)
{
    const unsigned char zeros[16]={0};
    return id.serial==0 && !memcmp(id.incarnation.bytes,zeros,sizeof zeros);
}
static void release(backing_pin_registry *r,fwk_mem_pin *p)
{
    size_t prior=r->frees;
    assert(backing_pin_release(r,p)==FWK_MEM_OK);
    assert(zero_id(p->ticket.value) && zero_id(p->object.object.value) &&
           zero_id(p->object.pool.value));
    assert(r->frees==prior); /* never auto-reclaim */
}
static void row(const char *id,const char *status) { printf("%s\t%s\tPASS\n",id,status); }
static void originals(void)
{
    backing_pin_registry r;
    fwk_mem_handle h,h2,h3,bad;
    fwk_mem_pin a,b,c,copy;
    fwk_mem_view old_view;
    unsigned char snapshot[sizeof r];

    r=fresh(); h=publish(&r); a=acquire(&r,h); b=acquire(&r,h);
    assert(a.ticket.value.serial==1 && b.ticket.value.serial==2 && r.objects[0].pins==2);
    release(&r,&a); assert(r.objects[0].pins==1); release(&r,&b); destroy(&r,h);
    assert(r.allocations==1 && r.frees==1); row("MO-14","OK");

    r=fresh(); h=publish(&r); a=acquire(&r,h); b=acquire(&r,h); c=(fwk_mem_pin){0};
    reject_acquire(&r,h,&c,FWK_MEM_LIMIT); view_check(&r,a,(fwk_mem_slice){0,4},FWK_MEM_OK,old_bytes);
    view_check(&r,b,(fwk_mem_slice){0,4},FWK_MEM_OK,old_bytes);
    release(&r,&a); release(&r,&b); destroy(&r,h); row("MO-15","LIMIT");

    r=fresh(); h=publish(&r); r.ticket_serial=UINT64_MAX-1; a=acquire(&r,h);
    assert(a.ticket.value.serial==UINT64_MAX); b=(fwk_mem_pin){0};
    reject_acquire(&r,h,&b,FWK_MEM_OVERFLOW); release(&r,&a);
    reject_acquire(&r,h,&b,FWK_MEM_OVERFLOW); destroy(&r,h); row("MO-16","OVERFLOW");

    r=fresh(); h=publish(&r); bad=h; bad.pool.value.incarnation.bytes[0]=0x22;
    a=(fwk_mem_pin){0}; reject_acquire(&r,bad,&a,FWK_MEM_STALE);
    destroy(&r,h); h2=publish(&r); assert(h2.object.value.serial==2);
    reject_acquire(&r,h,&a,FWK_MEM_STALE); destroy(&r,h2); row("MO-17","STALE");

    r=fresh(); h=publish(&r); a=acquire(&r,h); copy=a; b=acquire(&r,h);
    release(&r,&a); assert(r.objects[0].pins==1);
    reject_release(&r,&copy,FWK_MEM_STALE); assert(r.objects[0].pins==1);
    c=acquire(&r,h); assert(c.ticket.value.serial==3);
    reject_release(&r,&copy,FWK_MEM_STALE); assert(r.objects[0].pins==2);
    release(&r,&b); release(&r,&c); destroy(&r,h); row("MO-18","STALE");

    r=fresh(); h=publish(&r); a=acquire(&r,h); assert(backing_pin_retire(&r,h)==FWK_MEM_OK);
    view_check(&r,a,(fwk_mem_slice){0,4},FWK_MEM_OK,old_bytes);
    assert(r.objects[0].retired && !r.objects[0].retired_pin_eligible);
    memcpy(snapshot,&r,sizeof r); assert(backing_pin_reclaim(&r,h,true)==FWK_MEM_BUSY);
    assert(!memcmp(snapshot,&r,sizeof r)); release(&r,&a); assert(r.frees==0);
    destroy(&r,h); row("MO-19","OK");

    r=fresh(); h=publish(&r); a=acquire(&r,h); assert(backing_pin_retire(&r,h)==FWK_MEM_OK);
    b=(fwk_mem_pin){0}; reject_acquire(&r,h,&b,FWK_MEM_BUSY);
    view_check(&r,a,(fwk_mem_slice){1,2},FWK_MEM_OK,old_bytes+1);
    release(&r,&a); destroy(&r,h); row("MO-20","BUSY");

    r=fresh(); h=publish(&r); a=acquire(&r,h);
    assert(backing_pin_view(&r,a,(fwk_mem_slice){0,4},&old_view)==FWK_MEM_OK);
    h2=(fwk_mem_handle){0}; assert(backing_pin_publish(&r,h,new_bytes,5,false,&h2)==FWK_MEM_OK);
    assert(h2.object.value.serial==2 && r.objects[0].retired && !r.objects[1].retired);
    assert(old_view.data==r.objects[0].arena && old_view.data!=r.objects[1].arena);
    assert(!memcmp(old_view.data,old_bytes,4)); b=acquire(&r,h2);
    view_check(&r,b,(fwk_mem_slice){0,5},FWK_MEM_OK,new_bytes);
    h3=(fwk_mem_handle){0}; memcpy(snapshot,&r,sizeof r);
    assert(backing_pin_publish(&r,h2,old_bytes,4,false,&h3)==FWK_MEM_LIMIT);
    assert(!memcmp(snapshot,&r,sizeof r) && !h3.object.value.serial);
    release(&r,&a); assert(r.frees==0); /* old_view must no longer be used */
    destroy(&r,h); view_check(&r,b,(fwk_mem_slice){0,5},FWK_MEM_OK,new_bytes);
    release(&r,&b); destroy(&r,h2); assert(r.allocations==2 && r.frees==2); row("MO-21","OK");

    r=fresh(); h=publish(&r); a=acquire(&r,h);
    view_check(&r,a,(fwk_mem_slice){4,0},FWK_MEM_OK,NULL);
    release(&r,&a); destroy(&r,h); row("MO-22","OK");

    r=fresh(); h=publish(&r); a=acquire(&r,h);
    view_check(&r,a,(fwk_mem_slice){5,0},FWK_MEM_INVALID,NULL);
    view_check(&r,a,(fwk_mem_slice){3,2},FWK_MEM_INVALID,NULL);
    view_check(&r,a,(fwk_mem_slice){SIZE_MAX,1},FWK_MEM_INVALID,NULL);
    view_check(&r,a,(fwk_mem_slice){1,SIZE_MAX},FWK_MEM_INVALID,NULL);
    release(&r,&a); destroy(&r,h); row("MO-23","INVALID");

    r=fresh(); h=publish(&r); a=acquire(&r,h); copy=a; release(&r,&a);
    view_check(&r,copy,(fwk_mem_slice){0,4},FWK_MEM_STALE,NULL);
    b=acquire(&r,h); c=b; c.object.pool.value.incarnation.bytes[0]=0x22;
    view_check(&r,c,(fwk_mem_slice){0,4},FWK_MEM_STALE,NULL);
    release(&r,&b); destroy(&r,h); row("MO-24","STALE");

    r=fresh(); h=publish(&r); a=acquire(&r,h); reject_acquire(&r,h,&a,FWK_MEM_INVALID);
    assert(r.objects[0].pins==1); release(&r,&a); destroy(&r,h); row("MO-53","INVALID");
}
static void supplementary(void)
{
    backing_pin_registry r=fresh(); fwk_mem_handle h=publish(&r), next={0};
    fwk_mem_pin p=acquire(&r,h), q={0}, bad=p;
    unsigned char before[sizeof r];
    memcpy(before,&r,sizeof r);
    assert(backing_pin_publish(&r,h,new_bytes,5,true,&next)==FWK_MEM_NOMEM);
    assert(!memcmp(before,&r,sizeof r) && !next.object.value.serial);
    view_check(&r,p,(fwk_mem_slice){0,4},FWK_MEM_OK,old_bytes);
    reject_acquire(&r,h,NULL,FWK_MEM_INVALID); reject_release(&r,NULL,FWK_MEM_INVALID);
    reject_release(&r,&q,FWK_MEM_INVALID);
    q.ticket.value.serial=1; reject_acquire(&r,h,&q,FWK_MEM_INVALID); q=(fwk_mem_pin){0};
    bad.ticket.value.incarnation.bytes[0]=0x22; reject_release(&r,&bad,FWK_MEM_STALE);
    bad=p; bad.object.object.value.serial=2; reject_release(&r,&bad,FWK_MEM_STALE);
    assert(backing_pin_view(&r,p,(fwk_mem_slice){0,1},NULL)==FWK_MEM_INVALID);
    ++r.objects[0].pins; reject_acquire(&r,h,&q,FWK_MEM_CONTRADICTION); --r.objects[0].pins;
    assert(backing_pin_retire(&r,h)==FWK_MEM_OK);
    /* Explicit fixture owner eligibility, not real authority. */
    r.objects[0].retired_pin_eligible=true; q=acquire(&r,h);
    release(&r,&p); release(&r,&q);
    memcpy(before,&r,sizeof r); assert(backing_pin_reclaim(&r,h,false)==FWK_MEM_BUSY);
    assert(!memcmp(before,&r,sizeof r)); destroy(&r,h);
    r.object_serial=UINT64_MAX;
    assert(backing_pin_publish(&r,(fwk_mem_handle){0},old_bytes,4,false,&next)==FWK_MEM_OVERFLOW);
    assert(r.allocations==r.frees);
    puts("SUPPLEMENTAL_TRACE=PASS");
}
static void range_oracle(void)
{
    backing_pin_registry r=fresh(); fwk_mem_handle h=publish(&r); fwk_mem_pin p=acquire(&r,h);
    size_t i,j; unsigned valid=0,invalid=0;
    for(i=0;i<8;++i) for(j=0;j<8;++j) {
        /* Independent small-domain oracle; sum cannot overflow. */
        bool ok=i+j<=sizeof old_bytes;
        view_check(&r,p,(fwk_mem_slice){i,j},ok?FWK_MEM_OK:FWK_MEM_INVALID,
                   ok&&j?old_bytes+i:NULL);
        if(ok) ++valid; else ++invalid;
    }
    assert(valid==15 && invalid==49);
    release(&r,&p); destroy(&r,h);
    printf("RANGE_ORACLE=%u/%u PASS\n",valid+invalid,64u);
}
/* Independent finite state oracle: abstract live-token flags and retirement,
 * without using model lookup/count helpers. Six actions, four-step traces. */
static void trace_oracle(void)
{
    unsigned code,steps=0;
    for(code=0;code<1296;++code) {
        backing_pin_registry r=fresh(); fwk_mem_handle h=publish(&r);
        fwk_mem_pin p[2]={0}; bool active[2]={false,false}, retired=false;
        uint64_t serial=0; unsigned n=code,k;
        for(k=0;k<4;++k) {
            unsigned op=n%6; fwk_mem_status want,got;
            unsigned char before[sizeof r], before_tokens[sizeof p];
            memcpy(before,&r,sizeof r); memcpy(before_tokens,p,sizeof p); n/=6;
            if(op<2) {
                want=active[op]?FWK_MEM_INVALID:retired?FWK_MEM_BUSY:FWK_MEM_OK;
                got=backing_pin_acquire(&r,h,&p[op]);
                if(want==FWK_MEM_OK) {active[op]=true; ++serial; assert(p[op].ticket.value.serial==serial);}
            } else if(op<4) {
                unsigned i=op-2; want=active[i]?FWK_MEM_OK:FWK_MEM_INVALID;
                got=backing_pin_release(&r,&p[i]); if(want==FWK_MEM_OK) active[i]=false;
            } else if(op==4) {
                want=retired?FWK_MEM_BUSY:FWK_MEM_OK; got=backing_pin_retire(&r,h); retired=true;
            } else {
                fwk_mem_view v={old_bytes,99}; want=active[0]?FWK_MEM_OK:FWK_MEM_INVALID;
                got=backing_pin_view(&r,p[0],(fwk_mem_slice){0,4},&v);
                if(want==FWK_MEM_OK) assert(v.length==4 && !memcmp(v.data,old_bytes,4));
                else assert(!v.data && !v.length);
            }
            assert(got==want && r.ticket_serial==serial);
            if(want!=FWK_MEM_OK || op==5) {
                assert(!memcmp(before,&r,sizeof r));
                assert(!memcmp(before_tokens,p,sizeof p));
            }
            assert(r.objects[0].pins==(size_t)active[0]+(size_t)active[1]);
            assert(r.objects[0].retired==retired && r.frees==0 && r.allocations==1);
            assert((p[0].ticket.value.serial!=0)==active[0] && (p[1].ticket.value.serial!=0)==active[1]);
            ++steps;
        }
        if(active[0]) release(&r,&p[0]);
        if(active[1]) release(&r,&p[1]);
        destroy(&r,h); assert(r.allocations==r.frees);
    }
    assert(steps==5184); printf("TRACE_ORACLE=1296 traces; %u steps PASS\n",steps);
}
int main(void)
{
    originals(); supplementary(); range_oracle(); trace_oracle();
    puts("PIN_MODEL=PASS"); return 0;
}
