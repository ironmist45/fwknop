#include "constructor-model.h"
#include <stdlib.h>
#include <string.h>

static bool uuid_valid(fwk_uuid u)
{
    for (size_t i = 0; i < sizeof u.bytes; ++i)
        if (u.bytes[i]) return true;
    return false;
}
static bool id_valid(fwk_id a)
{
    return a.serial != 0 && uuid_valid(a.incarnation);
}
static bool id_equal(fwk_id a, fwk_id b)
{
    return id_valid(a) && id_valid(b) && a.serial == b.serial &&
        memcmp(a.incarnation.bytes, b.incarnation.bytes, sizeof a.incarnation.bytes) == 0;
}
static bool key_valid(const fwk_ev_outcome_key *k)
{
    return k && id_valid(k->request.value) && id_valid(k->generation.value) && uuid_valid(k->owner.value);
}
static bool key_equal(const fwk_ev_outcome_key *a, const fwk_ev_outcome_key *b)
{
    return key_valid(a) && key_valid(b) && id_equal(a->request.value,b->request.value) &&
        id_equal(a->generation.value,b->generation.value) &&
        memcmp(a->owner.value.bytes,b->owner.value.bytes,sizeof a->owner.value.bytes)==0;
}
/* Separate arithmetic for the design model; production must use fwk_size_*.
 * Do not compare padding or use memset as portable pointer initialization. */
static bool mul(size_t a, size_t b, size_t *v)
{
    if (a && b > SIZE_MAX/a) return false;
    *v=a*b; return true;
}
static bool add(size_t a, size_t b, size_t *v)
{
    if (a > SIZE_MAX-b) return false;
    *v=a+b; return true;
}
fwk_mem_status outcome_owner_measure(const fwk_mem_outcome_limits *l, fwk_mem_outcome_layout *out)
{
    if (!out) return FWK_MEM_INVALID;
    *out=(fwk_mem_outcome_layout){0};
    if (!l) return FWK_MEM_INVALID;
    fwk_mem_outcome_layout v={.fixed_bytes=sizeof(outcome_owner_outcome)};
    if (!mul(l->required_events,sizeof(fwk_mem_stored_fact),&v.required_bytes) ||
        !mul(l->diagnostic_events,sizeof(fwk_mem_stored_fact),&v.diagnostic_bytes) ||
        !mul(l->membership_entries,sizeof(fwk_mem_membership_entry),&v.membership_bytes) ||
        !add(v.fixed_bytes,v.required_bytes,&v.total_bytes) ||
        !add(v.total_bytes,v.diagnostic_bytes,&v.total_bytes) ||
        !add(v.total_bytes,v.membership_bytes,&v.total_bytes)) return FWK_MEM_OVERFLOW;
    if (v.fixed_bytes>PTRDIFF_MAX || v.required_bytes>PTRDIFF_MAX ||
        v.diagnostic_bytes>PTRDIFF_MAX || v.membership_bytes>PTRDIFF_MAX ||
        v.total_bytes>l->byte_limit) return FWK_MEM_LIMIT;
    *out=v;
    return FWK_MEM_OK;
}
static bool ledger_valid(const outcome_owner_ledger *l)
{
    size_t b=0,s=0;
    if (!l || !id_valid(l->pool.value) || !uuid_valid(l->runtime_epoch.value) || l->held.object_bytes>l->cap.object_bytes || l->held.slots>l->cap.slots) return false;
    for (size_t i=0;i<OUTCOME_OWNER_ROWS;++i) {
        const outcome_owner_row *r=&l->rows[i];
        if (!r->ticket) {
            if (r->instance || r->credit.object_bytes || r->credit.slots || r->context.value.serial || uuid_valid(r->context.value.incarnation)) return false;
            continue;
        }
        if (!r->instance || !id_valid(r->context.value) || r->ticket>l->serial ||
            (!r->credit.object_bytes || r->credit.slots != 1) ||
            !add(b,r->credit.object_bytes,&b) || !add(s,r->credit.slots,&s)) return false;
        for (size_t j=0;j<i;++j) if (l->rows[j].ticket && (l->rows[j].ticket==r->ticket || l->rows[j].instance==r->instance)) return false;
    }
    return b==l->held.object_bytes && s==l->held.slots;
}
fwk_mem_status outcome_owner_check_context(const outcome_owner_context *c,const fwk_ev_outcome_key *key)
{
    if (!c || !key_valid(key) || !key_valid(&c->value.request) ||
        !id_valid(c->value.id.value) || !uuid_valid(c->value.runtime_epoch.value) ||
        c->value.owner.kind!=FWK_PE_OWNER_K12 || !id_valid(c->value.owner.instance) ||
        c->value.pool_kind!=FWK_MEM_POOL_K12_OUTCOME || !c->ledger || !id_valid(c->value.pool.value)) return FWK_MEM_INVALID;
    if (c->value.state!=FWK_MEM_CONTEXT_OPEN && c->value.state!=FWK_MEM_CONTEXT_DRAINING) return FWK_MEM_INVALID;
    if (!key_equal(&c->value.request,key) || !id_equal(c->value.pool.value,c->ledger->pool.value) ||
        memcmp(c->value.runtime_epoch.value.bytes,c->ledger->runtime_epoch.value.bytes,sizeof c->ledger->runtime_epoch.value.bytes)!=0) return FWK_MEM_MISMATCH;
    if (!ledger_valid(c->ledger)) return FWK_MEM_CONTRADICTION;
    size_t count=0;
    for (size_t i=0;i<OUTCOME_OWNER_ROWS;++i)
        if (c->ledger->rows[i].ticket && id_equal(c->ledger->rows[i].context.value,c->value.id.value)) ++count;
    if (count!=c->value.owned_outcomes) return FWK_MEM_CONTRADICTION;
    return FWK_MEM_OK;
}
/* Common read-only preflight; accessible fixture objects only, not pointer validation. */
fwk_mem_status outcome_owner_check_outcome(const outcome_owner_outcome *o,size_t *row)
{
    if (!o || !row || !o->summary.causal.valid) return FWK_MEM_INVALID;
    fwk_mem_status st=outcome_owner_check_context(o->context,&o->summary.causal.key);
    if (st!=FWK_MEM_OK) return st;
    fwk_mem_outcome_layout v;
    if (outcome_owner_measure(&o->limits,&v)!=FWK_MEM_OK ||
        v.fixed_bytes!=o->layout.fixed_bytes || v.required_bytes!=o->layout.required_bytes ||
        v.diagnostic_bytes!=o->layout.diagnostic_bytes || v.membership_bytes!=o->layout.membership_bytes ||
        v.total_bytes!=o->layout.total_bytes ||
        (!!o->required != !!v.required_bytes) || (!!o->diagnostic != !!v.diagnostic_bytes) ||
        (!!o->membership != !!v.membership_bytes) || !o->ticket)
        return FWK_MEM_CONTRADICTION;
    const outcome_owner_context *c=o->context;
    for (size_t i=0;i<OUTCOME_OWNER_ROWS;++i) if (c->ledger->rows[i].ticket==o->ticket) {
        const outcome_owner_row *r=&c->ledger->rows[i];
        if (r->instance!=o || !id_equal(r->context.value,c->value.id.value) || r->credit.object_bytes!=v.total_bytes || r->credit.slots!=1)
            return FWK_MEM_CONTRADICTION;
        *row=i; return FWK_MEM_OK;
    }
    return FWK_MEM_STALE;
}
static fwk_mem_status reserve(outcome_owner_context *c, size_t bytes, size_t *row)
{
    outcome_owner_ledger *l=c->ledger;
    if (!ledger_valid(l)) return FWK_MEM_CONTRADICTION;
    if (bytes>l->cap.object_bytes-l->held.object_bytes || l->held.slots==l->cap.slots) return FWK_MEM_LIMIT;
    size_t i=0;
    while (i<OUTCOME_OWNER_ROWS && l->rows[i].ticket) ++i;
    if (i==OUTCOME_OWNER_ROWS) return FWK_MEM_LIMIT;
    if (l->serial==UINT64_MAX || c->value.owned_outcomes==SIZE_MAX) return FWK_MEM_OVERFLOW;
    l->rows[i]=(outcome_owner_row){.ticket=++l->serial,.context=c->value.id,.credit={bytes,1}};
    l->held.object_bytes+=bytes; ++l->held.slots; *row=i;
    return FWK_MEM_OK;
}
static void release_row(outcome_owner_ledger *l,size_t row)
{
    l->held.object_bytes-=l->rows[row].credit.object_bytes;
    l->held.slots-=l->rows[row].credit.slots;
    l->rows[row]=(outcome_owner_row){0};
}
static void *allocate(outcome_owner_trace *t,unsigned part,size_t bytes)
{
    ++t->calls;
    if (t->calls==t->fail_at) return NULL;
    void *p=malloc(bytes);
    if (p) {
        t->allocated[t->allocs]=part;
        t->bytes[t->allocs++]=bytes;
    }
    return p;
}
static void deallocate(outcome_owner_trace *t,unsigned part,void *p)
{
    if (p) { t->freed[t->frees++]=part; free(p); }
}
fwk_mem_status outcome_owner_prepare(outcome_owner_context *c,const fwk_ev_outcome_key *key,int prior,
                          const fwk_mem_outcome_limits *limits,outcome_owner_outcome **out,outcome_owner_trace *t)
{
    if (!t) return FWK_MEM_INVALID;
    unsigned fail=t->fail_at;
    *t=(outcome_owner_trace){.fail_at=fail};
    if (!out || *out || !limits) return FWK_MEM_INVALID;
    fwk_mem_status status=outcome_owner_check_context(c,key);
    if (status!=FWK_MEM_OK) return status;
    if (c->value.state==FWK_MEM_CONTEXT_DRAINING) return FWK_MEM_BUSY;
    fwk_mem_outcome_layout layout;
    status=outcome_owner_measure(limits,&layout);
    if (status!=FWK_MEM_OK) return status;
    size_t row=0;
    status=reserve(c,layout.total_bytes,&row);
    if (status!=FWK_MEM_OK) return status;
    void *p[OUTCOME_OWNER_PARTS]={NULL,NULL,NULL,NULL};
    const size_t bytes[OUTCOME_OWNER_PARTS]={layout.fixed_bytes,layout.required_bytes,layout.diagnostic_bytes,layout.membership_bytes};
    for (unsigned i=0;i<OUTCOME_OWNER_PARTS;++i) {
        if (!bytes[i]) continue;
        p[i]=allocate(t,i+1,bytes[i]);
        if (!p[i]) {
            for (unsigned j=i;j>0;--j) deallocate(t,j,p[j-1]);
            release_row(c->ledger,row);
            return FWK_MEM_NOMEM;
        }
    }
    outcome_owner_outcome *o=p[0];
    *o=(outcome_owner_outcome){.context=c,.ticket=c->ledger->rows[row].ticket,.life=FWK_MEM_DRAFT,
        .limits=*limits,.layout=layout,.required=p[1],.diagnostic=p[2],.membership=p[3]};
    o->summary.causal=(fwk_ev_primary_state){.key=*key,.valid=true,
        .primary={.kind=prior?FWK_EV_PRIMARY_PRIOR:FWK_EV_PRIMARY_NONE,.daemon_code=prior}};
    for (size_t i=0;i<limits->required_events;++i) o->required[i]=(fwk_mem_stored_fact){0};
    for (size_t i=0;i<limits->diagnostic_events;++i) o->diagnostic[i]=(fwk_mem_stored_fact){0};
    for (size_t i=0;i<limits->membership_entries;++i) o->membership[i]=(fwk_mem_membership_entry){0};
    /* Serialized private construction: pending row is not observable. */
    c->ledger->rows[row].instance=o;
    ++c->value.owned_outcomes;
    *out=o;
    return FWK_MEM_OK;
}
fwk_mem_status outcome_owner_dispose_draft(outcome_owner_outcome **out,outcome_owner_trace *t)
{
    if (!out || !t) return FWK_MEM_INVALID;
    *t=(outcome_owner_trace){0};
    if (!*out) return FWK_MEM_OK;
    outcome_owner_outcome *o=*out;
    if (o->life!=FWK_MEM_DRAFT) return FWK_MEM_BUSY;
    size_t row=0;
    fwk_mem_status st=outcome_owner_check_outcome(o,&row);
    if (st!=FWK_MEM_OK) return st;
    outcome_owner_context *c=o->context;
    outcome_owner_ledger *l=c->ledger;
    /* Clear the borrowed instance before its lifetime ends. */
    release_row(l,row); --c->value.owned_outcomes;
    deallocate(t,4,o->membership); deallocate(t,3,o->diagnostic);
    deallocate(t,2,o->required); deallocate(t,1,o);
    *out=NULL;
    return FWK_MEM_OK;
}
