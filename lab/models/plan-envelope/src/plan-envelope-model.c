#include "plan-envelope-model.h"
#include <string.h>

static bool uuid_valid(fwk_uuid x)
{
    const fwk_uuid zero = {{0}};
    return memcmp(x.bytes, zero.bytes, sizeof x.bytes) != 0;
}
static bool id_valid(fwk_id x)
{
    return x.serial != 0 && uuid_valid(x.incarnation);
}
static bool id_absent(fwk_id x)
{
    return x.serial == 0 && !uuid_valid(x.incarnation);
}
static bool id_equal(fwk_id a, fwk_id b)
{
    return a.serial == b.serial &&
        memcmp(a.incarnation.bytes, b.incarnation.bytes,
               sizeof a.incarnation.bytes) == 0;
}
static bool add_array(size_t *total, size_t count, size_t width)
{
    size_t bytes;
    if (count != 0 && width > SIZE_MAX / count) return false;
    bytes = count * width;
    if (bytes > SIZE_MAX - *total) return false;
    *total += bytes;
    return true;
}
static bool span_shape(const void *p, size_t count)
{
    return (p != NULL) == (count != 0);
}
static bool scope_known(const fwk_pe_plan_description *d, fwk_ev_scope_id id)
{
    size_t i;
    for (i = 0; i < d->scope_count; ++i)
        if (id_equal(d->scopes[i].value, id.value)) return true;
    return false;
}
static const fwk_pe_node *find_node(const fwk_pe_plan_description *d,
                                    fwk_ev_node_id id)
{
    size_t i;
    for (i = 0; i < d->node_count; ++i)
        if (id_equal(d->nodes[i].id.value, id.value)) return &d->nodes[i];
    return NULL;
}
static const fwk_pe_goal_requirement *find_goal(const fwk_pe_plan_description *d,
                                               fwk_ev_goal_id id)
{
    size_t i;
    for (i = 0; i < d->goal_count; ++i)
        if (id_equal(d->goals[i].id.value, id.value)) return &d->goals[i];
    return NULL;
}
static bool requirement_shape(fwk_ev_requirement r)
{
    return r == FWK_EV_REQUIRED || r == FWK_EV_PROVEN_NA;
}
static bool footprint_shape(fwk_pe_footprint f)
{
    return (f.kind == FWK_PE_FOOTPRINT_QUALIFIED ||
            f.kind == FWK_PE_FOOTPRINT_PROVEN_EMPTY) && id_valid(f.record.value);
}
static bool operation_absent(const fwk_pe_operation_template *o)
{
    return o->kind == FWK_PE_OP_UNKNOWN && id_absent(o->profile.value) &&
           id_absent(o->normalized_template.value) &&
           id_absent(o->operation_contract.value);
}
static bool operation_shape(const fwk_pe_operation_template *o)
{
    return o->kind >= FWK_PE_CREATE_CHAIN && o->kind <= FWK_PE_SCRATCH_DELETE_CHAIN &&
           id_valid(o->profile.value) && id_valid(o->normalized_template.value) &&
           id_valid(o->operation_contract.value);
}
fwk_pe_status plan_envelope_check_shape(const fwk_pe_plan_description *d,
                              const plan_envelope_extents *available)
{
    size_t i, j, total = 0;
    if (d == NULL || available == NULL) return FWK_PE_INVALID;
    if (!id_valid(d->key.request.request.value) ||
        !id_valid(d->key.request.generation.value) ||
        !uuid_valid(d->key.request.owner.value) || !id_valid(d->key.plan.value) ||
        !id_valid(d->key.domain.value) || !id_valid(d->profile.value) ||
        !id_valid(d->envelope_record.value) || !id_valid(d->authority_record.value) ||
        !id_valid(d->cancellation_record.value) ||
        d->kind < FWK_PE_PLAN_STARTUP || d->kind > FWK_PE_PLAN_RECONCILIATION ||
        !d->budget.valid || !uuid_valid(d->budget.epoch.value) ||
        d->budget.anchor_ns >= d->budget.deadline_ns)
        return FWK_PE_INVALID;
    if (d->scope_count == 0 || d->node_count == 0 || d->goal_count == 0)
        return FWK_PE_INVALID;
    if (d->scope_count > d->limits.scopes || d->node_count > d->limits.nodes ||
        d->goal_count > d->limits.goals || d->link_count > d->limits.links ||
        d->prerequisite_count > d->limits.prerequisites ||
        d->interference_count > d->limits.interference)
        return FWK_PE_LIMIT;
    /* Measure only descriptor arrays; neither backing records nor owner credit. */
    if (!add_array(&total, d->scope_count, sizeof *d->scopes) ||
        !add_array(&total, d->node_count, sizeof *d->nodes) ||
        !add_array(&total, d->goal_count, sizeof *d->goals) ||
        !add_array(&total, d->link_count, sizeof *d->links) ||
        !add_array(&total, d->prerequisite_count, sizeof *d->prerequisites) ||
        !add_array(&total, d->interference_count, sizeof *d->interference))
        return FWK_PE_OVERFLOW;
    if (total > d->limits.byte_limit) return FWK_PE_LIMIT;
    if (d->scope_count > available->scopes || d->node_count > available->nodes ||
        d->goal_count > available->goals || d->link_count > available->links ||
        d->prerequisite_count > available->prerequisites ||
        d->interference_count > available->interference)
        return FWK_PE_INVALID;
    if (!span_shape(d->scopes, d->scope_count) || !span_shape(d->nodes, d->node_count) ||
        !span_shape(d->goals, d->goal_count) || !span_shape(d->links, d->link_count) ||
        !span_shape(d->prerequisites, d->prerequisite_count) ||
        !span_shape(d->interference, d->interference_count)) return FWK_PE_INVALID;
    /* Graph qualification is a separate stage; never accept unchecked edges. */
    if (d->prerequisite_count || d->interference_count) return FWK_PE_UNAVAILABLE;
    for (i = 0; i < d->scope_count; ++i) {
        if (!id_valid(d->scopes[i].value)) return FWK_PE_INVALID;
        for (j = 0; j < i; ++j)
            if (id_equal(d->scopes[i].value, d->scopes[j].value))
                return FWK_PE_CONTRADICTION;
    }
    for (i = 0; i < d->goal_count; ++i) {
        const fwk_pe_goal_requirement *g = &d->goals[i];
        if (!id_valid(g->id.value) || !id_valid(g->scope.value) ||
            !id_valid(g->predicate_spec.value) || !id_valid(g->preservation_spec.value) ||
            !id_valid(g->late_effect_spec.value) || !id_valid(g->closure_spec.value) ||
            !id_valid(g->requirement_basis.value) || g->predicate != FWK_EV_REQUIRED ||
            !requirement_shape(g->preservation) || !requirement_shape(g->late_effect_absent) ||
            !requirement_shape(g->closure)) return FWK_PE_INVALID;
        if (!scope_known(d, g->scope)) return FWK_PE_MISMATCH;
        for (j = 0; j < i; ++j)
            if (id_equal(g->id.value, d->goals[j].id.value))
                return FWK_PE_CONTRADICTION;
    }
    for (i = 0; i < d->node_count; ++i) {
        const fwk_pe_node *n = &d->nodes[i];
        if (!id_valid(n->id.value) || !id_valid(n->scope.value) ||
            n->kind < FWK_PE_OBSERVATION || n->kind > FWK_PE_PUBLICATION_CLOSURE ||
            !id_valid(n->typed_action.value) || !footprint_shape(n->footprints.read) ||
            !footprint_shape(n->footprints.write) || !footprint_shape(n->footprints.possible_effect))
            return FWK_PE_INVALID;
        if (!scope_known(d, n->scope)) return FWK_PE_MISMATCH;
        if (n->kind == FWK_PE_MUTATION_TEMPLATE) {
            if (!operation_shape(&n->operation)) return FWK_PE_INVALID;
            if (!id_equal(n->operation.profile.value, d->profile.value))
                return FWK_PE_MISMATCH;
        } else if (!operation_absent(&n->operation)) return FWK_PE_CONTRADICTION;
        for (j = 0; j < i; ++j)
            if (id_equal(n->id.value, d->nodes[j].id.value))
                return FWK_PE_CONTRADICTION;
    }
    for (i = 0; i < d->link_count; ++i) {
        const fwk_pe_goal_link *l = &d->links[i];
        const fwk_pe_node *n;
        const fwk_pe_goal_requirement *g;
        if (!id_valid(l->node.value) || !id_valid(l->goal.value)) return FWK_PE_INVALID;
        n = find_node(d, l->node);
        g = find_goal(d, l->goal);
        /* Same-scope links only in this fixture slice. */
        if (n == NULL || g == NULL || !id_equal(n->scope.value, g->scope.value))
            return FWK_PE_MISMATCH;
        for (j = 0; j < i; ++j)
            if (id_equal(l->node.value, d->links[j].node.value) &&
                id_equal(l->goal.value, d->links[j].goal.value))
                return FWK_PE_CONTRADICTION;
    }
    for (i = 0; i < d->node_count; ++i) {
        bool linked = false;
        if (d->nodes[i].kind != FWK_PE_MUTATION_TEMPLATE) continue;
        for (j = 0; j < d->link_count; ++j)
            if (id_equal(d->nodes[i].id.value, d->links[j].node.value)) linked = true;
        if (!linked) return FWK_PE_CONTRADICTION;
    }
    return FWK_PE_OK; /* Shape only, never permission or semantic resolution. */
}
