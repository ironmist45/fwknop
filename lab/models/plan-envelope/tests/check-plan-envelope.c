#include "plan-envelope-model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Small inert fixture: no actual configuration, command text or authority. */
typedef struct {
    fwk_pe_plan_description d;
    fwk_ev_scope_id scopes[2];
    fwk_pe_node nodes[3];
    fwk_pe_goal_requirement goals[2];
    fwk_pe_goal_link links[2];
    fwk_pe_prerequisite edge;
    plan_envelope_extents available;
} fixture;
static unsigned checks;
static fwk_id id(uint64_t serial)
{
    fwk_id x = {{{1}}, 0};
    x.serial = serial;
    return x;
}
static fwk_pe_footprint footprint(uint64_t serial)
{
    fwk_pe_footprint f = {0};
    f.kind = FWK_PE_FOOTPRINT_PROVEN_EMPTY;
    f.record.value = id(serial);
    return f;
}
static void init(fixture *f)
{
    size_t i;
    memset(f, 0, sizeof *f);
    f->d.key.request.request.value = id(1);
    f->d.key.request.generation.value = id(2);
    f->d.key.request.owner.value.bytes[0] = 1;
    f->d.key.plan.value = id(3);
    f->d.key.domain.value = id(4);
    f->d.kind = FWK_PE_PLAN_SPA;
    f->d.profile.value = id(5);
    f->d.envelope_record.value = id(6);
    f->d.authority_record.value = id(7);
    f->d.cancellation_record.value = id(8);
    f->d.budget.valid = true;
    f->d.budget.epoch.value.bytes[0] = 1;
    f->d.budget.anchor_ns = 1;
    f->d.budget.deadline_ns = 2; /* fixture values, not runtime budget */
    f->d.scopes = f->scopes;
    f->d.scope_count = 2;
    f->d.nodes = f->nodes;
    f->d.node_count = 3;
    f->d.goals = f->goals;
    f->d.goal_count = 2;
    f->d.links = f->links;
    f->d.link_count = 2;
    f->available.scopes = f->d.limits.scopes = 2;
    f->available.nodes = f->d.limits.nodes = 3;
    f->available.goals = f->d.limits.goals = 2;
    f->available.links = f->d.limits.links = 2;
    f->available.prerequisites = f->d.limits.prerequisites = 1;
    f->d.limits.byte_limit = sizeof f->scopes + sizeof f->nodes +
        sizeof f->goals + sizeof f->links + sizeof f->edge;
    for (i = 0; i < 2; ++i) {
        f->scopes[i].value = id(10 + i);
        f->goals[i].id.value = id(20 + i);
        f->goals[i].scope = f->scopes[i];
        f->goals[i].predicate_spec.value = id(30 + i);
        f->goals[i].preservation_spec.value = id(32 + i);
        f->goals[i].late_effect_spec.value = id(34 + i);
        f->goals[i].closure_spec.value = id(36 + i);
        f->goals[i].requirement_basis.value = id(38 + i);
        f->goals[i].predicate = FWK_EV_REQUIRED;
        f->goals[i].preservation = FWK_EV_REQUIRED;
        f->goals[i].late_effect_absent = FWK_EV_REQUIRED;
        f->goals[i].closure = FWK_EV_REQUIRED;
        f->links[i].node.value = id(40 + i);
        f->links[i].goal = f->goals[i].id;
    }
    for (i = 0; i < 3; ++i) {
        f->nodes[i].id.value = id(40 + i);
        f->nodes[i].scope = f->scopes[i % 2];
        f->nodes[i].typed_action.value = id(50 + i);
        f->nodes[i].footprints.read = footprint(60 + i);
        f->nodes[i].footprints.write = footprint(63 + i);
        f->nodes[i].footprints.possible_effect = footprint(66 + i);
        if (i < 2) {
            f->nodes[i].kind = FWK_PE_MUTATION_TEMPLATE;
            f->nodes[i].operation.kind = FWK_PE_ADD_RULE; /* enum only */
            f->nodes[i].operation.profile = f->d.profile;
            f->nodes[i].operation.normalized_template.value = id(70 + i);
            f->nodes[i].operation.operation_contract.value = id(72 + i);
        } else {
            f->nodes[i].kind = FWK_PE_OBSERVATION;
        }
    }
}
static void expect(fixture *f, const char *name, fwk_pe_status wanted)
{
    unsigned char before[sizeof *f];
    fwk_pe_status actual;
    memcpy(before, f, sizeof *f);
    actual = plan_envelope_check_shape(&f->d, &f->available);
    if (actual != wanted) {
        fprintf(stderr, "%s expected=%d actual=%d\n", name, (int)wanted, (int)actual);
        fflush(stderr);
    }
    assert(actual == wanted);
    assert(memcmp(before, f, sizeof *f) == 0);
    ++checks;
    printf("PASS %s\n", name);
}
int main(void)
{
    fixture f;
    memset(&f, 0, sizeof f);
    expect(&f, "PE-01 zero", FWK_PE_INVALID);
    init(&f);
    f.nodes[1].id = f.nodes[0].id;
    expect(&f, "PE-02 duplicate-node", FWK_PE_CONTRADICTION);
    init(&f);
    f.goals[1].id = f.goals[0].id;
    expect(&f, "PE-03 duplicate-goal", FWK_PE_CONTRADICTION);
    init(&f);
    f.nodes[1].scope.value = id(100);
    expect(&f, "PE-04 foreign-node-scope", FWK_PE_MISMATCH);
    init(&f);
    f.goals[1].scope.value = id(100);
    expect(&f, "PE-04 foreign-goal-scope", FWK_PE_MISMATCH);
    init(&f);
    f.links[1].goal.value = id(100);
    expect(&f, "PE-04 dangling-goal", FWK_PE_MISMATCH);
    init(&f);
    f.links[1].node.value = id(100);
    expect(&f, "PE-04 dangling-node", FWK_PE_MISMATCH);
    init(&f);
    f.links[1].goal = f.goals[0].id;
    expect(&f, "PE-04 cross-scope-link", FWK_PE_MISMATCH);
    init(&f);
    f.d.limits.nodes = 2;
    expect(&f, "PE-07 node-cap", FWK_PE_LIMIT);
    init(&f);
    f.d.limits.byte_limit = 1;
    expect(&f, "PE-07 bytes-cap", FWK_PE_LIMIT);
    init(&f);
    f.d.node_count = f.d.limits.nodes = SIZE_MAX / sizeof *f.d.nodes + 1;
    expect(&f, "PE-07 multiplication-overflow", FWK_PE_OVERFLOW);
    init(&f);
    f.d.scope_count = f.d.limits.scopes = SIZE_MAX / sizeof *f.d.scopes;
    expect(&f, "PE-07 addition-overflow", FWK_PE_OVERFLOW);
    init(&f);
    expect(&f, "PE-08 multi-scope", FWK_PE_OK);
    init(&f);
    f.nodes[1].id.value = f.nodes[0].id.value;
    f.nodes[1].id.value.incarnation.bytes[1] = 1;
    f.links[1].node = f.nodes[1].id;
    expect(&f, "PE-08 full-id-not-serial-only", FWK_PE_OK);
    init(&f);
    f.d.link_count = 1;
    expect(&f, "PE-11 unlinked-mutation", FWK_PE_CONTRADICTION);
    init(&f);
    f.nodes[2].operation = f.nodes[0].operation;
    expect(&f, "PE-12 hidden-operation", FWK_PE_CONTRADICTION);
    init(&f);
    f.nodes[2].operation.normalized_template.value = id(101);
    expect(&f, "PE-12 residual-operation-field", FWK_PE_CONTRADICTION);
    /* Supplementary structural controls, not additional canonical PE IDs. */
    init(&f);
    f.scopes[1] = f.scopes[0];
    expect(&f, "S01 duplicate-scope", FWK_PE_CONTRADICTION);
    init(&f);
    f.d.nodes = NULL;
    expect(&f, "S02 null-span", FWK_PE_INVALID);
    init(&f);
    f.available.nodes = 2;
    expect(&f, "S03 trusted-extent", FWK_PE_INVALID);
    init(&f);
    f.d.prerequisite_count = 1;
    f.d.prerequisites = &f.edge;
    expect(&f, "S04 graph-deferred", FWK_PE_UNAVAILABLE);
    init(&f);
    f.nodes[1].operation.normalized_template.value.serial = 0;
    expect(&f, "S05 malformed-template-reference", FWK_PE_INVALID);
    init(&f);
    f.goals[1].predicate = FWK_EV_PROVEN_NA;
    expect(&f, "S06 required-predicate", FWK_PE_INVALID);
    init(&f);
    f.nodes[1].footprints.possible_effect.record.value.serial = 0;
    expect(&f, "S07 missing-footprint-reference", FWK_PE_INVALID);
    init(&f);
    /* Leave only one mutation node, so losing link[1] cannot mask
     * the duplicate with an unrelated missing-link contradiction. */
    f.nodes[1].kind = FWK_PE_OBSERVATION;
    f.nodes[1].operation = (fwk_pe_operation_template){0};
    f.links[1] = f.links[0];
    expect(&f, "S08 duplicate-link", FWK_PE_CONTRADICTION);
    init(&f);
    f.nodes[2].scope.value = id(100);
    expect(&f, "S09 foreign-unlinked-observation", FWK_PE_MISMATCH);
    init(&f);
    ++f.nodes[1].operation.profile.value.serial;
    expect(&f, "S10 foreign-profile-serial", FWK_PE_MISMATCH);
    init(&f);
    ++f.nodes[1].operation.profile.value.incarnation.bytes[15];
    expect(&f, "S11 foreign-profile-incarnation", FWK_PE_MISMATCH);
    init(&f);
    ++f.d.profile.value.incarnation.bytes[15];
    f.nodes[0].operation.profile = f.d.profile;
    f.nodes[1].operation.profile = f.d.profile;
    expect(&f, "S12 matching-new-profile", FWK_PE_OK);
    assert(plan_envelope_check_shape(NULL, &f.available) == FWK_PE_INVALID);
    assert(plan_envelope_check_shape(&f.d, NULL) == FWK_PE_INVALID);
    printf("CHECKS=%u NULL_CHECKS=2\n", checks);
    puts("STATUS=PLAN_ENVELOPE_SCOPED_SHAPE_PASS");
    return 0;
}
