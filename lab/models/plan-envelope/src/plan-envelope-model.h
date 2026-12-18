/* Test-only structural model; no authorization, owner publication or dispatch. */
#ifndef PLAN_ENVELOPE_MODEL_H
#define PLAN_ENVELOPE_MODEL_H
#include "fwk_plan_proposal.h"
/* Trusted fixture array extents, not a product quota or pointer validator.
 * Actual arrays must be live, readable, and not concurrently changed. */
typedef struct {
    size_t scopes, nodes, goals, links;
    size_t prerequisites, interference;
} plan_envelope_extents;
fwk_pe_status plan_envelope_check_shape(const fwk_pe_plan_description *d,
                              const plan_envelope_extents *available);
#endif
