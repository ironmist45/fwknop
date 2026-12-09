/* DESIGN REVIEW ONLY: eventual K04/K05 owner-internal binding shape.
 * This is NOT a permit definition, an issuer or executable capability. */
#ifndef FWK_PE_PERMIT_OWNER_BINDING_PROPOSAL_H
#define FWK_PE_PERMIT_OWNER_BINDING_PROPOSAL_H
#include "fwk_plan_proposal.h"

typedef struct {
    fwk_pe_permit_id id;
    fwk_pe_domain_id domain;
    fwk_ev_attempt_expectation attempt;
    fwk_pe_operation operation;
    fwk_store_epoch recovery_epoch;
    fwk_ev_record_id durable_plan_open;
    fwk_ev_record_id durable_intent;
    fwk_ev_record_id authority;
    fwk_ev_record_id current_claim_set;
    fwk_ev_record_id exact_argv_record; /* K05-owned full immutable vector */
    fwk_ev_record_id reservation_set; /* resolves all owner-specific credits */
    fwk_ev_record_id cancellation_policy;
    fwk_pe_footprints footprints;
    fwk_budget budget;
} fwk_pe_binding_description;
/* No definition of struct fwk_pe_permit; no callable constructor/consumer.
 * Future owner registry must validate exact current binding, not this shape
 * or a caller-provided digest/boolean. */
#endif
