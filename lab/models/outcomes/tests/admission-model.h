#ifndef C1F3C3_ADMISSION_MODEL_H
#define C1F3C3_ADMISSION_MODEL_H
#ifndef FWK_SYNTHETIC_TEST_ONLY
#error "test-only admission model"
#endif
#include "constructor-model.h"
#include "pin-model.h"
#include "synthetic-proof.h"
/* All backing objects are independently published by fixture setup. */
typedef struct {
    const synthetic_proof_registry *proofs;
    backing_pin_registry *pins;
    fwk_mem_handle backing[SYNTHETIC_PROOF_ROWS]; /* indexed by trusted resolver result */
} admission_environment;
typedef struct {
    fwk_mem_event_fact fact;
    synthetic_proof_binding binding; /* independent expected proof metadata */
} admission_submission;
fwk_mem_status admission_admit(outcome_owner_outcome *, const admission_environment *, const admission_submission *,
                        bool unordered, fwk_mem_admission_receipt *);
/* Independently initialized, pre-existing emergency fixture storage. No actual fence. */
typedef struct {
    fwk_ev_outcome_key expected;
    fwk_uuid runtime;
    fwk_ev_scope_id scope;
    bool ownership_unresolved, stop_requested;
    bool ever_goal_unmet, ever_preservation_violation, ever_required_unresolved;
    bool ever_outstanding_obligation, ever_relevant_anomaly;
} admission_emergency;
fwk_mem_status admission_emergency_retain(admission_emergency *, const admission_environment *, const admission_submission *);
fwk_mem_status admission_at(const outcome_owner_outcome *, fwk_mem_detail_class, size_t, fwk_mem_stored_fact *);
void admission_increment(fwk_mem_counter *);
/* Limited projection: all current goals and other mandatory claims independently satisfied. */
fwk_aggregate admission_all_current_verified(const fwk_mem_outcome_summary *);
#endif
