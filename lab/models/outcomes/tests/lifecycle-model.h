#ifndef LC_MODEL_H
#define LC_MODEL_H
#ifndef FWK_SYNTHETIC_TEST_ONLY
#error "test-only lifecycle model"
#endif
#include "admission-model.h"
/* Stable object identity is assigned by trusted fixture setup, not derived from an address. */
typedef struct { fwk_id identity; outcome_owner_outcome *object; } outcome_lifecycle_slot;
typedef struct { outcome_owner_context *context; bool reserved; outcome_lifecycle_slot slot; } outcome_lifecycle_receiver;
/* Sidecar fixture authorization includes the exact pin set, independent of submitted data.
 * This is not a production proof type or a proof issuer. */
typedef struct {
    synthetic_proof_registry registry;
    size_t count;
    fwk_mem_membership_entry members[BACKING_PIN_TICKETS];
    synthetic_proof_content backing_content[BACKING_PIN_TICKETS];
} outcome_lifecycle_proof;
fwk_mem_status outcome_lifecycle_activate(outcome_lifecycle_slot *, outcome_lifecycle_proof *, const synthetic_proof_query *);
fwk_mem_status outcome_lifecycle_handoff(outcome_lifecycle_slot *, outcome_lifecycle_receiver *, backing_pin_registry *, outcome_lifecycle_proof *, const synthetic_proof_query *);
fwk_mem_status outcome_lifecycle_dispose(outcome_lifecycle_slot *, backing_pin_registry *, outcome_lifecycle_proof *, const synthetic_proof_query *, outcome_owner_trace *);
fwk_mem_status outcome_lifecycle_close(outcome_owner_context *, size_t external_dependencies);
#endif
