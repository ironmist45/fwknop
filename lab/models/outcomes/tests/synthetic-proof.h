/* Test-only model; never compile into fwknop. No production opaque definitions. */
#ifndef SYNTHETIC_PROOF_H
#define SYNTHETIC_PROOF_H
#ifndef FWK_SYNTHETIC_TEST_ONLY
#error "Synthetic proof model requires explicit test-only build"
#endif
#include "fwk_owner_context_proposal.h"

#define SYNTHETIC_PROOF_ROWS 4u
#define SYNTHETIC_PROOF_OWNERS 4u
#define SYNTHETIC_PROOF_BYTES 32u

typedef enum { SYNTHETIC_PROOF_OWNER_INVALID, SYNTHETIC_PROOF_K04, SYNTHETIC_PROOF_K05, SYNTHETIC_PROOF_K07, SYNTHETIC_PROOF_K10, SYNTHETIC_PROOF_K12 } synthetic_proof_owner_kind;
typedef enum { SYNTHETIC_PROOF_ROLE_INVALID, SYNTHETIC_PROOF_EXECUTION, SYNTHETIC_PROOF_OBSERVATION, SYNTHETIC_PROOF_DURABLE,
    SYNTHETIC_PROOF_HANDOFF, SYNTHETIC_PROOF_RELEASE, SYNTHETIC_PROOF_ACTIVATE } synthetic_proof_role;
typedef enum { SYNTHETIC_PROOF_PURPOSE_INVALID, SYNTHETIC_PROOF_LAUNCH, SYNTHETIC_PROOF_WAIT, SYNTHETIC_PROOF_SETUP, SYNTHETIC_PROOF_IO,
    SYNTHETIC_PROOF_QUIESCENCE, SYNTHETIC_PROOF_DELTA, SYNTHETIC_PROOF_PREDICATE, SYNTHETIC_PROOF_PRESERVATION, SYNTHETIC_PROOF_CLOSURE,
    SYNTHETIC_PROOF_MOVE, SYNTHETIC_PROOF_DISPOSE, SYNTHETIC_PROOF_LIVE_BINDING } synthetic_proof_purpose;
typedef enum { SYNTHETIC_PROOF_SUBJECT_INVALID, SYNTHETIC_PROOF_ATTEMPT, SYNTHETIC_PROOF_GOAL, SYNTHETIC_PROOF_OUTCOME } synthetic_proof_subject_kind;
typedef enum { SYNTHETIC_PROOF_INVALID, SYNTHETIC_PROOF_OK, SYNTHETIC_PROOF_MISSING, SYNTHETIC_PROOF_MISMATCH, SYNTHETIC_PROOF_CONFLICT,
    SYNTHETIC_PROOF_STALE, SYNTHETIC_PROOF_CONSUMED, SYNTHETIC_PROOF_LIMIT } synthetic_proof_status;
typedef enum { SYNTHETIC_PROOF_CURRENT = 1, SYNTHETIC_PROOF_HISTORICAL } synthetic_proof_mode;
typedef struct { size_t length; unsigned char bytes[SYNTHETIC_PROOF_BYTES]; } synthetic_proof_content;
typedef struct {
    synthetic_proof_subject_kind kind;
    fwk_uuid runtime;
    fwk_ev_outcome_key outcome;
    fwk_ev_plan_id plan;
    fwk_ev_scope_id scope;
    fwk_ev_node_id node;
    fwk_ev_attempt_id attempt;
    fwk_ev_operation_id operation;
    fwk_ev_goal_id goal;
} synthetic_proof_subject;
typedef struct {
    fwk_mem_record_namespace ns;
    synthetic_proof_owner_kind kind;
    fwk_id instance;
    fwk_uuid runtime;
    uint64_t current_revision;
} synthetic_proof_owner;
typedef struct {
    fwk_mem_membership_key key;
    synthetic_proof_owner_kind owner_kind;
    fwk_id owner_instance;
    synthetic_proof_role role;
    synthetic_proof_purpose purpose;
    synthetic_proof_subject subject;
    uint64_t revision;
    synthetic_proof_content content;
    /* In synthetic lifecycle cases only. Exact source, receiver and ticket. */
    fwk_id object;
    fwk_id from;
    fwk_id to;
    fwk_pe_reservation reservation;
} synthetic_proof_binding;
typedef struct { synthetic_proof_binding binding; bool consumed; } synthetic_proof_row;
typedef struct {
    size_t owners_used, rows_used;
    synthetic_proof_owner owners[SYNTHETIC_PROOF_OWNERS];
    synthetic_proof_row rows[SYNTHETIC_PROOF_ROWS];
} synthetic_proof_registry;
typedef struct { synthetic_proof_binding expected; synthetic_proof_mode mode; } synthetic_proof_query;
typedef struct { bool found, historical, current, consumed; size_t row; } synthetic_proof_result;

/* Registry is built from trusted test fixture data before use. Never an issuer. */
synthetic_proof_status synthetic_proof_registry_validate(const synthetic_proof_registry *r);
synthetic_proof_status synthetic_proof_resolve(const synthetic_proof_registry *r, const synthetic_proof_query *q, synthetic_proof_result *out);
/* Synthetic one-use lifecycle ledger; no real release, activation or handoff. */
synthetic_proof_status synthetic_proof_consume(synthetic_proof_registry *r, const synthetic_proof_query *q, synthetic_proof_result *out);
#endif
