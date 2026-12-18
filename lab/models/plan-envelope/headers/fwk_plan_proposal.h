/* C.1E DESIGN REVIEW ONLY. No issuer, dispatch, persistence or wire ABI. */
#ifndef FWK_PLAN_PROPOSAL_H
#define FWK_PLAN_PROPOSAL_H
#include "fwk_memory_proposal.h"
/* POSIX feature-test macros must be selected by the translation unit. */
#include "fwk_clock.h"

typedef struct { fwk_id value; } fwk_pe_domain_id;
typedef struct { fwk_id value; } fwk_pe_profile_id;
typedef struct { fwk_id value; } fwk_pe_obligation_id;
typedef struct { fwk_id value; } fwk_pe_revision_id;
typedef struct { fwk_id value; } fwk_pe_ticket_id;
typedef struct { fwk_id value; } fwk_pe_permit_id;
typedef struct { fwk_id value; } fwk_pe_pool_id;

typedef struct {
    fwk_ev_outcome_key request;
    fwk_ev_plan_id plan;
    fwk_pe_domain_id domain;
} fwk_pe_plan_key;

typedef enum {
    FWK_PE_INVALID = 0, FWK_PE_OK, FWK_PE_MISMATCH, FWK_PE_CONTRADICTION,
    FWK_PE_LIMIT, FWK_PE_OVERFLOW, FWK_PE_NOMEM, FWK_PE_STALE,
    FWK_PE_BUSY, FWK_PE_UNAVAILABLE
} fwk_pe_status;
typedef enum {
    FWK_PE_PLAN_UNKNOWN = 0, FWK_PE_PLAN_STARTUP, FWK_PE_PLAN_SPA,
    FWK_PE_PLAN_GC, FWK_PE_PLAN_SHUTDOWN, FWK_PE_PLAN_EXPLICIT_FLUSH,
    FWK_PE_PLAN_RECONCILIATION
} fwk_pe_plan_kind;
typedef enum {
    FWK_PE_PLAN_STATE_UNKNOWN = 0, FWK_PE_DRAFT, FWK_PE_VALIDATED,
    FWK_PE_ACTIVE, FWK_PE_COMPLETE, FWK_PE_STOPPED
} fwk_pe_plan_state;
typedef enum {
    FWK_PE_NODE_UNKNOWN = 0, FWK_PE_OBSERVATION, FWK_PE_PREDICATE,
    FWK_PE_MUTATION_TEMPLATE, FWK_PE_PUBLICATION_CLOSURE
} fwk_pe_node_kind;
typedef enum {
    FWK_PE_OP_UNKNOWN = 0, FWK_PE_CREATE_CHAIN, FWK_PE_INSERT_JUMP,
    FWK_PE_DETACH_JUMP, FWK_PE_ADD_RULE, FWK_PE_DELETE_EXPIRED,
    FWK_PE_FLUSH_DEST, FWK_PE_DELETE_DEST, FWK_PE_SCRATCH_CREATE,
    FWK_PE_SCRATCH_ADD, FWK_PE_SCRATCH_DELETE_RULE, FWK_PE_SCRATCH_DELETE_CHAIN
} fwk_pe_op_kind;
/* A reference to an immutable typed specification, not shell text or argv. */
typedef struct {
    fwk_pe_op_kind kind;
    fwk_pe_profile_id profile;
    fwk_ev_record_id normalized_template;
    fwk_ev_record_id operation_contract;
} fwk_pe_operation_template; /* no predicted runtime delta here */
typedef struct {
    fwk_ev_operation_id id;
    fwk_pe_op_kind kind;
    fwk_pe_profile_id profile;
    fwk_ev_record_id exact_spec;
    fwk_ev_record_id predicted_delta;
    fwk_ev_io_contract io;
} fwk_pe_operation;
typedef enum {
    FWK_PE_FOOTPRINT_UNKNOWN = 0, FWK_PE_FOOTPRINT_QUALIFIED,
    FWK_PE_FOOTPRINT_PROVEN_EMPTY
} fwk_pe_footprint_kind;
typedef struct {
    fwk_pe_footprint_kind kind;
    fwk_ev_record_id record; /* owning K07/K04 proof; not inferred from scope ID */
} fwk_pe_footprint;
typedef struct {
    fwk_pe_footprint read, write, possible_effect;
} fwk_pe_footprints;
typedef struct {
    fwk_ev_node_id id;
    fwk_ev_scope_id scope;
    fwk_pe_node_kind kind;
    fwk_pe_operation_template operation; /* absent for nonmutation nodes */
    fwk_ev_record_id typed_action; /* typed observation/predicate/publication or template */
    fwk_pe_footprints footprints;
} fwk_pe_node;

/* Goal identity is separate from durable obligation revision. */
typedef struct {
    fwk_ev_goal_id id;
    fwk_ev_scope_id scope;
    fwk_ev_record_id predicate_spec;
    fwk_ev_record_id preservation_spec;
    fwk_ev_record_id late_effect_spec;
    fwk_ev_record_id closure_spec;
    fwk_ev_requirement predicate, preservation, late_effect_absent;
    fwk_ev_requirement closure; /* independently derived from immutable policy */
    fwk_ev_record_id requirement_basis;
} fwk_pe_goal_requirement;
typedef struct {
    fwk_ev_node_id node;
    fwk_ev_goal_id goal;
} fwk_pe_goal_link; /* many-to-many; no implication of satisfaction */
typedef enum {
    FWK_PE_DEP_UNKNOWN = 0, FWK_PE_DEP_STATE, FWK_PE_DEP_AUTHORITY,
    FWK_PE_DEP_EVIDENCE, FWK_PE_DEP_ORDERING, FWK_PE_DEP_IDENTITY,
    FWK_PE_DEP_TOPOLOGY, FWK_PE_DEP_LIFECYCLE, FWK_PE_DEP_OUTSTANDING_EFFECT,
    FWK_PE_DEP_RESOURCE
} fwk_pe_dep_kind;
typedef struct {
    fwk_ev_node_id before, after;
    fwk_pe_dep_kind kind;
    fwk_ev_record_id basis;
} fwk_pe_prerequisite;
/* Interference is separate from the DAG. Symmetric relations use one canonical
 * unordered pair; directional relations retain ordered endpoints. */
typedef struct {
    fwk_ev_node_id left, right;
    fwk_pe_dep_kind kind;
    bool symmetric;
    fwk_ev_record_id basis;
} fwk_pe_interference;
typedef enum {
    FWK_PE_REL_UNKNOWN = 0, FWK_PE_REL_CONFLICT,
    FWK_PE_REL_INDEPENDENT, FWK_PE_REL_PROVEN_NA
} fwk_pe_relation;
typedef struct {
    fwk_pe_plan_key plan;
    fwk_ev_scope_id scope;
    fwk_ev_record_id subject; /* owning record, e.g. node or retained hazard */
} fwk_pe_subject;
typedef struct {
    fwk_pe_subject candidate, residual;
    fwk_pe_dep_kind kind;
    fwk_pe_relation relation;
    fwk_ev_claim proof; /* positive current applicable owner-validated proof for INDEPENDENT/NA */
} fwk_pe_relation_fact;

typedef struct {
    size_t scopes, nodes, goals, links, prerequisites, interference;
    size_t expansion_nodes, max_attempts, max_spec_bytes;
    size_t required_events, diagnostic_events, byte_limit;
} fwk_pe_limits;
typedef struct {
    fwk_pe_plan_key key;
    fwk_pe_plan_kind kind;
    fwk_pe_profile_id profile;
    fwk_ev_record_id envelope_record, authority_record, cancellation_record;
    fwk_budget budget;
    fwk_pe_limits limits;
    /* Borrowed constructor input ONLY; successful owning constructor deep copies. */
    const fwk_ev_scope_id *scopes; size_t scope_count;
    const fwk_pe_node *nodes; size_t node_count;
    const fwk_pe_goal_requirement *goals; size_t goal_count;
    const fwk_pe_goal_link *links; size_t link_count;
    const fwk_pe_prerequisite *prerequisites; size_t prerequisite_count;
    const fwk_pe_interference *interference; size_t interference_count;
} fwk_pe_plan_description;

typedef enum {
    FWK_PE_ATTEMPT_UNKNOWN = 0, FWK_PE_PREPARED, FWK_PE_INTENT_DURABLE,
    FWK_PE_DISPATCHABLE, FWK_PE_NOT_DISPATCHED, FWK_PE_IN_FLIGHT,
    FWK_PE_OBSERVED, FWK_PE_UNRESOLVED, FWK_PE_CLOSED
} fwk_pe_attempt_state;
typedef enum {
    FWK_PE_OBL_UNKNOWN = 0, FWK_PE_OBL_PENDING, FWK_PE_OBL_IN_PROGRESS,
    FWK_PE_OBL_SATISFIED, FWK_PE_OBL_ESCALATED, FWK_PE_OBL_ABANDONED
} fwk_pe_obligation_state;
typedef struct {
    fwk_pe_obligation_id id;
    fwk_pe_revision_id revision;
    fwk_pe_revision_id predecessor; /* absent for initial revision */
    fwk_pe_domain_id domain;
    fwk_ev_context origin;
    fwk_ev_goal_id goal;
    fwk_pe_obligation_state state;
    fwk_ev_record_id durable_record;
} fwk_pe_obligation_projection; /* copy-only K09 projection of K10 facts */

/* Owner-private registry handles. Counts are requested object bytes, not RSS. */
typedef enum {
    FWK_PE_OWNER_UNKNOWN = 0, FWK_PE_OWNER_K01, FWK_PE_OWNER_K04,
    FWK_PE_OWNER_K05, FWK_PE_OWNER_K09, FWK_PE_OWNER_K10, FWK_PE_OWNER_K12
} fwk_pe_owner_kind;
typedef struct {
    fwk_pe_owner_kind kind;
    fwk_id instance; /* owner namespace selected by kind; resolved by registry */
} fwk_pe_owner_key;
typedef struct {
    fwk_pe_pool_id pool;
    fwk_pe_ticket_id ticket;
} fwk_pe_reservation;
typedef struct {
    size_t object_bytes, slots;
} fwk_pe_credit;
typedef struct {
    fwk_pe_credit cap, held;
} fwk_pe_quota_snapshot;
typedef struct fwk_pe_quota_registry fwk_pe_quota_registry;
typedef struct fwk_pe_release_proof fwk_pe_release_proof;
typedef struct fwk_pe_handoff_proof fwk_pe_handoff_proof;
/* No caller-supplied release boolean. All owner-only opaque proofs are future
 * owner products; no issuer in P02.3C. This is a contract, not a capability. */
fwk_pe_status fwk_pe_quota_read(const fwk_pe_quota_registry *, fwk_pe_quota_snapshot *);
fwk_pe_status fwk_pe_quota_reserve(fwk_pe_quota_registry *, fwk_pe_owner_key,
                                   fwk_pe_credit, fwk_pe_reservation *);
fwk_pe_status fwk_pe_quota_transfer(fwk_pe_quota_registry *, fwk_pe_owner_key from,
                                    fwk_pe_owner_key to, const fwk_pe_handoff_proof *,
                                    fwk_pe_reservation *source, fwk_pe_reservation *destination);
fwk_pe_status fwk_pe_quota_release(fwk_pe_quota_registry *, fwk_pe_owner_key,
                                   const fwk_pe_release_proof *, fwk_pe_reservation *);

typedef struct fwk_pe_plan fwk_pe_plan;
typedef struct fwk_pe_attempt fwk_pe_attempt;
typedef struct fwk_pe_permit fwk_pe_permit; /* intentionally incomplete */
typedef struct fwk_pe_outcome_retainer fwk_pe_outcome_retainer;
/* These shapes are only proposed. Validation success is not authorization. */
fwk_pe_status fwk_pe_plan_shape_validate(const fwk_pe_plan_description *);
fwk_pe_status fwk_pe_goal_shape_validate(const fwk_ev_goal_evidence *,
                                         const fwk_ev_context *, const fwk_pe_goal_requirement *);
/* Same K12 object, whole-owner move into pre-reserved K12 retainer. No copying
 * summary as a substitute. Retainer validates source binding, credit and pins. */
fwk_pe_status fwk_pe_outcome_handoff(fwk_pe_outcome_retainer *,
                                     const fwk_pe_handoff_proof *, fwk_mem_outcome **);
/* No permit create, issue, dispatch, mutate, replay or durable-store API here. */
#endif
