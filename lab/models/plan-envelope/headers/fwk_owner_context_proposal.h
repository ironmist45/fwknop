/* C.1F.2 review only. No constructor for authority or real proof issuer. */
#ifndef FWK_OWNER_CONTEXT_PROPOSAL_H
#define FWK_OWNER_CONTEXT_PROPOSAL_H
#include "fwk_plan_proposal.h"

typedef enum {
    FWK_MEM_CONTEXT_INVALID = 0, FWK_MEM_CONTEXT_OPEN,
    FWK_MEM_CONTEXT_DRAINING
} fwk_mem_context_state;
typedef struct { fwk_id value; } fwk_mem_context_id;
typedef enum {
    FWK_MEM_POOL_INVALID = 0, FWK_MEM_POOL_K12_OUTCOME,
    FWK_MEM_POOL_K12_RETAINER, FWK_MEM_POOL_K05_ATTEMPT,
    FWK_MEM_POOL_K09_INDEX, FWK_MEM_POOL_K10_REPRESENTATION,
    FWK_MEM_POOL_K01_FENCE, FWK_MEM_POOL_GRAPH_SCRATCH,
    FWK_MEM_POOL_PIN_REGISTRY, FWK_MEM_POOL_PLAN_STORAGE
} fwk_mem_pool_kind;
/* Copy-only identity/snapshot, never a constructor or authority token. */
typedef struct {
    fwk_mem_context_id id;
    fwk_owner_epoch runtime_epoch;
    fwk_pe_owner_key owner;
    fwk_ev_outcome_key request;
    fwk_pe_pool_id pool;
    fwk_mem_pool_kind pool_kind;
    fwk_mem_context_state state;
    size_t owned_outcomes;
} fwk_mem_context_snapshot;
fwk_mem_status fwk_mem_owner_context_read(const fwk_mem_owner_context *,
                                          fwk_mem_context_snapshot *out);
/* Exact synthetic owner namespace + immutable record ID within one outcome.
 * The owning resolver must separately establish immutable content identity.
 * Membership holds a backing pin, not a naked record ID or digest. */
typedef struct { fwk_id value; } fwk_mem_record_namespace;
typedef struct {
    fwk_mem_record_namespace owner_namespace;
    fwk_ev_record_id record;
} fwk_mem_membership_key;
typedef struct {
    fwk_mem_membership_key key;
    fwk_mem_pin backing;
} fwk_mem_membership_entry;
/* Review-only bound description: coefficients must be justified by producer
 * proofs, not selected by this shape or treated as runtime defaults. */
typedef struct {
    size_t nodes, goals, attempts;
    size_t fixed_records, node_records, goal_records;
    size_t attempt_records, recovery_records;
} fwk_mem_required_bound;
/* Layout of additional graph storage, independent of K12 event credit. */
typedef struct {
    size_t indegree_bytes, emitted_bytes, endpoints_bytes, total_bytes;
} fwk_mem_dag_scratch_layout;
#endif
