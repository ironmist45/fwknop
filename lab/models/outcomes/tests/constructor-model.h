#ifndef C1F3C_CONSTRUCTOR_MODEL_H
#define C1F3C_CONSTRUCTOR_MODEL_H
#ifndef FWK_SYNTHETIC_TEST_ONLY
#error "test-only constructor model"
#endif
#include "fwk_owner_context_proposal.h"
#define OUTCOME_OWNER_ROWS 2u
#define OUTCOME_OWNER_PARTS 4u
/* Synthetic-only ledger and contexts; no production owner/proof constructor. */
typedef struct outcome_owner_outcome outcome_owner_outcome;
typedef struct {
    uint64_t ticket;
    fwk_mem_context_id context;
    fwk_pe_credit credit;
    const outcome_owner_outcome *instance; /* non-owning, live synthetic instance */
} outcome_owner_row;
typedef struct {
    fwk_pe_pool_id pool;
    fwk_owner_epoch runtime_epoch;
    fwk_pe_credit cap, held;
    uint64_t serial;
    outcome_owner_row rows[OUTCOME_OWNER_ROWS];
} outcome_owner_ledger;
typedef struct {
    fwk_mem_context_snapshot value;
    outcome_owner_ledger *ledger;
} outcome_owner_context;
typedef struct {
    unsigned fail_at, calls, allocs, frees;
    unsigned allocated[OUTCOME_OWNER_PARTS], freed[OUTCOME_OWNER_PARTS];
    size_t bytes[OUTCOME_OWNER_PARTS];
} outcome_owner_trace;
struct outcome_owner_outcome {
    outcome_owner_context *context;
    uint64_t ticket;
    fwk_mem_lifecycle life;
    fwk_mem_outcome_limits limits;
    fwk_mem_outcome_layout layout;
    fwk_mem_outcome_summary summary;
    fwk_mem_stored_fact *required, *diagnostic;
    fwk_mem_membership_entry *membership;
};
fwk_mem_status outcome_owner_check_context(const outcome_owner_context *, const fwk_ev_outcome_key *);
fwk_mem_status outcome_owner_check_outcome(const outcome_owner_outcome *, size_t *row);
fwk_mem_status outcome_owner_measure(const fwk_mem_outcome_limits *, fwk_mem_outcome_layout *);
fwk_mem_status outcome_owner_prepare(outcome_owner_context *, const fwk_ev_outcome_key *, int,
                          const fwk_mem_outcome_limits *, outcome_owner_outcome **, outcome_owner_trace *);
fwk_mem_status outcome_owner_dispose_draft(outcome_owner_outcome **, outcome_owner_trace *);
#endif
