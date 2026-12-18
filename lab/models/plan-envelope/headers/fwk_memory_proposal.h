/* C.1F.2 REVIEW OVERLAY on C.1D. Server-private declarations; no production implementation. */
#ifndef FWK_MEMORY_PROPOSAL_H
#define FWK_MEMORY_PROPOSAL_H
#include "fwk_outcome_proposal.h"

typedef enum {
    FWK_MEM_INVALID = 0, FWK_MEM_OK, FWK_MEM_LIMIT, FWK_MEM_OVERFLOW,
    FWK_MEM_NOMEM, FWK_MEM_STALE, FWK_MEM_BUSY, FWK_MEM_MISMATCH,
    FWK_MEM_CONTRADICTION, FWK_MEM_ORDER_LOST
} fwk_mem_status;

typedef struct { fwk_id value; } fwk_mem_pool_id;
typedef struct { fwk_id value; } fwk_mem_object_id;
typedef struct { fwk_id value; } fwk_mem_pin_id;
typedef struct {
    fwk_mem_pool_id pool;
    fwk_mem_object_id object;
} fwk_mem_handle;
typedef struct {
    fwk_mem_handle object;
    fwk_mem_pin_id ticket;
} fwk_mem_pin;
typedef struct { size_t offset, length; } fwk_mem_slice;
typedef struct { const unsigned char *data; size_t length; } fwk_mem_view;
typedef struct fwk_mem_pin_registry fwk_mem_pin_registry;
/* Owner-internal; registry resolves current object/epoch and eligibility.
 * Pins are logical lifetime tickets, not authority to execute operations.
 * Acquire output must be an empty (all-zero) token; never overwrite a live one. */
fwk_mem_status fwk_mem_pin_acquire(fwk_mem_pin_registry *,
                                  fwk_mem_handle, fwk_mem_pin *out);
fwk_mem_status fwk_mem_pin_view(const fwk_mem_pin_registry *,
                               fwk_mem_pin, fwk_mem_slice, fwk_mem_view *out);
fwk_mem_status fwk_mem_pin_release(fwk_mem_pin_registry *, fwk_mem_pin *);

typedef struct {
    size_t required_events;
    size_t diagnostic_events;
    size_t membership_entries;
    size_t byte_limit; /* requested object payload ceiling, not RSS */
} fwk_mem_outcome_limits;
/* Implementation derives actual sizes from private types. No caller-supplied
 * sizeof, allocator callback or production defaults in this contract. */
typedef struct {
    size_t fixed_bytes, required_bytes, diagnostic_bytes;
    size_t membership_bytes, total_bytes;
} fwk_mem_outcome_layout;
fwk_mem_status fwk_mem_outcome_measure(const fwk_mem_outcome_limits *,
                                       fwk_mem_outcome_layout *out);

typedef enum {
    FWK_MEM_DETAIL_INVALID = 0, FWK_MEM_DETAIL_REQUIRED,
    FWK_MEM_DETAIL_DIAGNOSTIC_ONLY
} fwk_mem_detail_class;
typedef enum {
    FWK_MEM_CAUSE_UNKNOWN = 0, FWK_MEM_CAUSE_NONE,
    FWK_MEM_CAUSE_POLICY, FWK_MEM_CAUSE_EXECUTION, FWK_MEM_CAUSE_TRANSPORT,
    FWK_MEM_CAUSE_REPORT, FWK_MEM_CAUSE_EFFECT, FWK_MEM_CAUSE_GOAL,
    FWK_MEM_CAUSE_PRESERVATION, FWK_MEM_CAUSE_OBLIGATION,
    FWK_MEM_CAUSE_RESOURCE, FWK_MEM_CAUSE_CORRELATION,
    FWK_MEM_CAUSE_EVIDENCE_LOSS
} fwk_mem_cause_class;
/* Trusted K12 internal normalization, not input supplied by a backend.
 * scope is absent only when attribution is unavailable; ID alone is not
 * proof of footprint or fence locality. All references need owning resolution. */
typedef struct {
    fwk_ev_event event;
    fwk_ev_scope_id scope;
    fwk_mem_detail_class detail;
    fwk_mem_cause_class cause;
    bool known_goal_unmet;
    bool known_preservation_violation;
    bool required_unresolved;
    bool outstanding_obligation;
    bool relevant_anomaly;
} fwk_mem_event_fact;

typedef enum {
    FWK_MEM_RECORD_ORDER_INVALID = 0, FWK_MEM_RECORD_ORDERED,
    FWK_MEM_RECORD_UNORDERED
} fwk_mem_record_order;
typedef struct {
    fwk_mem_event_fact fact;
    fwk_mem_record_order order;
} fwk_mem_stored_fact;
typedef struct {
    uint64_t value;
    bool saturated; /* true only after an increment could not be represented */
} fwk_mem_counter;
/* Copy-only historical safety projection; does not resolve any current claim.
 * Primary is stored by value, independent of both detail arrays. */
typedef struct {
    fwk_ev_primary_state causal;
    fwk_mem_event_fact primary_fact; /* only for PRIMARY_EVENT */
    bool primary_fact_valid;
    bool ever_goal_unmet;
    bool ever_preservation_violation;
    bool ever_required_unresolved;
    bool ever_outstanding_obligation;
    bool ever_relevant_anomaly;
    bool required_evidence_lost;
    bool diagnostic_omitted;
    bool fence_escalation_required;
    size_t required_used;
    size_t diagnostic_used;
    size_t membership_used;
    fwk_mem_counter membership_miss_attempts;
    fwk_mem_counter required_dropped;
    fwk_mem_counter diagnostic_dropped;
} fwk_mem_outcome_summary;

typedef struct fwk_mem_outcome fwk_mem_outcome;
typedef struct fwk_mem_owner_context fwk_mem_owner_context;
struct fwk_pe_release_proof;
struct fwk_mem_live_binding;

typedef enum {
    FWK_MEM_LIFE_INVALID = 0, FWK_MEM_DRAFT, FWK_MEM_LIVE,
    FWK_MEM_RETAINED
} fwk_mem_lifecycle;

typedef enum {
    FWK_MEM_ADMISSION_INVALID = 0, FWK_MEM_NOT_ADMITTED,
    FWK_MEM_ADMITTED_STORED, FWK_MEM_ADMITTED_DETAIL_OMITTED,
    FWK_MEM_ORDER_LOST_NO_ADMISSION, FWK_MEM_UNORDERED_STORED,
    FWK_MEM_UNORDERED_DUPLICATE, FWK_MEM_UNORDERED_LOSS
} fwk_mem_admission_disposition;
typedef struct {
    fwk_mem_admission_disposition disposition;
    bool cursor_advanced;
    bool membership_inserted;
    bool detail_appended;
    bool facts_folded; /* fold applied, not necessarily a changed flag */
    bool required_evidence_lost; /* post-state, not delta */
    bool order_lost;
    bool escalation_required;
    uint64_t trusted_cursor;
} fwk_mem_admission_receipt;
/* Output must point to a NULL owner slot; never overwrite a live owner.
 * No publication until all allocations and reserve checks succeed. */
fwk_mem_status fwk_mem_outcome_prepare(fwk_mem_owner_context *,
                                      const fwk_ev_outcome_key *,
                                      int prior_daemon_code,
                                      const fwk_mem_outcome_limits *,
                                      fwk_mem_outcome **out);
/* The published pointer owns a DRAFT. LIVE is a separate owner-only
 * responsibility transfer, not dispatch authority. No issuer here. */
fwk_mem_status fwk_mem_outcome_activate(fwk_mem_outcome *,
                                        const struct fwk_mem_live_binding *);
/* LIMIT can mean safety fold committed, detail omitted. Never blindly retry.
 * Malformed events do not advance the admitted cursor. Loss latches remain. */
fwk_mem_status fwk_mem_outcome_admit(fwk_mem_outcome *,
                                    const fwk_mem_event_fact *,
                                    fwk_mem_admission_receipt *out);
/* Separate owner-validated observation path after order loss. No causal
 * cursor advancement or primary selection. Required facts only;
 * event.sequence == 0 is an unordered marker, never an admitted event. */
fwk_mem_status fwk_mem_outcome_retain_unordered(fwk_mem_outcome *,
                                               const fwk_mem_event_fact *,
                                    fwk_mem_admission_receipt *out);
fwk_mem_status fwk_mem_outcome_at(const fwk_mem_outcome *,
                                 fwk_mem_detail_class, size_t index,
                                 fwk_mem_stored_fact *out);
fwk_mem_status fwk_mem_outcome_lifecycle_read(const fwk_mem_outcome *,
                                               fwk_mem_lifecycle *out);
fwk_mem_status fwk_mem_outcome_read(const fwk_mem_outcome *,
                                   fwk_mem_outcome_summary *out);
/* Only draft or explicitly settled/transferred storage can be disposed.
 * BUSY leaves owner unchanged. No API here can settle a live obligation. */
fwk_mem_status fwk_mem_outcome_dispose(
    fwk_mem_outcome **, const struct fwk_pe_release_proof *);
#endif
