/* DESIGN REVIEW ONLY. No runtime, allocation, or dispatch implementation. */
#ifndef FWK_OUTCOME_PROPOSAL_H
#define FWK_OUTCOME_PROPOSAL_H
#include "fwk_evidence_proposal.h"

typedef enum {
    FWK_EV_REQUEST_UNKNOWN = 0, FWK_EV_REQUEST_ORDINARY_CLEANUP,
    FWK_EV_REQUEST_EXPLICIT_CLEANUP
} fwk_ev_request_kind;
typedef enum {
    FWK_EV_DISPOSITION_UNKNOWN = 0, FWK_EV_DISPOSITION_REQUESTED,
    FWK_EV_DISPOSITION_POLICY_SKIP, FWK_EV_DISPOSITION_REFUSED
} fwk_ev_disposition;
typedef enum {
    FWK_AGG_INVALID = 0, FWK_SKIPPED_POLICY, FWK_COMPLETE_CLEAN,
    FWK_GOAL_VERIFIED_WITH_ANOMALY, FWK_INCOMPLETE_KNOWN,
    FWK_INCOMPLETE_UNRESOLVED
} fwk_aggregate;
typedef enum {
    FWK_EV_PROGRESS_UNKNOWN = 0, FWK_EV_PROGRESS_NONE,
    FWK_EV_PROGRESS_PARTIAL, FWK_EV_PROGRESS_ALL_GOALS
} fwk_ev_progress;
/* Request-level aggregation need not invent a plan for ordinary skip. */
typedef struct {
    fwk_ev_request_id request;
    fwk_generation_id generation;
    fwk_owner_epoch owner;
} fwk_ev_outcome_key;
/* Normalized K12 inputs, not public caller assertions or dispatch evidence. */
typedef struct {
    fwk_ev_outcome_key key;
    fwk_ev_request_kind kind;
    fwk_ev_disposition disposition;
    bool envelope_complete;
    bool required_unresolved;
    bool known_goal_unmet;
    bool known_preservation_violation;
    bool outstanding_obligation;
    bool relevant_anomaly;
    bool evidence_loss;
    bool historical_known_violation;
    bool historical_uncertainty;
    fwk_ev_progress progress;
} fwk_ev_aggregate_input;
typedef enum {
    FWK_EV_EVENT_INVALID = 0, FWK_EV_EVENT_NEUTRAL,
    FWK_EV_EVENT_FAILURE, FWK_EV_EVENT_UNCERTAINTY,
    FWK_EV_EVENT_ANOMALY, FWK_EV_EVENT_EVIDENCE_LOSS
} fwk_ev_event_kind;
typedef struct {
    fwk_ev_outcome_key key;
    uint64_t sequence; /* nonzero, admitted coordinator order */
    fwk_ev_event_kind kind;
    fwk_ev_record_id record;
} fwk_ev_event;
typedef enum {
    FWK_EV_PRIMARY_NONE = 0, FWK_EV_PRIMARY_PRIOR,
    FWK_EV_PRIMARY_EVENT, FWK_EV_PRIMARY_ORDER_UNAVAILABLE
} fwk_ev_primary_kind;
typedef struct {
    fwk_ev_primary_kind kind;
    int daemon_code;
    fwk_ev_event event; /* populated only for PRIMARY_EVENT */
} fwk_ev_primary;
typedef struct {
    fwk_ev_outcome_key key;
    bool valid; /* zero-init not a ready accumulator */
    fwk_ev_primary primary;
    uint64_t last_sequence;
    bool order_lost;
} fwk_ev_primary_state;
typedef struct {
    fwk_ev_outcome_key key;
    fwk_aggregate aggregate;
    fwk_ev_progress progress;
    fwk_ev_primary primary;
    int daemon_code;
    bool known_goal_unmet;
    bool known_preservation_violation;
    bool required_unresolved;
    bool outstanding_obligation;
    bool relevant_anomaly;
    bool evidence_loss;
    bool historical_known_violation;
    bool historical_uncertainty;
} fwk_ev_outcome_value;
/* Pure candidate interfaces; implementation deferred to C.2B.
 * A validation error is never a successful cleanup. Prior daemon code
 * remains an independent input to the caller's fail-closed error path.
 */
fwk_ev_validation fwk_ev_primary_init(const fwk_ev_outcome_key *key,
                                      int prior_daemon_code,
                                      fwk_ev_primary_state *out);
fwk_ev_validation fwk_ev_primary_admit(fwk_ev_primary_state *state,
                                       const fwk_ev_event *event);
fwk_ev_validation fwk_ev_outcome_classify(const fwk_ev_aggregate_input *input,
                                         const fwk_ev_primary_state *state,
                                         fwk_ev_outcome_value *out);
#endif
