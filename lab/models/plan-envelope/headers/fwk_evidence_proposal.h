/* DESIGN REVIEW ONLY. Server-private, no implementation or wire ABI. */
#ifndef FWK_EVIDENCE_PROPOSAL_H
#define FWK_EVIDENCE_PROPOSAL_H
#include <sys/types.h>
#include "fwk_scalar.h"

/* IDs locate immutable records; they do not prove identity/authority. */
typedef struct { fwk_id value; } fwk_ev_request_id;
typedef struct { fwk_id value; } fwk_ev_plan_id;
typedef struct { fwk_id value; } fwk_ev_node_id;
typedef struct { fwk_id value; } fwk_ev_attempt_id;
typedef struct { fwk_id value; } fwk_ev_scope_id;
typedef struct { fwk_id value; } fwk_ev_operation_id;
typedef struct { fwk_id value; } fwk_ev_goal_id;
typedef struct { fwk_id value; } fwk_ev_record_id;

typedef struct {
    fwk_ev_request_id request;
    fwk_ev_plan_id plan;
    fwk_generation_id generation;
    fwk_owner_epoch owner;
    fwk_ev_scope_id scope;
} fwk_ev_context;
typedef struct {
    fwk_ev_context context;
    fwk_ev_node_id node;
    fwk_ev_attempt_id attempt;
    fwk_ev_operation_id operation;
} fwk_ev_attempt_key;

typedef enum {
    FWK_EV_INVALID = 0, FWK_EV_VALID, FWK_EV_MISMATCH,
    FWK_EV_CONTRADICTION
} fwk_ev_validation;
typedef enum {
    FWK_EV_LAUNCH_UNKNOWN = 0, FWK_EV_LAUNCH_REFUSED,
    FWK_EV_LAUNCH_FAILED, FWK_EV_LAUNCH_REGISTERED,
    FWK_EV_LAUNCH_UNTRACKED
} fwk_ev_launch;
typedef enum {
    FWK_EV_PRELAUNCH_UNKNOWN = 0, FWK_EV_PRELAUNCH_VALIDATION,
    FWK_EV_PRELAUNCH_RESERVE, FWK_EV_PRELAUNCH_PIPE,
    FWK_EV_PRELAUNCH_FORK, FWK_EV_PRELAUNCH_POLICY
} fwk_ev_prelaunch_stage;
typedef enum {
    FWK_STATUS_UNAVAILABLE = 0, FWK_NOT_LAUNCHED,
    FWK_CHILD_TERMINAL, FWK_CHILD_OUTSTANDING
} fwk_child_state;
typedef enum {
    FWK_EV_SETUP_UNKNOWN = 0, FWK_EV_SETUP_NA,
    FWK_EV_SETUP_EOF_NO_RECORD, FWK_EV_SETUP_FAILURE_RECORD,
    FWK_EV_SETUP_INVALID
} fwk_ev_setup;
typedef enum {
    FWK_EV_SETUP_STAGE_UNKNOWN = 0, FWK_EV_SETUP_FD,
    FWK_EV_SETUP_CREDENTIALS, FWK_EV_SETUP_CWD,
    FWK_EV_SETUP_SIGNALS, FWK_EV_SETUP_EXEC
} fwk_ev_setup_stage;
typedef struct {
    fwk_ev_launch launch;
    fwk_ev_prelaunch_stage prelaunch_stage;
    bool launch_errno_valid;
    int launch_errno;
    fwk_child_state state;
    pid_t pid; /* 0 is absent, never signal authority. */
    bool raw_valid;
    int raw_wait;
    fwk_ev_setup setup;
    fwk_ev_setup_stage setup_stage;
    int setup_errno;
    fwk_ev_record_id launch_record;
    fwk_ev_record_id wait_record;
    fwk_ev_record_id setup_record;
} fwk_child_evidence;

typedef enum {
    FWK_EV_CAPTURE_UNKNOWN = 0, FWK_EV_CAPTURE_SEPARATE,
    FWK_EV_CAPTURE_MERGED, FWK_EV_CAPTURE_DISCARDED
} fwk_ev_capture_mode;
typedef enum {
    FWK_EV_STREAM_UNKNOWN = 0, FWK_EV_STREAM_COMPLETE,
    FWK_EV_STREAM_CAPACITY_ONLY, FWK_EV_STREAM_ERROR,
    FWK_EV_STREAM_INVALID_FRAME, FWK_EV_STREAM_INTERRUPTED,
    FWK_EV_STREAM_NOT_CAPTURED
} fwk_ev_stream_state;
typedef struct {
    fwk_ev_stream_state state;
    bool eof;
    bool capacity_exceeded;
    bool io_error;
    bool invalid_frame;
    bool interrupted;
    bool count_valid;
    size_t read_bytes;
    size_t captured_bytes;
    fwk_ev_record_id record;
} fwk_ev_stream;
typedef enum {
    FWK_EV_INPUT_UNKNOWN = 0, FWK_EV_INPUT_NOT_REQUIRED,
    FWK_EV_INPUT_COMPLETE, FWK_EV_INPUT_ERROR,
    FWK_EV_INPUT_INTERRUPTED
} fwk_ev_input_state;
typedef struct {
    fwk_ev_input_state state;
    bool count_valid;
    size_t expected_bytes;
    size_t written_bytes;
    fwk_ev_record_id record;
} fwk_ev_input;
typedef struct {
    fwk_ev_capture_mode mode;
    fwk_ev_stream out;
    fwk_ev_stream err; /* Zero/UNKNOWN for MERGED, never known empty. */
    fwk_ev_input in;
} fwk_ev_transport;

typedef enum {
    FWK_EV_POLICY_UNKNOWN = 0, FWK_EV_POLICY_ORDINARY,
    FWK_EV_POLICY_STRICT_QUIET, FWK_EV_POLICY_CHAIN_QUERY
} fwk_ev_report_policy;
/* The immutable operation, not the evidence producer, selects I/O policy. */
typedef enum {
    FWK_EV_IO_UNKNOWN = 0, FWK_EV_IO_REQUIRED, FWK_EV_IO_OPTIONAL,
    FWK_EV_IO_NOT_REQUIRED
} fwk_ev_io_requirement;
typedef struct {
    fwk_ev_capture_mode mode;
    fwk_ev_report_policy policy;
    fwk_ev_io_requirement out;
    fwk_ev_io_requirement err;
    fwk_ev_io_requirement in;
    size_t input_bytes;
    fwk_ev_record_id operation_contract_record;
    fwk_ev_record_id merged_mapping_record;
} fwk_ev_io_contract;
typedef struct {
    fwk_ev_attempt_key key;
    fwk_ev_io_contract io;
} fwk_ev_attempt_expectation;
typedef enum {
    FWK_REPORT_UNRESOLVED = 0, FWK_REPORT_REJECTED,
    FWK_REPORT_ACCEPTED
} fwk_report;
typedef enum {
    FWK_EFFECT_UNRESOLVED = 0, FWK_NO_EFFECT_BY_ATTEMPT,
    FWK_EFFECT_OBSERVED
} fwk_effect;
typedef enum {
    FWK_EV_EFFECT_BASIS_UNKNOWN = 0, FWK_EV_EFFECT_PRELAUNCH,
    FWK_EV_EFFECT_PREEXEC, FWK_EV_EFFECT_INDEPENDENT_DELTA
} fwk_ev_effect_basis;
typedef enum {
    FWK_EV_QUIESCENCE_UNKNOWN = 0, FWK_EV_QUIESCENCE_VERIFIED,
    FWK_EV_QUIESCENCE_OUTSTANDING
} fwk_ev_quiescence;
typedef enum {
    FWK_EV_QUIESCENCE_BASIS_UNKNOWN = 0, FWK_EV_QUIESCENCE_NO_CHILD,
    FWK_EV_QUIESCENCE_QUALIFIED_PROFILE, FWK_EV_QUIESCENCE_CONTAINMENT
} fwk_ev_quiescence_basis;
typedef struct {
    fwk_ev_attempt_key key;
    fwk_child_evidence child;
    fwk_ev_transport transport;
    fwk_ev_report_policy policy;
    bool timed_out;
    bool cancelled;
    bool clock_failed;
    fwk_ev_record_id interruption_record;
    fwk_report report;
    fwk_effect effect;
    fwk_ev_effect_basis effect_basis;
    fwk_ev_record_id effect_record;
    fwk_ev_quiescence quiescence;
    fwk_ev_quiescence_basis quiescence_basis;
    fwk_ev_record_id quiescence_record;
} fwk_ev_attempt;

typedef enum { FWK_VALID_UNKNOWN = 0, FWK_VERIFIED, FWK_INVALIDATED } fwk_validity;
typedef enum { FWK_EV_TRUTH_UNKNOWN = 0, FWK_EV_TRUE, FWK_EV_FALSE } fwk_ev_truth;
typedef enum {
    FWK_EV_APPLICABILITY_UNKNOWN = 0, FWK_EV_APPLICABLE,
    FWK_EV_STALE
} fwk_ev_applicability;
typedef enum {
    FWK_EV_REQUIREMENT_UNKNOWN = 0, FWK_EV_REQUIRED,
    FWK_EV_PROVEN_NA
} fwk_ev_requirement;
typedef struct {
    fwk_ev_requirement requirement;
    fwk_validity validity;
    fwk_ev_truth truth;
    fwk_ev_applicability applicability;
    fwk_ev_record_id record;
} fwk_ev_claim;
typedef enum {
    FWK_EV_CLOSURE_UNKNOWN = 0, FWK_EV_CLOSURE_PENDING,
    FWK_EV_CLOSURE_DURABLE, FWK_EV_CLOSURE_PROVEN_NA
} fwk_ev_closure;
typedef struct {
    fwk_ev_context context;
    fwk_ev_goal_id goal;
    fwk_ev_claim predicate;
    fwk_ev_claim preservation;
    fwk_ev_claim late_effect_absent;
    fwk_ev_closure closure;
    fwk_validity closure_validity;
    fwk_ev_applicability closure_applicability;
    fwk_ev_record_id closure_record;
} fwk_ev_goal_evidence;

/* Pure shape and key validation only. No constructor grants authority.
 * Resolving record IDs and authenticating sources is a later owner boundary.
 */
fwk_ev_validation fwk_ev_attempt_validate(const fwk_ev_attempt *value,
                                           const fwk_ev_attempt_expectation *expected);
/* Ordinary/quiet report projection; CHAIN_QUERY policy remains deferred.
 * No positive report is returned on validation failure. */
fwk_ev_validation fwk_ev_report_project(const fwk_ev_attempt *value,
                                        const fwk_ev_attempt_expectation *expected,
                                        fwk_report *out);
fwk_ev_validation fwk_ev_goal_validate(const fwk_ev_goal_evidence *value,
                                        const fwk_ev_context *expected,
                                        fwk_ev_goal_id expected_goal);
#endif
