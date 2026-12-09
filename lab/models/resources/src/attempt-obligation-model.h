#ifndef ATTEMPT_REGISTRY_MODEL_H
#define ATTEMPT_REGISTRY_MODEL_H
#include "request-plan-model.h"
#include <stdint.h>
/* Test-only inert lifetime model; no execution, persistence or fence release. */
#define ATTEMPT_REGISTRY_MAX_ROWS 8U
typedef struct attempt_registry attempt_registry;
typedef struct { uint64_t incarnation, serial; } attempt_registry_id;
typedef struct { attempt_registry_id plan, attempt, intent, obligation; } attempt_registry_refs;
typedef enum { ATTEMPT_REGISTRY_OK, ATTEMPT_REGISTRY_INVALID, ATTEMPT_REGISTRY_LIMIT, ATTEMPT_REGISTRY_NOMEM, ATTEMPT_REGISTRY_OVERFLOW, ATTEMPT_REGISTRY_STALE, ATTEMPT_REGISTRY_MISMATCH, ATTEMPT_REGISTRY_BUSY } attempt_registry_status;
typedef struct { size_t attempts, intents, obligations; } attempt_registry_caps;
typedef struct { attempt_registry_refs refs; bool event_recorded, detail_lost; } attempt_registry_attempt;
typedef struct { attempt_registry_id id, plan, attempt, obligation; } attempt_registry_intent;
typedef struct { attempt_registry_id id, plan, attempt, intent; bool unresolved, escalation_required, fence_required; } attempt_registry_obligation;
typedef struct { bool event_recorded, representation_lost, escalation_required, fence_required; } attempt_registry_report;
/* Incarnation supplied by independent fixture; must be nonzero and unique.
 * Serialized callbacks, matching allocator lifetime; output slots initialized NULL. */
attempt_registry_status attempt_registry_open(owned_copy_allocator, uint64_t, uint64_t, attempt_registry_caps, attempt_registry **);
/* Each enrollment gets a fresh synthetic plan reference, NOT a canonical K04 ID.
 * All three rows are reserved together, without retaining any plan pointer. */
attempt_registry_status attempt_registry_enroll(attempt_registry *, const request_plan *, attempt_registry_refs *);
attempt_registry_status attempt_registry_read_attempt(const attempt_registry *, attempt_registry_id, attempt_registry_attempt *);
attempt_registry_status attempt_registry_read_intent(const attempt_registry *, attempt_registry_id, attempt_registry_intent *);
attempt_registry_status attempt_registry_read_obligation(const attempt_registry *, attempt_registry_id, attempt_registry_obligation *);
/* Model a single hypothetical event. Optional representation allocation can fail.
 * NOMEM is transport/representation status, not evidence that event did not occur.
 * Rejected identity/duplicate calls leave report unchanged. No operational effects. */
attempt_registry_status attempt_registry_note_event(attempt_registry *, attempt_registry_refs, attempt_registry_report *);
/* Operational close refuses all outstanding records; no settlement modeled. */
attempt_registry_status attempt_registry_close(attempt_registry **);
/* Fixture teardown ONLY: destroys isolated in-memory test world, not a lifecycle
 * transition, not settlement, not durable handoff and never a fence receipt. */
void attempt_registry_destroy_test_world(attempt_registry **);
#endif
