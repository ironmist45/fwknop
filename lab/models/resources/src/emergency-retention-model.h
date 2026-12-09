#ifndef EMERGENCY_RETENTION_MODEL_H
#define EMERGENCY_RETENTION_MODEL_H
#include "attempt-obligation-model.h"
/* Inert fixture-only bounded retention. Labels are abstract fixture values;
 * neither a local check nor a retained record authorizes any operation. */
#define EMERGENCY_RETENTION_MAX_ROWS 4U
typedef struct emergency_retention_world emergency_retention_world;
/* fallback_succeeds is a fixture fault injection for the first coarse record;
 * storage is always preallocated. It is not a runtime readiness claim. */
typedef struct { size_t ordinary, scopes; bool fallback_succeeds; } emergency_retention_caps;
typedef struct { attempt_registry_refs refs; uint64_t label; bool detail_lost, escalation; } emergency_retention_record;
typedef struct { size_t ordinary_used, scopes_used; bool emergency_used, global_used, stopped; } emergency_retention_summary;
typedef enum { EMERGENCY_RETENTION_INVALID, EMERGENCY_RETENTION_OK, EMERGENCY_RETENTION_NOMEM, EMERGENCY_RETENTION_UNVERIFIED, EMERGENCY_RETENTION_DUPLICATE, EMERGENCY_RETENTION_COARSE, EMERGENCY_RETENTION_UNREPRESENTED, EMERGENCY_RETENTION_BUSY } emergency_retention_status;
typedef enum { EMERGENCY_RETENTION_CHECK_INVALID, EMERGENCY_RETENTION_LOCAL_CLEAR, EMERGENCY_RETENTION_LOCAL_BLOCKED, EMERGENCY_RETENTION_ALL_BLOCKED } emergency_retention_check;
emergency_retention_status emergency_retention_open(owned_copy_allocator, emergency_retention_caps, emergency_retention_world **);
/* Read-only correlation with the existing C.2 fixture. No source pointer is
 * retained. The nonzero label is provided by the fixture, not a scope proof. */
emergency_retention_status emergency_retention_retain(emergency_retention_world *, const attempt_registry *, attempt_registry_refs, uint64_t);
emergency_retention_check emergency_retention_local_check(const emergency_retention_world *, uint64_t);
emergency_retention_status emergency_retention_snapshot(const emergency_retention_world *, emergency_retention_summary *);
emergency_retention_status emergency_retention_read_ordinary(const emergency_retention_world *, size_t, emergency_retention_record *);
emergency_retention_status emergency_retention_read_emergency(const emergency_retention_world *, emergency_retention_record *);
emergency_retention_status emergency_retention_read_global(const emergency_retention_world *, emergency_retention_record *);
emergency_retention_status emergency_retention_close(emergency_retention_world **);
/* Fixture teardown only; no settlement, release or authority receipt. */
void emergency_retention_destroy_test_world(emergency_retention_world **);
#endif
