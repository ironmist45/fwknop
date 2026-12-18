#ifndef OWNED_COPY_GENERATION_LIFECYCLE_H
#define OWNED_COPY_GENERATION_LIFECYCLE_H
#include "owned-copy.h"
#include <stdint.h>

/* Serialized, non-reentrant test model. IDs are local to a caller-supplied
 * nonzero, never-reused registry incarnation. No persistent authority. */
typedef struct generation_registry generation_registry;
typedef struct { uint64_t incarnation, serial; } generation_registry_id;
typedef struct { generation_registry_id id, generation; } generation_registry_pin;
typedef enum {
    GENERATION_REGISTRY_INVALID = 0, GENERATION_REGISTRY_OK, GENERATION_REGISTRY_STALE, GENERATION_REGISTRY_STATE, GENERATION_REGISTRY_BUSY,
    GENERATION_REGISTRY_LIMIT, GENERATION_REGISTRY_OVERFLOW, GENERATION_REGISTRY_NOMEM, GENERATION_REGISTRY_DENIED
} generation_registry_status;
typedef enum {
    GENERATION_REGISTRY_ABSENT = 0, GENERATION_REGISTRY_CANDIDATE, GENERATION_REGISTRY_VALIDATED, GENERATION_REGISTRY_ACTIVE,
    GENERATION_REGISTRY_RETIRED_RETAINED
} generation_registry_state;
typedef enum {
    GENERATION_REGISTRY_GATE_VALIDATE = 1, GENERATION_REGISTRY_GATE_PUBLISH,
    GENERATION_REGISTRY_GATE_RETIRE, GENERATION_REGISTRY_GATE_RECLAIM
} generation_registry_gate_kind;
/* Synthetic independent verdict provider. Exact target and current active
 * identity are passed; zero active means none. Must not mutate or reenter
 * the registry, allocate through its allocator, or retain its pointers.
 * This is not a real K01/K10 proof resolver. */
typedef bool (*generation_registry_gate)(void *, generation_registry_gate_kind, generation_registry_id, generation_registry_id);
typedef struct {
    size_t max_generations, max_pins, max_metadata_bytes;
    uint64_t max_serial;
    owned_copy_limits copy;
} generation_registry_limits;

generation_registry_status generation_registry_open(owned_copy_allocator, generation_registry_limits, uint64_t incarnation,
    generation_registry_gate, void *, generation_registry **);
generation_registry_status generation_registry_close(generation_registry **);
generation_registry_status generation_registry_prepare(generation_registry *, const owned_copy_entry *, size_t, generation_registry_id *);
generation_registry_status generation_registry_validate(generation_registry *, generation_registry_id);
generation_registry_status generation_registry_publish(generation_registry *, generation_registry_id, generation_registry_id expected_active);
generation_registry_status generation_registry_discard(generation_registry *, generation_registry_id);
generation_registry_status generation_registry_retire(generation_registry *, generation_registry_id);
generation_registry_status generation_registry_reclaim(generation_registry *, generation_registry_id);
generation_registry_status generation_registry_active(const generation_registry *, generation_registry_id *);
generation_registry_status generation_registry_inspect(const generation_registry *, generation_registry_id, generation_registry_state *, size_t *);
generation_registry_status generation_registry_pin_active(generation_registry *, generation_registry_id expected_active, generation_registry_pin *);
generation_registry_status generation_registry_unpin(generation_registry *, generation_registry_pin *);
/* Returned view is valid only while the pin is live. A copied pin token
 * identifies the same pin, not a second reference; consumption invalidates
 * all copies. No raw generation ownership escapes the registry. */
generation_registry_status generation_registry_read(const generation_registry *, generation_registry_pin, size_t, owned_copy_entry *);
#endif
