#ifndef C1F3C2_PIN_MODEL_H
#define C1F3C2_PIN_MODEL_H
#ifndef FWK_SYNTHETIC_TEST_ONLY
#error "test-only pin model"
#endif
#include "fwk_memory_proposal.h"
#define BACKING_PIN_OBJECTS 2u
#define BACKING_PIN_TICKETS 2u
/* Serialized synthetic owner only; not a production opaque registry. */
typedef struct {
    fwk_mem_object_id id;
    unsigned char *arena;
    size_t extent, pins;
    bool retired, retired_pin_eligible;
} backing_pin_object;
typedef struct {
    fwk_mem_pool_id pool;
    uint64_t object_serial, ticket_serial;
    backing_pin_object objects[BACKING_PIN_OBJECTS];
    fwk_mem_pin tickets[BACKING_PIN_TICKETS];
    size_t allocations, frees;
} backing_pin_registry;
/* Owner-only fixture seams, never a real authorization. */
fwk_mem_status backing_pin_publish(backing_pin_registry *, fwk_mem_handle old,
                          const unsigned char *, size_t, bool fault,
                          fwk_mem_handle *out);
fwk_mem_status backing_pin_retire(backing_pin_registry *, fwk_mem_handle);
fwk_mem_status backing_pin_reclaim(backing_pin_registry *, fwk_mem_handle, bool fixture_eligible);
fwk_mem_status backing_pin_acquire(backing_pin_registry *, fwk_mem_handle, fwk_mem_pin *);
fwk_mem_status backing_pin_release(backing_pin_registry *, fwk_mem_pin *);
fwk_mem_status backing_pin_view(const backing_pin_registry *, fwk_mem_pin, fwk_mem_slice, fwk_mem_view *);
#endif
