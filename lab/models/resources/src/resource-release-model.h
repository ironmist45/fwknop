#ifndef OWNED_COPY_RESOURCE_RELEASE_MODEL_H
#define OWNED_COPY_RESOURCE_RELEASE_MODEL_H
#include "generation-lifecycle.h"

/* Independent synthetic oracle inputs. The expected epoch/revision and
 * identity come from the fixture, not from the candidate proof. Neither
 * record claims actual durable storage or authorization. Serialized only. */
typedef struct {
    generation_registry_id generation, active;
    uint64_t epoch, revision;
    bool available;
} resource_release_expected;
typedef struct {
    generation_registry_id generation, active;
    uint64_t epoch, revision;
    bool present, qualified, redacted_context_complete;
} resource_release_proof;
typedef struct {
    resource_release_expected expected;
    resource_release_proof proof;
} resource_release_authority;
/* Reclaim-only gate. Other lifecycle transitions are denied by this function;
 * compose with separate fixture gate for those transitions. No mutation. */
bool resource_release_reclaim_gate(void *, generation_registry_gate_kind, generation_registry_id, generation_registry_id);

/* Single owning slot, initialized to -1. No alias ownership, reentrancy,
 * concurrency, or actual syscall in this fixture. Callback obeys close
 * convention: 0 or -1 with positive errno on failure. */
typedef int (*resource_release_close_fn)(void *, int);
typedef enum {
    RESOURCE_RELEASE_INVALID = 0, RESOURCE_RELEASE_EMPTY, RESOURCE_RELEASE_CLOSED,
    RESOURCE_RELEASE_CLOSE_ERROR, RESOURCE_RELEASE_ADAPTER_ERROR
} resource_release_close_status;
typedef struct {
    resource_release_close_status status;
    bool attempted;
    int fd, raw_result, error_number;
} resource_release_close_result;
/* Consume before callback. Preserve raw return and errno on failure; never
 * retry, never infer quiescence/durability. Caller errno restored. */
resource_release_close_result resource_release_fd(int *, resource_release_close_fn, void *);
#endif
