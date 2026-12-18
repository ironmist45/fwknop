#ifndef REQUEST_PLAN_MODEL_H
#define REQUEST_PLAN_MODEL_H
#include "owned-copy.h"
/* Isolated data-lifetime fixture, not a K04 API or executable plan.
 * All three fields are synthetic approved labels, not raw source bytes.
 * Source and allocator callbacks are serialized and non-reentrant. */
typedef enum { REQUEST_PLAN_SUBJECT, REQUEST_PLAN_OPERATION, REQUEST_PLAN_LABEL, REQUEST_PLAN_FIELD_COUNT } request_plan_field;
typedef bool (*request_plan_getter)(void *, request_plan_field, owned_copy_span *);
typedef struct access_request_snapshot access_request_snapshot;
typedef struct request_plan request_plan;
/* Slots initially NULL. Borrowed views valid only during owner lifetime. */
owned_copy_status access_request_snapshot_prepare(owned_copy_allocator, owned_copy_limits, request_plan_getter, void *, access_request_snapshot **);
owned_copy_status access_request_snapshot_read(const access_request_snapshot *, request_plan_field, owned_copy_span *);
void access_request_snapshot_dispose(access_request_snapshot **);
owned_copy_status request_plan_prepare(owned_copy_allocator, owned_copy_limits, const access_request_snapshot *, request_plan **);
owned_copy_status request_plan_read(const request_plan *, request_plan_field, owned_copy_span *);
void request_plan_dispose(request_plan **);
/* Constant redacted metadata only; never returns field bytes or addresses.
 * Not a canonical persistent evidence encoder. */
owned_copy_status request_plan_evidence(const request_plan *, size_t *field_count);
#endif
