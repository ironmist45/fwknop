#ifndef OWNED_COPY_H
#define OWNED_COPY_H
#ifndef FWK_SYNTHETIC_TEST_ONLY
#error "C5C isolated ownership model only"
#endif
#include <stddef.h>
#include <stdbool.h>

typedef enum { OWNED_COPY_OK, OWNED_COPY_INVALID, OWNED_COPY_OVERFLOW, OWNED_COPY_LIMIT, OWNED_COPY_NOMEM } owned_copy_status;
typedef struct { const unsigned char *data; size_t len; } owned_copy_span;
typedef struct { owned_copy_span name, value; } owned_copy_entry;
typedef struct { void *ctx; void *(*alloc)(void *, size_t); void (*release)(void *, void *); } owned_copy_allocator;
typedef struct { size_t max_entries, max_field_bytes, max_total_bytes; } owned_copy_limits;
typedef struct owned_copy_generation owned_copy_generation;
typedef struct owned_copy_request owned_copy_request;
/* Synthetic normalized fields only. Caller validates semantic normalization.
 * Raw packet, secret and rejected fields have no representation here. */
typedef struct { owned_copy_span subject, operation; bool complete; } owned_copy_normalized;
/* Synthetic typed source adapter: returned spans remain readable until the
 * next getter call. The adapter supplies already-normalized authorized fields.
 * False means unavailable; no raw or rejected field selector is provided. */
typedef enum { OWNED_COPY_FIELD_SUBJECT, OWNED_COPY_FIELD_OPERATION } owned_copy_field;
typedef bool (*owned_copy_getter)(void *, owned_copy_field, owned_copy_span *);
/* Output slots must be NULL. Only accessible valid sources, serialized use,
 * and matching allocator lifetimes are supported. No publication or pins. */
owned_copy_status owned_copy_generation_prepare(owned_copy_allocator, owned_copy_limits, const owned_copy_entry *, size_t, owned_copy_generation **);
owned_copy_status owned_copy_generation_at(const owned_copy_generation *, size_t, owned_copy_entry *);
void owned_copy_generation_dispose(owned_copy_generation **);
owned_copy_status owned_copy_request_prepare(owned_copy_allocator, owned_copy_limits, const owned_copy_normalized *, owned_copy_request **);
owned_copy_status owned_copy_request_prepare_getters(owned_copy_allocator, owned_copy_limits, owned_copy_getter, void *, owned_copy_request **);
owned_copy_status owned_copy_request_read(const owned_copy_request *, owned_copy_normalized *);
void owned_copy_request_dispose(owned_copy_request **);
#endif
