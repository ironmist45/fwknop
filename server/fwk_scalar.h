/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Server-private scalar and identity values. */

#ifndef FWK_SCALAR_H
#define FWK_SCALAR_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t bytes[16]; } fwk_uuid;
typedef struct { fwk_uuid incarnation; uint64_t serial; } fwk_id;
/* Distinct value domains. Generic fwk_id comparison is same-domain only. */
typedef struct { fwk_id value; } fwk_generation_id;
typedef struct { fwk_uuid value; } fwk_owner_epoch;
typedef struct { fwk_uuid store; uint64_t generation; } fwk_store_epoch;
typedef struct { fwk_uuid value; } fwk_mono_epoch;

/* Structural validity only; no issuance, uniqueness or authority proof.
 * Equality returns false when either operand is invalid.
 */
bool fwk_uuid_valid(fwk_uuid value);
bool fwk_uuid_equal(fwk_uuid a, fwk_uuid b);
bool fwk_id_valid(fwk_id value);
bool fwk_id_equal(fwk_id a, fwk_id b);
/* Pure arithmetic: last=0 is an initial cursor, not an issued ID. */
bool fwk_sequence_next(uint64_t last, uint64_t *out);

typedef enum {
    FWK_TIMEOUT_SOURCE_INVALID = 0,
    FWK_TIMEOUT_SOURCE_STANZA,
    FWK_TIMEOUT_SOURCE_CLIENT
} fwk_timeout_source;
typedef struct {
    bool valid;
    uint32_t normalized_stanza;
    uint32_t normalized_max;
    uint32_t selected;
    uint32_t effective;
    fwk_timeout_source source;
    bool capped;
} fwk_timeout_result;

/* Checked functions return false for NULL output; otherwise clear output
 * on failure. Zero client timeout is a valid absence of override.
 * Inputs are decoded values, not parser results or getter status.
 */
bool fwk_client_timeout_checked(int decoded, uint32_t *out);
bool fwk_timeout_normalize(int64_t stanza, int64_t maximum,
                           uint32_t client, fwk_timeout_result *out);

/* Numeric validity only; no OS check or ownership proof. */
bool fwk_fd_value_valid(int fd);
/* Value representation only; real acquisition/release deferred. */
typedef struct { int fd; bool owned; } fwk_fd_slot;
#define FWK_FD_SLOT_EMPTY { -1, false }
#endif
