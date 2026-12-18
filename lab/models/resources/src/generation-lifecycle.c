#include "generation-lifecycle.h"


typedef struct {
    generation_registry_id id;
    generation_registry_state state;
    owned_copy_generation *value;
} generation_row;
struct generation_registry {
    owned_copy_allocator allocator;
    generation_registry_limits limits;
    uint64_t incarnation, serial;
    generation_registry_id active;
    generation_row *generations;
    generation_registry_pin *pins;
    generation_registry_gate gate;
    void *gate_ctx;
};
static bool equal(generation_registry_id a, generation_registry_id b)
{
    return a.incarnation == b.incarnation && a.serial == b.serial;
}
static bool empty(generation_registry_id id)
{
    return equal(id, (generation_registry_id){0});
}
static bool local(const generation_registry *r, generation_registry_id id)
{
    return id.incarnation == r->incarnation && id.serial != 0;
}
static size_t find_generation(const generation_registry *r, generation_registry_id id)
{
    size_t i;
    if (local(r, id)) {
        for (i = 0; i < r->limits.max_generations; ++i)
            if (equal(r->generations[i].id, id)) return i;
    }
    return r->limits.max_generations;
}
static size_t find_pin(const generation_registry *r, generation_registry_pin pin)
{
    size_t i;
    if (local(r, pin.id) && local(r, pin.generation)) {
        for (i = 0; i < r->limits.max_pins; ++i)
            if (equal(r->pins[i].id, pin.id) &&
                equal(r->pins[i].generation, pin.generation)) return i;
    }
    return r->limits.max_pins;
}
static size_t count_pins(const generation_registry *r, generation_registry_id id)
{
    size_t i, n = 0;
    for (i = 0; i < r->limits.max_pins; ++i)
        if (equal(r->pins[i].generation, id)) ++n;
    return n;
}
static generation_registry_status map_copy(owned_copy_status s)
{
    switch (s) {
    case OWNED_COPY_OK: return GENERATION_REGISTRY_OK;
    case OWNED_COPY_OVERFLOW: return GENERATION_REGISTRY_OVERFLOW;
    case OWNED_COPY_LIMIT: return GENERATION_REGISTRY_LIMIT;
    case OWNED_COPY_NOMEM: return GENERATION_REGISTRY_NOMEM;
    case OWNED_COPY_INVALID: return GENERATION_REGISTRY_INVALID;
    }
    return GENERATION_REGISTRY_INVALID;
}
static bool array_size(size_t count, size_t unit, size_t *total, size_t *bytes)
{
    if (count > SIZE_MAX / unit) return false;
    *bytes = count * unit;
    if (*bytes > (size_t)PTRDIFF_MAX || *bytes > SIZE_MAX - *total)
        return false;
    *total += *bytes;
    return true;
}
static bool issue_possible(const generation_registry *r)
{
    return r->serial < r->limits.max_serial;
}
static generation_registry_id issue(generation_registry *r)
{
    return (generation_registry_id){r->incarnation, ++r->serial};
}
static bool approved(const generation_registry *r, generation_registry_gate_kind kind, generation_registry_id id)
{
    return r->gate && r->gate(r->gate_ctx, kind, id, r->active);
}
generation_registry_status generation_registry_open(owned_copy_allocator a, generation_registry_limits l, uint64_t incarnation,
    generation_registry_gate gate, void *ctx, generation_registry **out)
{
    size_t total = sizeof(generation_registry), gb, pb;
    generation_registry *r;
    if (!out || *out || !a.alloc || !a.release || !incarnation ||
        !l.max_generations || !l.max_pins || !l.max_serial) return GENERATION_REGISTRY_INVALID;
    if (!array_size(l.max_generations, sizeof(generation_row), &total, &gb) ||
        !array_size(l.max_pins, sizeof(generation_registry_pin), &total, &pb) ||
        (l.copy.max_total_bytes && l.max_generations >
            (SIZE_MAX - total) / l.copy.max_total_bytes)) return GENERATION_REGISTRY_OVERFLOW;
    if (total > l.max_metadata_bytes) return GENERATION_REGISTRY_LIMIT;
    r = a.alloc(a.ctx, sizeof(*r));
    if (!r) return GENERATION_REGISTRY_NOMEM;
    *r = (generation_registry){a, l, incarnation, 0, {0}, NULL, NULL, gate, ctx};
    r->generations = a.alloc(a.ctx, gb);
    if (!r->generations) goto fail;
    r->pins = a.alloc(a.ctx, pb);
    if (!r->pins) goto fail;
    /* Do not assume all-bits-zero is a null pointer representation. */
    for (size_t i = 0; i < l.max_generations; ++i)
        r->generations[i] = (generation_row){0};
    for (size_t i = 0; i < l.max_pins; ++i)
        r->pins[i] = (generation_registry_pin){0};
    *out = r;
    return GENERATION_REGISTRY_OK;
fail:
    if (r->generations) a.release(a.ctx, r->generations);
    a.release(a.ctx, r);
    return GENERATION_REGISTRY_NOMEM;
}
generation_registry_status generation_registry_close(generation_registry **slot)
{
    size_t i;
    generation_registry *r;
    owned_copy_allocator a;
    if (!slot || !*slot) return GENERATION_REGISTRY_INVALID;
    r = *slot;
    for (i = 0; i < r->limits.max_generations; ++i)
        if (r->generations[i].state != GENERATION_REGISTRY_ABSENT) return GENERATION_REGISTRY_BUSY;
    for (i = 0; i < r->limits.max_pins; ++i)
        if (!empty(r->pins[i].id)) return GENERATION_REGISTRY_BUSY;
    if (!empty(r->active)) return GENERATION_REGISTRY_BUSY;
    a = r->allocator;
    *slot = NULL;
    a.release(a.ctx, r->pins);
    a.release(a.ctx, r->generations);
    a.release(a.ctx, r);
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_prepare(generation_registry *r, const owned_copy_entry *src, size_t n,
    generation_registry_id *out)
{
    size_t i;
    owned_copy_generation *value = NULL;
    owned_copy_status s;
    if (!r || !out || !empty(*out)) return GENERATION_REGISTRY_INVALID;
    for (i = 0; i < r->limits.max_generations; ++i)
        if (r->generations[i].state == GENERATION_REGISTRY_ABSENT) break;
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_LIMIT;
    if (!issue_possible(r)) return GENERATION_REGISTRY_OVERFLOW;
    s = owned_copy_generation_prepare(r->allocator, r->limits.copy, src, n, &value);
    if (s != OWNED_COPY_OK) return map_copy(s);
    r->generations[i] = (generation_row){issue(r), GENERATION_REGISTRY_CANDIDATE, value};
    *out = r->generations[i].id;
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_validate(generation_registry *r, generation_registry_id id)
{
    size_t i;
    if (!r) return GENERATION_REGISTRY_INVALID;
    i = find_generation(r, id);
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (r->generations[i].state != GENERATION_REGISTRY_CANDIDATE) return GENERATION_REGISTRY_STATE;
    if (!approved(r, GENERATION_REGISTRY_GATE_VALIDATE, id)) return GENERATION_REGISTRY_DENIED;
    r->generations[i].state = GENERATION_REGISTRY_VALIDATED;
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_publish(generation_registry *r, generation_registry_id id, generation_registry_id expected_active)
{
    size_t i, old;
    if (!r) return GENERATION_REGISTRY_INVALID;
    i = find_generation(r, id);
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (!equal(r->active, expected_active)) return GENERATION_REGISTRY_STALE;
    if (r->generations[i].state != GENERATION_REGISTRY_VALIDATED) return GENERATION_REGISTRY_STATE;
    old = find_generation(r, r->active);
    if (!empty(r->active) && (old == r->limits.max_generations ||
        r->generations[old].state != GENERATION_REGISTRY_ACTIVE)) return GENERATION_REGISTRY_STATE;
    if (!approved(r, GENERATION_REGISTRY_GATE_PUBLISH, id)) return GENERATION_REGISTRY_DENIED;
    /* Serialized, allocation-free and callback-free commit. No fallible work
     * after the first write. Retirement does not release storage or pins. */
    if (old != r->limits.max_generations)
        r->generations[old].state = GENERATION_REGISTRY_RETIRED_RETAINED;
    r->generations[i].state = GENERATION_REGISTRY_ACTIVE;
    r->active = id;
    return GENERATION_REGISTRY_OK;
}
static void release_generation(generation_registry *r, size_t i)
{
    owned_copy_generation *value = r->generations[i].value;
    r->generations[i] = (generation_row){0};
    owned_copy_generation_dispose(&value);
}
generation_registry_status generation_registry_discard(generation_registry *r, generation_registry_id id)
{
    size_t i;
    if (!r) return GENERATION_REGISTRY_INVALID;
    i = find_generation(r, id);
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (r->generations[i].state != GENERATION_REGISTRY_CANDIDATE &&
        r->generations[i].state != GENERATION_REGISTRY_VALIDATED) return GENERATION_REGISTRY_STATE;
    if (count_pins(r, id)) return GENERATION_REGISTRY_BUSY;
    release_generation(r, i);
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_retire(generation_registry *r, generation_registry_id id)
{
    size_t i;
    if (!r) return GENERATION_REGISTRY_INVALID;
    i = find_generation(r, id);
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (!equal(id, r->active) || r->generations[i].state != GENERATION_REGISTRY_ACTIVE)
        return GENERATION_REGISTRY_STATE;
    if (!approved(r, GENERATION_REGISTRY_GATE_RETIRE, id)) return GENERATION_REGISTRY_DENIED;
    r->generations[i].state = GENERATION_REGISTRY_RETIRED_RETAINED;
    r->active = (generation_registry_id){0};
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_reclaim(generation_registry *r, generation_registry_id id)
{
    size_t i;
    if (!r) return GENERATION_REGISTRY_INVALID;
    i = find_generation(r, id);
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (r->generations[i].state != GENERATION_REGISTRY_RETIRED_RETAINED) return GENERATION_REGISTRY_STATE;
    if (count_pins(r, id)) return GENERATION_REGISTRY_BUSY;
    if (!approved(r, GENERATION_REGISTRY_GATE_RECLAIM, id)) return GENERATION_REGISTRY_DENIED;
    release_generation(r, i);
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_active(const generation_registry *r, generation_registry_id *out)
{
    if (!r || !out) return GENERATION_REGISTRY_INVALID;
    *out = r->active;
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_inspect(const generation_registry *r, generation_registry_id id, generation_registry_state *state,
    size_t *pins)
{
    size_t i;
    if (!r || !state || !pins) return GENERATION_REGISTRY_INVALID;
    *state = GENERATION_REGISTRY_ABSENT;
    *pins = 0;
    i = find_generation(r, id);
    if (i == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    *state = r->generations[i].state;
    *pins = count_pins(r, id);
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_pin_active(generation_registry *r, generation_registry_id id, generation_registry_pin *out)
{
    size_t i, g;
    if (!r || !out || !empty(out->id) || !empty(out->generation))
        return GENERATION_REGISTRY_INVALID;
    g = find_generation(r, id);
    if (g == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (!equal(id, r->active) || r->generations[g].state != GENERATION_REGISTRY_ACTIVE)
        return GENERATION_REGISTRY_STATE;
    for (i = 0; i < r->limits.max_pins; ++i)
        if (empty(r->pins[i].id)) break;
    if (i == r->limits.max_pins) return GENERATION_REGISTRY_LIMIT;
    if (!issue_possible(r)) return GENERATION_REGISTRY_OVERFLOW;
    r->pins[i] = (generation_registry_pin){issue(r), id};
    *out = r->pins[i];
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_unpin(generation_registry *r, generation_registry_pin *pin)
{
    size_t i;
    if (!r || !pin) return GENERATION_REGISTRY_INVALID;
    i = find_pin(r, *pin);
    if (i == r->limits.max_pins) return GENERATION_REGISTRY_STALE;
    r->pins[i] = (generation_registry_pin){0};
    *pin = (generation_registry_pin){0};
    return GENERATION_REGISTRY_OK;
}
generation_registry_status generation_registry_read(const generation_registry *r, generation_registry_pin pin, size_t index,
    owned_copy_entry *out)
{
    size_t g;
    if (!out) return GENERATION_REGISTRY_INVALID;
    *out = (owned_copy_entry){0};
    if (!r) return GENERATION_REGISTRY_INVALID;
    if (find_pin(r, pin) == r->limits.max_pins) return GENERATION_REGISTRY_STALE;
    g = find_generation(r, pin.generation);
    if (g == r->limits.max_generations) return GENERATION_REGISTRY_STALE;
    if (r->generations[g].state != GENERATION_REGISTRY_ACTIVE &&
        r->generations[g].state != GENERATION_REGISTRY_RETIRED_RETAINED) return GENERATION_REGISTRY_STATE;
    return map_copy(owned_copy_generation_at(r->generations[g].value, index, out));
}
