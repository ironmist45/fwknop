#include "resource-release-model.h"
#include <errno.h>

static bool equal(generation_registry_id a, generation_registry_id b)
{
    return a.incarnation == b.incarnation && a.serial == b.serial;
}
static bool valid(generation_registry_id id)
{
    return id.incarnation != 0 && id.serial != 0;
}
bool resource_release_reclaim_gate(void *ctx, generation_registry_gate_kind kind, generation_registry_id target,
    generation_registry_id active)
{
    const resource_release_authority *a = ctx;
    if (!a || kind != GENERATION_REGISTRY_GATE_RECLAIM || !valid(target)) return false;
    if ((active.incarnation || active.serial) &&
        (!valid(active) || active.incarnation != target.incarnation)) return false;
    if (!a->expected.available || !a->proof.present || !a->proof.qualified ||
        !a->proof.redacted_context_complete) return false;
    if (!a->expected.epoch || !a->expected.revision) return false;
    if (!equal(a->expected.generation, target) ||
        !equal(a->expected.active, active)) return false;
    if (!equal(a->proof.generation, target) ||
        !equal(a->proof.active, active)) return false;
    if (a->proof.epoch != a->expected.epoch ||
        a->proof.revision != a->expected.revision) return false;
    return true;
}
resource_release_close_result resource_release_fd(int *slot, resource_release_close_fn adapter, void *ctx)
{
    resource_release_close_result r = {RESOURCE_RELEASE_INVALID, false, -1, 0, 0};
    int saved, error;
    if (!slot || *slot < -1 || !adapter) return r;
    if (*slot == -1) { r.status = RESOURCE_RELEASE_EMPTY; return r; }
    r.fd = *slot;
    *slot = -1;
    r.attempted = true;
    saved = errno;
    errno = 0;
    r.raw_result = adapter(ctx, r.fd);
    error = errno;
    errno = saved;
    if (r.raw_result == 0) r.status = RESOURCE_RELEASE_CLOSED;
    else {
        r.error_number = error;
        r.status = r.raw_result == -1 && error > 0 ?
            RESOURCE_RELEASE_CLOSE_ERROR : RESOURCE_RELEASE_ADAPTER_ERROR;
    }
    return r;
}
