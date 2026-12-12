#include "jnet/route.h"

#include <string.h>

struct jnet_route {
    const jnet_route_algo_ops *ops;
    void *state;
    jnet_allocator alloc;
};

jnet_route_config jnet_route_config_default(jnet_node_id self)
{
    jnet_route_config c;

    memset(&c, 0, sizeof(c));
    c.self = self;
    c.announce_interval_ms = 1000;
    c.parent_timeout_ms = 3500;
    c.parent_hold_ms = 5000;
    c.lookup_timeout_ms = 3000;
    c.cache_ttl_ms = 30000;
    c.pending_ttl_ms = 5000;
    c.max_links = 64;
    c.max_depth = 32;
    c.max_payload = 2048;
    c.lookup_ttl = 16;
    c.max_hops = 32;
    c.root_seq_bump = 0;
    c.use_locator = 0;
    c.use_bloom_data = 0;
    c.use_coords = 1;
    c.locator_ops = NULL;
    c.latency_hysteresis_ms = 10;
    return c;
}

jnet_status jnet_route_create(const jnet_route_algo_ops *ops,
                              const jnet_route_config *config,
                              const jnet_route_host *host,
                              jnet_route **out)
{
    jnet_allocator alloc;
    jnet_route *route;
    jnet_status status;

    if (ops == NULL || config == NULL || host == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (ops->abi_version != JNET_ROUTE_ABI_VERSION ||
        ops->state_size == 0 ||
        ops->init == NULL || ops->event == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }

    alloc = host->alloc;
    if (alloc.alloc == NULL || alloc.free == NULL) {
        alloc = jnet_allocator_default();
    }

    route = (jnet_route *)alloc.alloc(alloc.ctx, sizeof(*route));
    if (route == NULL) {
        return JNET_ERR_NOMEM;
    }
    memset(route, 0, sizeof(*route));
    route->ops = ops;
    route->alloc = alloc;

    route->state = alloc.alloc(alloc.ctx, ops->state_size);
    if (route->state == NULL) {
        alloc.free(alloc.ctx, route);
        return JNET_ERR_NOMEM;
    }
    memset(route->state, 0, ops->state_size);

    status = ops->init(route->state, config, host);
    if (status != JNET_OK) {
        alloc.free(alloc.ctx, route->state);
        alloc.free(alloc.ctx, route);
        return status;
    }

    *out = route;
    return JNET_OK;
}

void jnet_route_destroy(jnet_route *route)
{
    if (route == NULL) {
        return;
    }
    if (route->ops != NULL && route->ops->fini != NULL) {
        route->ops->fini(route->state);
    }
    route->alloc.free(route->alloc.ctx, route->state);
    route->alloc.free(route->alloc.ctx, route);
}

jnet_status jnet_route_dispatch(jnet_route *route, const jnet_route_event *event)
{
    if (route == NULL || route->ops == NULL || route->ops->event == NULL || event == NULL) {
        return JNET_ERR_INVALID;
    }
    return route->ops->event(route->state, event);
}

const char *jnet_route_name(const jnet_route *route)
{
    if (route == NULL || route->ops == NULL || route->ops->name == NULL) {
        return "unknown";
    }
    return route->ops->name;
}

size_t jnet_route_map_snapshot(const jnet_route *route, jnet_map_entry *out,
                               size_t max)
{
    if (route == NULL || route->ops == NULL ||
        route->ops->map_snapshot == NULL) {
        return 0;
    }
    return route->ops->map_snapshot(route->state, out, max);
}

size_t jnet_route_snapshot(const jnet_route *route, jnet_route_entry *out,
                           size_t max)
{
    if (route == NULL || route->ops == NULL ||
        route->ops->route_snapshot == NULL) {
        return 0;
    }
    return route->ops->route_snapshot(route->state, out, max);
}

int jnet_route_has_route(const jnet_route *route, const jnet_node_id *dst)
{
    if (route == NULL || dst == NULL || route->ops == NULL ||
        route->ops->has_route == NULL) {
        return 0;
    }
    return route->ops->has_route(route->state, dst);
}
