#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

static uint32_t lcg(uint32_t *s)
{
    *s = *s * 1664525u + 1013904223u;
    return *s;
}

static jnet_status no_send(void *ctx, jnet_link_id link, const uint8_t *data,
                           size_t len)
{
    (void)ctx; (void)link; (void)data; (void)len;
    return JNET_OK;
}

static void no_deliver(void *ctx, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data, size_t len)
{
    (void)ctx; (void)src; (void)dst; (void)data; (void)len;
}

static void no_lookup(void *ctx, const jnet_node_id *dst, uint64_t req,
                      jnet_status status, const jnet_node_id *path, size_t n)
{
    (void)ctx; (void)dst; (void)req; (void)status; (void)path; (void)n;
}

static void no_parent(void *ctx, jnet_link_id link, const jnet_node_id *p)
{
    (void)ctx; (void)link; (void)p;
}

static int run_algo(const jnet_route_algo_ops *algo, uint32_t seed)
{
    jnet_route_config cfg;
    jnet_route_host host;
    jnet_route *route = NULL;
    jnet_node_id self;
    uint32_t state = seed;
    uint8_t data[512];
    int i;

    memset(&self, 0, sizeof(self));
    self.bytes[0] = 1;
    cfg = jnet_route_config_default(self);
    cfg.announce_interval_ms = 100;
    cfg.parent_timeout_ms = 500;
    cfg.lookup_timeout_ms = 100;
    cfg.cache_ttl_ms = 1000;
    cfg.pending_ttl_ms = 500;
    memset(&host, 0, sizeof(host));
    host.alloc = jnet_allocator_default();
    host.send = no_send;
    host.deliver = no_deliver;
    host.lookup_result = no_lookup;
    host.parent_changed = no_parent;
    if (jnet_route_create(algo, &cfg, &host, &route) != JNET_OK) {
        return 1;
    }

    for (i = 0; i < 5000; ++i) {
        jnet_route_event ev;
        uint32_t r = lcg(&state);
        size_t len = r % sizeof(data);
        size_t j;

        memset(&ev, 0, sizeof(ev));
        ev.kind = (jnet_route_event_kind)(r % 7);
        ev.now_ms = (jnet_time_ms)i * 10;
        ev.link = (jnet_link_id)(1 + (r % 4));
        for (j = 0; j < JNET_NODE_ID_SIZE; ++j) {
            ev.peer.bytes[j] = (uint8_t)lcg(&state);
            ev.dst.bytes[j] = (uint8_t)lcg(&state);
        }
        ev.metrics.latency_ms = r % 50;
        for (j = 0; j < len; ++j) {
            data[j] = (uint8_t)lcg(&state);
        }
        ev.data = data;
        ev.len = len;
        ev.request_id = r;
        (void)jnet_route_dispatch(route, &ev);
    }

    jnet_route_destroy(route);
    return 0;
}

int main(void)
{
    if (run_algo(jnet_route_algo_tree(), 0xC0FFEEu) != 0) {
        return 1;
    }
    if (run_algo(jnet_route_algo_ironwood(), 0x1AEDBEEFu) != 0) {
        return 1;
    }
    printf("fuzz route tests passed\n");
    return 0;
}
