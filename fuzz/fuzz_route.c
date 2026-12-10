#include <jnet/jnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static jnet_status no_send(void *ctx, jnet_link_id link,
                           const uint8_t *data, size_t len)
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static jnet_route *route;
    size_t pos = 0;
    jnet_time_ms now = 0;

    if (route == NULL) {
        jnet_node_id self;
        jnet_route_config cfg;
        jnet_route_host host;
        memset(&self, 0, sizeof(self));
        self.bytes[0] = 1;
        cfg = jnet_route_config_default(self);
        cfg.announce_interval_ms = 100;
        cfg.parent_timeout_ms = 500;
        cfg.lookup_timeout_ms = 100;
        memset(&host, 0, sizeof(host));
        host.alloc = jnet_allocator_default();
        host.send = no_send;
        host.deliver = no_deliver;
        host.lookup_result = no_lookup;
        host.parent_changed = no_parent;
        if (jnet_route_create(jnet_route_algo_tree(), &cfg, &host, &route) != JNET_OK) {
            return 0;
        }
    }
    while (pos < size) {
        jnet_route_event ev;
        size_t chunk = size - pos;
        if (chunk > 64) {
            chunk = 64;
        }
        memset(&ev, 0, sizeof(ev));
        ev.kind = (jnet_route_event_kind)(data[pos] % 7);
        ev.now_ms = now;
        now += 10;
        ev.link = (jnet_link_id)(1 + (data[pos] % 4));
        memset(ev.peer.bytes, 0, sizeof(ev.peer.bytes));
        memset(ev.dst.bytes, 0, sizeof(ev.dst.bytes));
        if (chunk > 1) {
            memcpy(ev.peer.bytes, data + pos, chunk < 32 ? chunk : 32);
            memcpy(ev.dst.bytes, data + pos, chunk < 32 ? chunk : 32);
        }
        ev.data = data + pos;
        ev.len = chunk;
        ev.request_id = data[pos];
        (void)jnet_route_dispatch(route, &ev);
        pos += chunk;
    }
    return 0;
}
