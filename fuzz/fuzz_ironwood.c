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

static jnet_node_id make_id(uint8_t tag)
{
    jnet_node_id id;

    memset(&id, 0, sizeof(id));
    id.bytes[0] = tag;
    if (tag == 0) {
        id.bytes[0] = 1;
    }
    return id;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    jnet_route_config cfg;
    jnet_route_host host;
    jnet_route *route = NULL;
    jnet_node_id self = make_id(0x51);
    size_t pos = 0;

    cfg = jnet_route_config_default(self);
    memset(&host, 0, sizeof(host));
    host.alloc = jnet_allocator_default();
    host.send = no_send;
    host.deliver = no_deliver;
    host.lookup_result = no_lookup;
    if (jnet_route_create(jnet_route_algo_ironwood(), &cfg, &host, &route) !=
        JNET_OK) {
        return 0;
    }
    while (pos < size) {
        jnet_route_event ev;
        size_t chunk = size - pos;
        uint8_t kind;

        if (chunk > 64) {
            chunk = 64;
        }
        memset(&ev, 0, sizeof(ev));
        kind = data[pos] % 6;
        ev.now_ms = (jnet_time_ms)pos * 10u;
        ev.link = (jnet_link_id)(1u + (data[pos] % 4u));
        ev.peer = make_id((uint8_t)(data[pos] % 4u + 2u));
        ev.dst = make_id((uint8_t)(data[pos + (chunk > 1 ? 1 : 0)] % 4u + 2u));
        switch (kind) {
        case 0:
            ev.kind = JNET_ROUTE_EV_LINK_UP;
            break;
        case 1:
            ev.kind = JNET_ROUTE_EV_LINK_DOWN;
            break;
        case 2:
        case 3:
            ev.kind = JNET_ROUTE_EV_RECV;
            ev.data = data + pos;
            ev.len = chunk;
            break;
        case 4:
            ev.kind = JNET_ROUTE_EV_SEND;
            ev.data = data + pos;
            ev.len = chunk;
            break;
        default:
            ev.kind = JNET_ROUTE_EV_LOOKUP;
            ev.request_id = pos + 1;
            break;
        }
        (void)jnet_route_dispatch(route, &ev);
        pos += chunk;
    }
    jnet_route_destroy(route);
    return 0;
}
