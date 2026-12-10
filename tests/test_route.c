#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIM_MAX_NODES 8
#define SIM_MAX_LINKS 16
#define SIM_MAX_QUEUE 64
#define SIM_FRAME_MAX 4096
#define SIM_DELIVERED_MAX 512

typedef struct sim sim;

typedef struct sim_node_ctx {
    sim *s;
    int index;
} sim_node_ctx;

typedef struct sim_node {
    jnet_route *route;
    jnet_node_id id;
    sim_node_ctx ctx;

    jnet_link_id parent_link;
    int has_parent;

    jnet_status lookup_status;
    uint64_t lookup_request;
    jnet_node_id lookup_dst;
    jnet_node_id lookup_path[64];
    size_t lookup_path_len;

    int delivered;
    jnet_node_id delivered_src;
    uint8_t delivered_data[SIM_DELIVERED_MAX];
    size_t delivered_len;
} sim_node;

typedef struct sim_link {
    jnet_link_id id;
    int a;
    int b;
    int up;
    jnet_time_ms latency_ms;
} sim_link;

typedef struct sim_pkt {
    jnet_time_ms at;
    uint64_t seq;
    int to;
    jnet_link_id link;
    size_t len;
    uint8_t data[SIM_FRAME_MAX];
} sim_pkt;

struct sim {
    jnet_time_ms now;
    sim_node nodes[SIM_MAX_NODES];
    int node_count;
    sim_link links[SIM_MAX_LINKS];
    int link_count;
    sim_pkt queue[SIM_MAX_QUEUE];
    size_t queue_len;
    uint64_t seq;
};

static void sim_fail(const char *what)
{
    fprintf(stderr, "simulation failure: %s\n", what);
    abort();
}

static sim_link *sim_link_by_id(sim *s, jnet_link_id id)
{
    int i;
    for (i = 0; i < s->link_count; ++i) {
        if (s->links[i].id == id) {
            return &s->links[i];
        }
    }
    return NULL;
}

static void sim_enqueue(sim *s, int to, jnet_link_id link,
                        const uint8_t *data, size_t len)
{
    sim_link *l = sim_link_by_id(s, link);
    sim_pkt *p;

    if (l == NULL || !l->up) {
        return;
    }
    if (len > SIM_FRAME_MAX) {
        sim_fail("frame too large");
    }
    if (s->queue_len >= SIM_MAX_QUEUE) {
        sim_fail("queue full");
    }
    p = &s->queue[s->queue_len++];
    p->at = s->now + (l->latency_ms == 0 ? 1 : l->latency_ms);
    p->seq = s->seq++;
    p->to = to;
    p->link = link;
    p->len = len;
    if (len != 0) {
        memcpy(p->data, data, len);
    }
}

static jnet_status sim_send_cb(void *ctx, jnet_link_id link,
                               const uint8_t *data, size_t len)
{
    sim_node_ctx *nc = (sim_node_ctx *)ctx;
    sim *s = nc->s;
    sim_link *l = sim_link_by_id(s, link);
    int peer;

    if (l == NULL || !l->up) {
        return JNET_OK;
    }
    peer = (l->a == nc->index) ? l->b : l->a;
    sim_enqueue(s, peer, link, data, len);
    return JNET_OK;
}

static void sim_deliver_cb(void *ctx, const jnet_node_id *src,
                           const jnet_node_id *dst,
                           const uint8_t *data, size_t len)
{
    sim_node_ctx *nc = (sim_node_ctx *)ctx;
    sim_node *n = &nc->s->nodes[nc->index];

    (void)dst;
    n->delivered = 1;
    n->delivered_src = *src;
    n->delivered_len = len > SIM_DELIVERED_MAX ? SIM_DELIVERED_MAX : len;
    if (n->delivered_len != 0) {
        memcpy(n->delivered_data, data, n->delivered_len);
    }
}

static void sim_lookup_cb(void *ctx, const jnet_node_id *dst,
                          uint64_t request_id, jnet_status status,
                          const jnet_node_id *path, size_t path_len)
{
    sim_node_ctx *nc = (sim_node_ctx *)ctx;
    sim_node *n = &nc->s->nodes[nc->index];

    n->lookup_status = status;
    n->lookup_request = request_id;
    n->lookup_dst = *dst;
    n->lookup_path_len = path_len > 64 ? 64 : path_len;
    if (status == JNET_OK && path != NULL && n->lookup_path_len != 0) {
        memcpy(n->lookup_path, path, n->lookup_path_len * sizeof(jnet_node_id));
    }
}

static void sim_parent_cb(void *ctx, jnet_link_id link,
                          const jnet_node_id *parent)
{
    sim_node_ctx *nc = (sim_node_ctx *)ctx;
    sim_node *n = &nc->s->nodes[nc->index];

    n->parent_link = link;
    n->has_parent = parent != NULL;
}

static void sim_log_cb(void *ctx, int level, const char *message)
{
    (void)ctx;
    (void)level;
    (void)message;
}

static void sim_init(sim *s)
{
    memset(s, 0, sizeof(*s));
    s->now = 0;
}

static int sim_add_node(sim *s, uint8_t tag)
{
    sim_node *n;
    sim_node_ctx *nc;
    jnet_route_config config;
    jnet_route_host host;
    jnet_status status;
    int index;

    if (s->node_count >= SIM_MAX_NODES) {
        sim_fail("too many nodes");
    }
    index = s->node_count++;
    n = &s->nodes[index];
    memset(n, 0, sizeof(*n));
    nc = &n->ctx;
    nc->s = s;
    nc->index = index;

    memset(&n->id, 0, sizeof(n->id));
    n->id.bytes[0] = tag;
    n->id.bytes[JNET_NODE_ID_SIZE - 1] = tag;

    config = jnet_route_config_default(n->id);
    config.announce_interval_ms = 100;
    config.parent_timeout_ms = 500;
    config.lookup_timeout_ms = 1000;
    config.cache_ttl_ms = 5000;
    config.pending_ttl_ms = 2000;
    config.max_links = SIM_MAX_LINKS;
    config.lookup_ttl = 16;
    config.max_hops = 16;

    memset(&host, 0, sizeof(host));
    host.ctx = nc;
    host.alloc = jnet_allocator_default();
    host.send = sim_send_cb;
    host.deliver = sim_deliver_cb;
    host.lookup_result = sim_lookup_cb;
    host.parent_changed = sim_parent_cb;
    host.log = sim_log_cb;

    status = jnet_route_create(jnet_route_algo_tree(), &config, &host, &n->route);
    if (status != JNET_OK) {
        sim_fail(jnet_status_str(status));
    }
    return index;
}

static jnet_link_id sim_link_up(sim *s, int a, int b, jnet_time_ms latency)
{
    sim_link *l;
    jnet_route_event event;

    if (s->link_count >= SIM_MAX_LINKS) {
        sim_fail("too many links");
    }
    l = &s->links[s->link_count];
    memset(l, 0, sizeof(*l));
    l->id = (jnet_link_id)(s->link_count + 1);
    l->a = a;
    l->b = b;
    l->up = 1;
    l->latency_ms = latency;
    ++s->link_count;

    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_LINK_UP;
    event.now_ms = s->now;
    event.link = l->id;
    event.metrics.latency_ms = latency;
    event.peer = s->nodes[b].id;
    (void)jnet_route_dispatch(s->nodes[a].route, &event);
    event.peer = s->nodes[a].id;
    (void)jnet_route_dispatch(s->nodes[b].route, &event);
    return l->id;
}

static void sim_link_down(sim *s, jnet_link_id id)
{
    sim_link *l = sim_link_by_id(s, id);
    jnet_route_event event;

    if (l == NULL) {
        sim_fail("unknown link");
    }
    l->up = 0;
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_LINK_DOWN;
    event.now_ms = s->now;
    event.link = id;
    (void)jnet_route_dispatch(s->nodes[l->a].route, &event);
    (void)jnet_route_dispatch(s->nodes[l->b].route, &event);
}

static int sim_pick_packet(sim *s)
{
    int best = -1;
    size_t i;

    for (i = 0; i < s->queue_len; ++i) {
        if (s->queue[i].at > s->now) {
            continue;
        }
        if (best < 0 ||
            s->queue[i].at < s->queue[best].at ||
            (s->queue[i].at == s->queue[best].at &&
             s->queue[i].seq < s->queue[best].seq)) {
            best = (int)i;
        }
    }
    return best;
}

static void sim_run(sim *s, jnet_time_ms until)
{
    while (s->now <= until) {
        for (;;) {
            int index = sim_pick_packet(s);
            sim_pkt packet;
            jnet_route_event event;

            if (index < 0) {
                break;
            }
            packet = s->queue[index];
            s->queue[index] = s->queue[--s->queue_len];

            memset(&event, 0, sizeof(event));
            event.kind = JNET_ROUTE_EV_RECV;
            event.now_ms = s->now;
            event.link = packet.link;
            event.data = packet.data;
            event.len = packet.len;
            (void)jnet_route_dispatch(s->nodes[packet.to].route, &event);
        }

        {
            int i;
            jnet_route_event event;
            memset(&event, 0, sizeof(event));
            event.kind = JNET_ROUTE_EV_TICK;
            event.now_ms = s->now;
            for (i = 0; i < s->node_count; ++i) {
                (void)jnet_route_dispatch(s->nodes[i].route, &event);
            }
        }
        s->now += 10;
    }
}

static jnet_status sim_lookup(sim *s, int from, const jnet_node_id *dst,
                              uint64_t request_id)
{
    jnet_route_event event;
    jnet_status status;

    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_LOOKUP;
    event.now_ms = s->now;
    event.dst = *dst;
    event.request_id = request_id;
    s->nodes[from].lookup_status = JNET_ERR_AGAIN;
    s->nodes[from].lookup_path_len = 0;
    status = jnet_route_dispatch(s->nodes[from].route, &event);
    if (status != JNET_OK) {
        return status;
    }
    sim_run(s, s->now + 1500);
    return s->nodes[from].lookup_status;
}

static jnet_status sim_send(sim *s, int from, const jnet_node_id *dst,
                            const void *data, size_t len)
{
    jnet_route_event event;
    jnet_status status;

    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_SEND;
    event.now_ms = s->now;
    event.dst = *dst;
    event.data = (const uint8_t *)data;
    event.len = len;
    status = jnet_route_dispatch(s->nodes[from].route, &event);
    if (status != JNET_OK) {
        return status;
    }
    sim_run(s, s->now + 1500);
    return JNET_OK;
}

static void sim_fini(sim *s)
{
    int i;
    for (i = 0; i < s->node_count; ++i) {
        jnet_route_destroy(s->nodes[i].route);
    }
}

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int test_line_and_lookup(void)
{
    sim s;
    int n0;
    int n1;
    int n2;
    int n3;
    jnet_status status;
    const char msg[] = "hello";

    sim_init(&s);
    n0 = sim_add_node(&s, 0x01);
    n1 = sim_add_node(&s, 0x02);
    n2 = sim_add_node(&s, 0x03);
    n3 = sim_add_node(&s, 0x04);
    (void)sim_link_up(&s, n0, n1, 5);
    (void)sim_link_up(&s, n1, n2, 5);
    (void)sim_link_up(&s, n2, n3, 5);
    sim_run(&s, 2000);

    status = sim_lookup(&s, n3, &s.nodes[n0].id, 1001);
    CHECK(status == JNET_OK);
    CHECK(s.nodes[n3].lookup_status == JNET_OK);
    CHECK(s.nodes[n3].lookup_path_len >= 2);
    CHECK(jnet_node_id_equal(&s.nodes[n3].lookup_path[0], &s.nodes[n3].id));
    CHECK(jnet_node_id_equal(&s.nodes[n3].lookup_path[s.nodes[n3].lookup_path_len - 1],
                             &s.nodes[n0].id));

    status = sim_send(&s, n3, &s.nodes[n0].id, msg, sizeof(msg) - 1);
    CHECK(status == JNET_OK);
    CHECK(s.nodes[n0].delivered);
    CHECK(s.nodes[n0].delivered_len == sizeof(msg) - 1);
    CHECK(memcmp(s.nodes[n0].delivered_data, msg, sizeof(msg) - 1) == 0);

    s.nodes[n3].delivered = 0;
    status = sim_send(&s, n0, &s.nodes[n3].id, msg, sizeof(msg) - 1);
    CHECK(status == JNET_OK);
    CHECK(s.nodes[n3].delivered);

    sim_fini(&s);
    return 0;
}

static int test_partition_and_heal(void)
{
    sim s;
    int n0;
    int n1;
    int n2;
    int n3;
    jnet_link_id middle;
    jnet_status status;
    const char msg[] = "partition";

    sim_init(&s);
    n0 = sim_add_node(&s, 0x11);
    n1 = sim_add_node(&s, 0x12);
    n2 = sim_add_node(&s, 0x13);
    n3 = sim_add_node(&s, 0x14);
    (void)sim_link_up(&s, n0, n1, 5);
    middle = sim_link_up(&s, n1, n2, 5);
    (void)sim_link_up(&s, n2, n3, 5);
    sim_run(&s, 2000);

    status = sim_lookup(&s, n3, &s.nodes[n0].id, 2001);
    CHECK(status == JNET_OK);

    sim_link_down(&s, middle);
    sim_run(&s, s.now + 1000);
    status = sim_lookup(&s, n3, &s.nodes[n0].id, 2002);
    CHECK(status == JNET_ERR_TIMEOUT);

    (void)sim_link_up(&s, n1, n2, 5);
    sim_run(&s, s.now + 2000);
    status = sim_lookup(&s, n3, &s.nodes[n0].id, 2003);
    CHECK(status == JNET_OK);

    s.nodes[n0].delivered = 0;
    status = sim_send(&s, n3, &s.nodes[n0].id, msg, sizeof(msg) - 1);
    CHECK(status == JNET_OK);
    CHECK(s.nodes[n0].delivered);
    CHECK(memcmp(s.nodes[n0].delivered_data, msg, sizeof(msg) - 1) == 0);

    sim_fini(&s);
    return 0;
}

static int test_star(void)
{
    sim s;
    int n0;
    int n1;
    int n2;
    int n3;
    jnet_status status;
    const char msg[] = "star";

    sim_init(&s);
    n0 = sim_add_node(&s, 0x21);
    n1 = sim_add_node(&s, 0x22);
    n2 = sim_add_node(&s, 0x23);
    n3 = sim_add_node(&s, 0x24);
    (void)sim_link_up(&s, n0, n1, 5);
    (void)sim_link_up(&s, n0, n2, 5);
    (void)sim_link_up(&s, n0, n3, 5);
    sim_run(&s, 2000);

    status = sim_lookup(&s, n1, &s.nodes[n2].id, 3001);
    CHECK(status == JNET_OK);
    CHECK(s.nodes[n1].lookup_path_len == 3);
    CHECK(jnet_node_id_equal(&s.nodes[n1].lookup_path[1], &s.nodes[n0].id));

    s.nodes[n2].delivered = 0;
    status = sim_send(&s, n1, &s.nodes[n2].id, msg, sizeof(msg) - 1);
    CHECK(status == JNET_OK);
    CHECK(s.nodes[n2].delivered);
    CHECK(memcmp(s.nodes[n2].delivered_data, msg, sizeof(msg) - 1) == 0);

    sim_fini(&s);
    return 0;
}

int main(void)
{
    int failures = 0;

    failures += test_line_and_lookup();
    failures += test_partition_and_heal();
    failures += test_star();

    if (failures == 0) {
        printf("route tests passed\n");
        return 0;
    }
    fprintf(stderr, "%d route test(s) failed\n", failures);
    return 1;
}
