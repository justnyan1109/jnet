#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define NODES 4
#define LINKS 3
#define QUEUE 128

typedef struct loc_node {
    jnet_locator *loc;
    jnet_node_id id;
    int index;
    jnet_status status;
    uint64_t request;
    jnet_node_id dst;
    jnet_node_id path[64];
    size_t path_len;
} loc_node;

typedef struct loc_link {
    jnet_link_id id;
    int a;
    int b;
    int up;
} loc_link;

typedef struct packet {
    jnet_time_ms at;
    int to;
    jnet_link_id link;
    size_t len;
    uint8_t data[4096];
} packet;

typedef struct loc_sim {
    jnet_time_ms now;
    loc_node nodes[NODES];
    loc_link links[LINKS];
    packet queue[QUEUE];
    size_t queue_len;
} loc_sim;

static loc_sim *g_sim;

static void send_cb(void *ctx, jnet_link_id link, const uint8_t *data, size_t len)
{
    loc_node *n = (loc_node *)ctx;
    loc_link *l = NULL;
    packet *p;
    int i;
    for (i = 0; i < LINKS; ++i) {
        if (g_sim->links[i].id == link) {
            l = &g_sim->links[i];
            break;
        }
    }
    if (l == NULL || !l->up || len > sizeof(p->data) || g_sim->queue_len >= QUEUE) {
        return;
    }
    p = &g_sim->queue[g_sim->queue_len++];
    p->at = g_sim->now + 5;
    p->to = (l->a == n->index) ? l->b : l->a;
    p->link = link;
    p->len = len;
    memcpy(p->data, data, len);
}

static void result_cb(void *ctx, const jnet_node_id *dst, uint64_t request_id,
                      jnet_status status, const jnet_node_id *path, size_t path_len)
{
    loc_node *n = (loc_node *)ctx;
    n->status = status;
    n->request = request_id;
    n->dst = *dst;
    n->path_len = path_len > 64 ? 64 : path_len;
    if (status == JNET_OK && path != NULL) {
        memcpy(n->path, path, n->path_len * sizeof(jnet_node_id));
    }
}

static int add_node(loc_sim *s, uint8_t tag)
{
    int i = s->nodes[0].loc == NULL ? 0 : 0;
    for (i = 0; i < NODES; ++i) {
        if (s->nodes[i].loc == NULL) {
            break;
        }
    }
    if (i == NODES) {
        return -1;
    }
    s->nodes[i].index = i;
    memset(&s->nodes[i].id, 0, sizeof(s->nodes[i].id));
    s->nodes[i].id.bytes[0] = tag;
    {
        jnet_locator_config cfg = jnet_locator_config_default(s->nodes[i].id);
        jnet_locator_host host;
        memset(&host, 0, sizeof(host));
        host.ctx = &s->nodes[i];
        host.alloc = jnet_allocator_default();
        host.send = send_cb;
        host.result = result_cb;
        if (jnet_locator_create(jnet_locator_flood(), &cfg, &host,
                                &s->nodes[i].loc) != JNET_OK) {
            return -1;
        }
    }
    return i;
}

static void link_up(loc_sim *s, int a, int b)
{
    loc_link *l = &s->links[0];
    int i;
    for (i = 0; i < LINKS; ++i) {
        if (s->links[i].id == 0) {
            l = &s->links[i];
            break;
        }
    }
    l->id = (jnet_link_id)(i + 1);
    l->a = a;
    l->b = b;
    l->up = 1;
    {
        jnet_route_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = JNET_ROUTE_EV_LINK_UP;
        ev.now_ms = s->now;
        ev.link = l->id;
        ev.peer = s->nodes[b].id;
        (void)jnet_locator_event(s->nodes[a].loc, &ev);
        ev.peer = s->nodes[a].id;
        (void)jnet_locator_event(s->nodes[b].loc, &ev);
    }
}

static void run(loc_sim *s, jnet_time_ms until)
{
    while (s->now <= until) {
        size_t i;
        for (;;) {
            size_t best = QUEUE;
            packet p;
            jnet_route_event ev;
            for (i = 0; i < s->queue_len; ++i) {
                if (s->queue[i].at <= s->now &&
                    (best == QUEUE || s->queue[i].at < s->queue[best].at)) {
                    best = i;
                }
            }
            if (best == QUEUE) {
                break;
            }
            p = s->queue[best];
            s->queue[best] = s->queue[--s->queue_len];
            memset(&ev, 0, sizeof(ev));
            ev.kind = JNET_ROUTE_EV_RECV;
            ev.now_ms = s->now;
            ev.link = p.link;
            ev.data = p.data;
            ev.len = p.len;
            (void)jnet_locator_event(s->nodes[p.to].loc, &ev);
        }
        for (i = 0; i < NODES; ++i) {
            jnet_route_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.kind = JNET_ROUTE_EV_TICK;
            ev.now_ms = s->now;
            (void)jnet_locator_event(s->nodes[i].loc, &ev);
        }
        s->now += 10;
    }
}

int main(void)
{
    loc_sim sim;
    jnet_route_event ev;
    jnet_node_id unknown;
    int i;

    memset(&sim, 0, sizeof(sim));
    g_sim = &sim;
    CHECK(jnet_locator_by_name("flood") == jnet_locator_flood());
    CHECK(jnet_locator_by_name("nope") == NULL);
    for (i = 0; i < NODES; ++i) {
        CHECK(add_node(&sim, (uint8_t)(i + 1)) == i);
    }
    link_up(&sim, 0, 1);
    link_up(&sim, 1, 2);
    link_up(&sim, 2, 3);

    memset(&ev, 0, sizeof(ev));
    ev.kind = JNET_ROUTE_EV_LOOKUP;
    ev.now_ms = sim.now;
    ev.dst = sim.nodes[0].id;
    ev.request_id = 42;
    sim.nodes[3].status = JNET_ERR_AGAIN;
    CHECK(jnet_locator_event(sim.nodes[3].loc, &ev) == JNET_OK);
    run(&sim, 2000);
    CHECK(sim.nodes[3].status == JNET_OK);
    CHECK(sim.nodes[3].path_len == 4);
    CHECK(jnet_node_id_equal(&sim.nodes[3].path[0], &sim.nodes[3].id));
    CHECK(jnet_node_id_equal(&sim.nodes[3].path[3], &sim.nodes[0].id));

    memset(&unknown, 0, sizeof(unknown));
    unknown.bytes[0] = 0x99;
    ev.dst = unknown;
    ev.request_id = 43;
    sim.nodes[3].status = JNET_ERR_AGAIN;
    CHECK(jnet_locator_event(sim.nodes[3].loc, &ev) == JNET_OK);
    run(&sim, sim.now + 4000);
    CHECK(sim.nodes[3].status == JNET_ERR_TIMEOUT);

    for (i = 0; i < NODES; ++i) {
        jnet_locator_destroy(sim.nodes[i].loc);
    }
    printf("locator tests passed\n");
    return 0;
}
