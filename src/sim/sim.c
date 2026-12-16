#include "jnet/sim.h"

#include <stdlib.h>
#include <string.h>

#define SIM_MAX_NODES 16384
#define SIM_MAX_LINKS 32768
#define SIM_MAX_QUEUE 8192
#define SIM_FRAME_MAX 4096

typedef struct sim_node {
    int used;
    jnet_route *route;
    jnet_node_id id;
    jnet_node_id parent;
    int index;
    int has_parent;
    struct jnet_sim *sim;
} sim_node;

typedef struct sim_link {
    int used;
    jnet_link_id id;
    int a;
    int b;
    int up;
    jnet_time_ms latency_ms;
    uint32_t loss_ppm;
} sim_link;

typedef struct sim_packet {
    jnet_time_ms at;
    int to;
    jnet_link_id link;
    size_t len;
    uint8_t packet_class;
    uint8_t data[SIM_FRAME_MAX];
} sim_packet;

struct jnet_sim {
    jnet_time_ms now;
    jnet_time_ms tick_ms;
    jnet_time_ms latency_ms;
    jnet_sim_callbacks cb;
    sim_node nodes[SIM_MAX_NODES];
    int node_count;
    sim_link links[SIM_MAX_LINKS];
    int link_count;
    uint64_t next_link_id;
    sim_packet queue[SIM_MAX_QUEUE];
    size_t queue_len;
    uint64_t seq;
    uint32_t loss_ppm;
    jnet_time_ms jitter_ms;
    uint32_t duplicate_ppm;
    jnet_time_ms crypto_delay_ms;
    size_t crypto_overhead;
    jnet_sim_event_cb event_cb;
    void *event_ctx;
    uint64_t event_seq;
    jnet_sim_stats stats;
};

static sim_link *find_link(jnet_sim *sim, jnet_link_id id)
{
    int i;
    for (i = 0; i < sim->link_count; ++i) {
        if (sim->links[i].used && sim->links[i].id == id) {
            return &sim->links[i];
        }
    }
    return NULL;
}

static int sim_index_of(const jnet_sim *sim, const jnet_node_id *id)
{
    int i;

    if (sim == NULL || id == NULL) {
        return -1;
    }
    for (i = 0; i < sim->node_count; ++i) {
        if (sim->nodes[i].used &&
            jnet_node_id_equal(&sim->nodes[i].id, id)) {
            return i;
        }
    }
    return -1;
}

static uint8_t sim_classify(const uint8_t *data, size_t len)
{
    if (data == NULL || len == 0) {
        return 0;
    }
    if (len >= 2 && data[0] == 0xA7u) {
        return (uint8_t)(0x80u | data[1]);
    }
    if (data[0] >= 1u && data[0] <= 6u) {
        return data[0];
    }
    return 0;
}

static void sim_emit(jnet_sim *sim, jnet_sim_event_type type, int from, int to,
                     jnet_link_id link, size_t len, uint64_t request_id,
                     jnet_status status, uint8_t packet_class)
{
    jnet_sim_event ev;

    if (sim == NULL || sim->event_cb == NULL) {
        return;
    }
    memset(&ev, 0, sizeof(ev));
    ev.seq = ++sim->event_seq;
    ev.at = sim->now;
    ev.type = type;
    ev.from = from;
    ev.to = to;
    ev.link = link;
    ev.len = len;
    ev.request_id = request_id;
    ev.status = status;
    ev.packet_class = packet_class;
    sim->event_cb(sim->event_ctx, &ev);
}

static jnet_status sim_send_cb(void *ctx, jnet_link_id link,
                               const uint8_t *data, size_t len)
{
    sim_node *n = (sim_node *)ctx;
    jnet_sim *sim = n->sim;
    sim_link *l = find_link(sim, link);
    sim_packet *p;
    uint8_t packet_class = sim_classify(data, len);

    if (l == NULL || !l->up || len > SIM_FRAME_MAX) {
        return JNET_OK;
    }
    if (sim->queue_len >= SIM_MAX_QUEUE) {
        ++sim->stats.packets_queue_dropped;
        return JNET_OK;
    }
    ++sim->seq;
    {
        uint32_t loss = l->loss_ppm != 0 ? l->loss_ppm : sim->loss_ppm;
        if (loss != 0 &&
            (uint32_t)((sim->seq * 2654435761u) % 1000000u) < loss) {
            ++sim->stats.packets_dropped;
            sim_emit(sim, JNET_SIM_EVENT_PACKET_DROPPED, n->index,
                     l->a == n->index ? l->b : l->a, link, len, 0, JNET_OK,
                     packet_class);
            return JNET_OK;
        }
    }
    p = &sim->queue[sim->queue_len++];
    ++sim->stats.packets_enqueued;
    p->at = sim->now + (l->latency_ms != 0 ? l->latency_ms
                                           : (sim->latency_ms == 0 ? 1 : sim->latency_ms));
    p->at += sim->crypto_delay_ms;
    if (sim->jitter_ms != 0) {
        p->at += sim->seq % (sim->jitter_ms + 1);
    }
    p->to = (l->a == n->index) ? l->b : l->a;
    p->link = link;
    p->len = len;
    p->packet_class = packet_class;
    memcpy(p->data, data, len);
    if (sim->duplicate_ppm != 0 &&
        (uint32_t)((sim->seq * 2246822519u) % 1000000u) < sim->duplicate_ppm &&
        sim->queue_len < SIM_MAX_QUEUE) {
        sim_packet *dup = &sim->queue[sim->queue_len++];
        *dup = *p;
        dup->at += 1 + (sim->jitter_ms != 0 ? sim->seq % (sim->jitter_ms + 1) : 0);
        ++sim->stats.packets_duplicated;
        ++sim->stats.packets_enqueued;
        sim_emit(sim, JNET_SIM_EVENT_PACKET_DUPLICATED, n->index,
                 l->a == n->index ? l->b : l->a, link,
                 len + sim->crypto_overhead, 0, JNET_OK, packet_class);
    }
    sim_emit(sim, JNET_SIM_EVENT_PACKET_SENT, n->index, p->to, link,
             len + sim->crypto_overhead, 0, JNET_OK, packet_class);
    return JNET_OK;
}

static void sim_deliver_cb(void *ctx, const jnet_node_id *src,
                           const jnet_node_id *dst,
                           const uint8_t *data, size_t len)
{
    sim_node *n = (sim_node *)ctx;

    if (n == NULL || n->sim == NULL) {
        return;
    }
    if (n->sim->cb.deliver != NULL) {
        n->sim->cb.deliver(n->sim->cb.ctx, n->index, src, dst, data, len);
    }
    ++n->sim->stats.packets_delivered;
    sim_emit(n->sim, JNET_SIM_EVENT_PACKET_DELIVERED,
             sim_index_of(n->sim, src), n->index, 0, len, 0, JNET_OK,
             sim_classify(data, len));
}

static void sim_lookup_cb(void *ctx, const jnet_node_id *dst,
                          uint64_t request_id, jnet_status status,
                          const jnet_node_id *path, size_t path_len)
{
    sim_node *n = (sim_node *)ctx;

    if (n == NULL || n->sim == NULL) {
        return;
    }
    if (n->sim->cb.lookup != NULL) {
        n->sim->cb.lookup(n->sim->cb.ctx, n->index, dst, request_id,
                          status, path, path_len);
    }
    sim_emit(n->sim, JNET_SIM_EVENT_LOOKUP, n->index,
             sim_index_of(n->sim, dst), 0, path_len, request_id, status, 0);
}

static void sim_parent_cb(void *ctx, jnet_link_id link,
                          const jnet_node_id *parent)
{
    sim_node *n = (sim_node *)ctx;

    if (n == NULL || n->sim == NULL) {
        return;
    }
    (void)link;
    n->has_parent = parent != NULL;
    if (parent != NULL) {
        n->parent = *parent;
    } else {
        memset(&n->parent, 0, sizeof(n->parent));
    }
    n->sim->stats.parent_changes++;
    if (n->sim->cb.parent != NULL) {
        n->sim->cb.parent(n->sim->cb.ctx, n->index, parent);
    }
    sim_emit(n->sim, JNET_SIM_EVENT_PARENT_CHANGED, n->index,
             sim_index_of(n->sim, parent), 0, 0, 0, JNET_OK, 0);
}

static void sim_stat_cb(void *ctx, jnet_route_stat stat, uint64_t value)
{
    sim_node *n = (sim_node *)ctx;
    jnet_sim_stats *st;

    if (n == NULL || n->sim == NULL) {
        return;
    }
    st = &n->sim->stats;

    switch (stat) {
    case JNET_ROUTE_STAT_LOOKUP_START:       st->lookup_started += value; break;
    case JNET_ROUTE_STAT_LOOKUP_OK:          st->lookup_ok += value; break;
    case JNET_ROUTE_STAT_LOOKUP_TIMEOUT:     st->lookup_timeout += value; break;
    case JNET_ROUTE_STAT_LOOKUP_NO_ROUTE:    st->lookup_no_route += value; break;
    case JNET_ROUTE_STAT_LOOKUP_BROKEN:      st->lookup_broken += value; break;
    case JNET_ROUTE_STAT_LOOKUP_DEAD_END:    st->lookup_dead_end += value; break;
    case JNET_ROUTE_STAT_LOOKUP_TTL:         st->lookup_ttl += value; break;
    case JNET_ROUTE_STAT_LOOKUP_PATH_FULL:   st->lookup_path_full += value; break;
    case JNET_ROUTE_STAT_NOTIFY_REVERSE_MISS:
        st->notify_reverse_miss += value;
        break;
    case JNET_ROUTE_STAT_DATA_BROKEN:        st->data_broken += value; break;
    case JNET_ROUTE_STAT_LOOKUP_HIT:         st->lookup_hits += value; break;
    case JNET_ROUTE_STAT_LOOKUP_DEAD_ROOT:   st->lookup_dead_root += value; break;
    case JNET_ROUTE_STAT_LOOKUP_DEAD_INCOMING:
        st->lookup_dead_incoming += value;
        break;
    case JNET_ROUTE_STAT_PATH_STALE:         st->path_stale += value; break;
    case JNET_ROUTE_STAT_COORD_DATA:         st->coord_data += value; break;
    case JNET_ROUTE_STAT_COORD_ROUTE:        st->coord_route += value; break;
    case JNET_ROUTE_STAT_COORD_FALLBACK:     st->coord_fallback += value; break;
    case JNET_ROUTE_STAT_COORD_NO_ROOT:      st->coord_no_root += value; break;
    case JNET_ROUTE_STAT_COORD_NO_CHILD:     st->coord_no_child += value; break;
    case JNET_ROUTE_STAT_COORD_NO_PARENT:    st->coord_no_parent += value; break;
    case JNET_ROUTE_STAT_DATA_RUMOR:         st->data_rumor += value; break;
    case JNET_ROUTE_STAT_ANNOUNCE_STALE:     st->announce_stale += value; break;
    case JNET_ROUTE_STAT_LOOKUP_THROTTLED:   st->lookup_throttled += value; break;
    default: break;
    }
}

jnet_sim *jnet_sim_create(jnet_time_ms tick_ms, jnet_time_ms latency_ms,
                          const jnet_sim_callbacks *callbacks)
{
    jnet_sim *sim = (jnet_sim *)calloc(1, sizeof(*sim));
    if (sim == NULL) {
        return NULL;
    }
    sim->tick_ms = tick_ms == 0 ? 10 : tick_ms;
    sim->latency_ms = latency_ms;
    if (callbacks != NULL) {
        sim->cb = *callbacks;
    }
    return sim;
}

void jnet_sim_destroy(jnet_sim *sim)
{
    int i;
    if (sim == NULL) {
        return;
    }
    for (i = 0; i < sim->node_count; ++i) {
        if (sim->nodes[i].used) {
            jnet_route_destroy(sim->nodes[i].route);
        }
    }
    free(sim);
}

int jnet_sim_add_node(jnet_sim *sim, jnet_node_id id,
                      const jnet_route_algo_ops *algo)
{
    return jnet_sim_add_node_config(sim, id, algo, NULL);
}

int jnet_sim_add_node_config(jnet_sim *sim, jnet_node_id id,
                             const jnet_route_algo_ops *algo,
                             const jnet_route_config *config)
{
    return jnet_sim_add_node_config_alloc(sim, id, algo, config,
                                           jnet_allocator_default());
}

int jnet_sim_add_node_config_alloc(jnet_sim *sim, jnet_node_id id,
                                   const jnet_route_algo_ops *algo,
                                   const jnet_route_config *config,
                                   jnet_allocator alloc)
{
    sim_node *n;
    jnet_route_config cfg;
    jnet_route_host host;
    int index;

    if (sim == NULL || sim->node_count >= SIM_MAX_NODES || algo == NULL) {
        return -1;
    }
    if (alloc.alloc == NULL || alloc.free == NULL) {
        alloc = jnet_allocator_default();
    }
    index = sim->node_count;
    n = &sim->nodes[index];
    memset(n, 0, sizeof(*n));
    n->used = 1;
    n->id = id;
    n->index = index;
    n->sim = sim;
    cfg = config != NULL ? *config : jnet_route_config_default(id);
    cfg.self = id;
    cfg.announce_interval_ms = 100;
    cfg.parent_timeout_ms = 500;
    cfg.parent_hold_ms = 300;
    cfg.lookup_timeout_ms = 1000;
    cfg.max_links = 64;
    cfg.max_payload = 2048;
    memset(&host, 0, sizeof(host));
    host.ctx = n;
    host.alloc = alloc;
    host.send = sim_send_cb;
    host.deliver = sim_deliver_cb;
    host.lookup_result = sim_lookup_cb;
    host.parent_changed = sim_parent_cb;
    host.stat = sim_stat_cb;
    if (jnet_route_create(algo, &cfg, &host, &n->route) != JNET_OK) {
        return -1;
    }
    ++sim->node_count;
    sim_emit(sim, JNET_SIM_EVENT_NODE_ADDED, index, index, 0, 0, 0, JNET_OK,
             0);
    return index;
}

int jnet_sim_add_link(jnet_sim *sim, int a, int b)
{
    return jnet_sim_add_link_ex(sim, a, b,
                                sim != NULL ? sim->latency_ms : 0, 0);
}

int jnet_sim_add_link_ex(jnet_sim *sim, int a, int b,
                         jnet_time_ms latency_ms, uint32_t loss_ppm)
{
    sim_link *l;
    jnet_route_event ev;
    int id;

    if (sim == NULL || a < 0 || b < 0 || a >= sim->node_count ||
        b >= sim->node_count || !sim->nodes[a].used ||
        !sim->nodes[b].used || sim->link_count >= SIM_MAX_LINKS ||
        loss_ppm > 1000000u) {
        return -1;
    }
    for (id = 0; id < sim->link_count; ++id) {
        if (sim->links[id].used &&
            ((sim->links[id].a == a && sim->links[id].b == b) ||
             (sim->links[id].a == b && sim->links[id].b == a))) {
            if (sim->links[id].up) {
                return -1;
            }
            l = &sim->links[id];
            l->up = 1;
            l->latency_ms = latency_ms;
            l->loss_ppm = loss_ppm;
            memset(&ev, 0, sizeof(ev));
            ev.kind = JNET_ROUTE_EV_LINK_UP;
            ev.now_ms = sim->now;
            ev.link = l->id;
            ev.metrics.latency_ms = latency_ms;
            ev.metrics.loss_ppm = loss_ppm;
            ev.peer = sim->nodes[b].id;
            (void)jnet_route_dispatch(sim->nodes[a].route, &ev);
            ev.peer = sim->nodes[a].id;
            (void)jnet_route_dispatch(sim->nodes[b].route, &ev);
            sim_emit(sim, JNET_SIM_EVENT_LINK_ADDED, a, b, l->id, 0, 0,
                     JNET_OK, 0);
            return (int)l->id;
        }
    }
    sim->next_link_id++;
    if (sim->next_link_id == 0 || sim->next_link_id > 0xffffffffu) {
        sim->next_link_id = 1;
    }
    id = (int)sim->next_link_id;
    l = &sim->links[sim->link_count++];
    memset(l, 0, sizeof(*l));
    l->used = 1;
    l->id = (jnet_link_id)id;
    l->a = a;
    l->b = b;
    l->up = 1;
    l->latency_ms = latency_ms;
    l->loss_ppm = loss_ppm;
    memset(&ev, 0, sizeof(ev));
    ev.kind = JNET_ROUTE_EV_LINK_UP;
    ev.now_ms = sim->now;
    ev.link = l->id;
    ev.metrics.latency_ms = latency_ms;
    ev.metrics.loss_ppm = loss_ppm;
    ev.peer = sim->nodes[b].id;
    (void)jnet_route_dispatch(sim->nodes[a].route, &ev);
    ev.peer = sim->nodes[a].id;
    (void)jnet_route_dispatch(sim->nodes[b].route, &ev);
    sim_emit(sim, JNET_SIM_EVENT_LINK_ADDED, a, b, l->id, 0, 0, JNET_OK, 0);
    return id;
}

void jnet_sim_link_down(jnet_sim *sim, int link_id)
{
    sim_link *l;
    jnet_route_event ev;

    if (sim == NULL || link_id <= 0) {
        return;
    }
    l = find_link(sim, (jnet_link_id)link_id);
    if (l == NULL) {
        return;
    }
    l->up = 0;
    memset(&ev, 0, sizeof(ev));
    ev.kind = JNET_ROUTE_EV_LINK_DOWN;
    ev.now_ms = sim->now;
    ev.link = l->id;
    (void)jnet_route_dispatch(sim->nodes[l->a].route, &ev);
    (void)jnet_route_dispatch(sim->nodes[l->b].route, &ev);
    sim_emit(sim, JNET_SIM_EVENT_LINK_DOWN, l->a, l->b, l->id, 0, 0, JNET_OK,
             0);
}

jnet_status jnet_sim_remove_link(jnet_sim *sim, int link_id)
{
    int i;

    if (sim == NULL || link_id <= 0) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < sim->link_count; ++i) {
        if (sim->links[i].used && sim->links[i].id == (jnet_link_id)link_id) {
            int a = sim->links[i].a;
            int b = sim->links[i].b;

            jnet_sim_link_down(sim, link_id);
            sim_emit(sim, JNET_SIM_EVENT_LINK_REMOVED, a, b,
                     sim->links[i].id, 0, 0, JNET_OK, 0);
            if (i + 1 < sim->link_count) {
                memmove(&sim->links[i], &sim->links[i + 1],
                        (size_t)(sim->link_count - i - 1) * sizeof(sim->links[0]));
            }
            --sim->link_count;
            memset(&sim->links[sim->link_count], 0, sizeof(sim->links[0]));
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}

jnet_status jnet_sim_remove_node(jnet_sim *sim, int index)
{
    int ids[SIM_MAX_LINKS];
    jnet_node_id removed;
    int count = 0;
    int i;

    if (sim == NULL || index < 0 || index >= sim->node_count ||
        !sim->nodes[index].used) {
        return JNET_ERR_INVALID;
    }
    removed = sim->nodes[index].id;
    for (i = 0; i < sim->link_count; ++i) {
        if (sim->links[i].used &&
            (sim->links[i].a == index || sim->links[i].b == index)) {
            ids[count++] = (int)sim->links[i].id;
        }
    }
    for (i = 0; i < count; ++i) {
        (void)jnet_sim_remove_link(sim, ids[i]);
    }
    jnet_route_destroy(sim->nodes[index].route);
    sim->nodes[index].route = NULL;
    sim->nodes[index].used = 0;
    sim->nodes[index].has_parent = 0;
    memset(&sim->nodes[index].parent, 0, sizeof(sim->nodes[index].parent));
    for (i = 0; i < sim->node_count; ++i) {
        if (sim->nodes[i].used && sim->nodes[i].has_parent &&
            jnet_node_id_equal(&sim->nodes[i].parent, &removed)) {
            sim->nodes[i].has_parent = 0;
            memset(&sim->nodes[i].parent, 0, sizeof(sim->nodes[i].parent));
        }
    }
    {
        size_t w = 0;
        size_t r;

        for (r = 0; r < sim->queue_len; ++r) {
            if (sim->queue[r].to != index) {
                sim->queue[w++] = sim->queue[r];
            }
        }
        sim->queue_len = w;
    }
    sim_emit(sim, JNET_SIM_EVENT_NODE_REMOVED, index, index, 0, 0, 0,
             JNET_OK, 0);
    return JNET_OK;
}

jnet_status jnet_sim_send(jnet_sim *sim, int from, const jnet_node_id *dst,
                          const uint8_t *data, size_t len)
{
    jnet_route_event ev;
    if (sim == NULL || from < 0 || from >= sim->node_count ||
        !sim->nodes[from].used || dst == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&ev, 0, sizeof(ev));
    ev.kind = JNET_ROUTE_EV_SEND;
    ev.now_ms = sim->now;
    ev.dst = *dst;
    ev.data = data;
    ev.len = len;
    return jnet_route_dispatch(sim->nodes[from].route, &ev);
}

jnet_status jnet_sim_lookup(jnet_sim *sim, int from, const jnet_node_id *dst,
                            uint64_t request_id)
{
    jnet_route_event ev;
    if (sim == NULL || from < 0 || from >= sim->node_count ||
        !sim->nodes[from].used || dst == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&ev, 0, sizeof(ev));
    ev.kind = JNET_ROUTE_EV_LOOKUP;
    ev.now_ms = sim->now;
    ev.dst = *dst;
    ev.request_id = request_id;
    return jnet_route_dispatch(sim->nodes[from].route, &ev);
}

static void run_packets(jnet_sim *sim)
{
    for (;;) {
        size_t i;
        size_t best = SIM_MAX_QUEUE;
        sim_packet p;
        jnet_route_event ev;

        for (i = 0; i < sim->queue_len; ++i) {
            if (sim->queue[i].at <= sim->now &&
                (best == SIM_MAX_QUEUE ||
                 sim->queue[i].at < sim->queue[best].at)) {
                best = i;
            }
        }
        if (best == SIM_MAX_QUEUE) {
            break;
        }
        p = sim->queue[best];
        sim->queue[best] = sim->queue[--sim->queue_len];
        if (p.to < 0 || p.to >= sim->node_count ||
            sim->nodes[p.to].route == NULL) {
            continue;
        }
        memset(&ev, 0, sizeof(ev));
        ev.kind = JNET_ROUTE_EV_RECV;
        ev.now_ms = sim->now;
        ev.link = p.link;
        ev.data = p.data;
        ev.len = p.len;
        (void)jnet_route_dispatch(sim->nodes[p.to].route, &ev);
    }
}

void jnet_sim_run_until(jnet_sim *sim, jnet_time_ms until_ms)
{
    int i;
    if (sim == NULL) {
        return;
    }
    while (sim->now <= until_ms) {
        run_packets(sim);
        for (i = 0; i < sim->node_count; ++i) {
            jnet_route_event ev;

            if (!sim->nodes[i].used) {
                continue;
            }
            memset(&ev, 0, sizeof(ev));
            ev.kind = JNET_ROUTE_EV_TICK;
            ev.now_ms = sim->now;
            (void)jnet_route_dispatch(sim->nodes[i].route, &ev);
        }
        sim->now += sim->tick_ms;
    }
}

jnet_time_ms jnet_sim_now(const jnet_sim *sim)
{
    return sim != NULL ? sim->now : 0;
}

void jnet_sim_set_loss(jnet_sim *sim, uint32_t loss_ppm)
{
    if (sim != NULL && loss_ppm <= 1000000u) {
        sim->loss_ppm = loss_ppm;
    }
}

void jnet_sim_set_jitter(jnet_sim *sim, jnet_time_ms jitter_ms)
{
    if (sim != NULL) {
        sim->jitter_ms = jitter_ms;
    }
}

void jnet_sim_set_duplicate(jnet_sim *sim, uint32_t duplicate_ppm)
{
    if (sim != NULL && duplicate_ppm <= 1000000u) {
        sim->duplicate_ppm = duplicate_ppm;
    }
}

void jnet_sim_set_latency(jnet_sim *sim, jnet_time_ms latency_ms)
{
    if (sim != NULL) {
        sim->latency_ms = latency_ms;
    }
}

void jnet_sim_set_crypto(jnet_sim *sim, jnet_time_ms delay_ms,
                         size_t overhead)
{
    if (sim != NULL) {
        sim->crypto_delay_ms = delay_ms;
        sim->crypto_overhead = overhead;
    }
}

void jnet_sim_set_event_cb(jnet_sim *sim, jnet_sim_event_cb cb, void *ctx)
{
    if (sim != NULL) {
        sim->event_cb = cb;
        sim->event_ctx = ctx;
    }
}

int jnet_sim_node_count(const jnet_sim *sim)
{
    int count = 0;
    int i;

    if (sim == NULL) {
        return 0;
    }
    for (i = 0; i < sim->node_count; ++i) {
        if (sim->nodes[i].used) {
            ++count;
        }
    }
    return count;
}

int jnet_sim_node_slots(const jnet_sim *sim)
{
    return sim != NULL ? sim->node_count : 0;
}

int jnet_sim_link_count(const jnet_sim *sim)
{
    return sim != NULL ? sim->link_count : 0;
}

int jnet_sim_get_node(const jnet_sim *sim, int index,
                      jnet_sim_node_info *out)
{
    if (sim == NULL || out == NULL || index < 0 || index >= sim->node_count ||
        !sim->nodes[index].used) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    out->id = sim->nodes[index].id;
    out->parent = -1;
    if (sim->nodes[index].has_parent) {
        out->parent = sim_index_of(sim, &sim->nodes[index].parent);
    }
    return 1;
}

int jnet_sim_get_link(const jnet_sim *sim, int index,
                      jnet_sim_link_info *out)
{
    const sim_link *l;

    if (sim == NULL || out == NULL || index < 0 || index >= sim->link_count) {
        return 0;
    }
    l = &sim->links[index];
    if (!l->used) {
        return 0;
    }
    out->id = l->id;
    out->a = l->a;
    out->b = l->b;
    out->up = l->up;
    out->latency_ms = l->latency_ms;
    out->loss_ppm = l->loss_ppm;
    return 1;
}

int jnet_sim_find_node(const jnet_sim *sim, const jnet_node_id *id)
{
    return sim_index_of(sim, id);
}

jnet_sim_stats jnet_sim_get_stats(const jnet_sim *sim)
{
    jnet_sim_stats empty;
    jnet_sim_stats st;
    int i;

    memset(&empty, 0, sizeof(empty));
    if (sim == NULL) {
        return empty;
    }
    st = sim->stats;
    st.nodes_without_parent = 0;
    for (i = 0; i < sim->node_count; ++i) {
        if (sim->nodes[i].used && !sim->nodes[i].has_parent) {
            ++st.nodes_without_parent;
        }
    }
    return st;
}

jnet_status jnet_sim_converge(jnet_sim *sim, jnet_time_ms quiet_ms,
                              jnet_time_ms timeout_ms,
                              jnet_time_ms *elapsed_ms)
{
    jnet_time_ms start;
    jnet_time_ms last_change;
    jnet_time_ms settle_ms;
    uint64_t changes;

    if (sim == NULL) {
        return JNET_ERR_INVALID;
    }
    if (quiet_ms == 0) {
        quiet_ms = 100;
    }
    if (timeout_ms == 0) {
        timeout_ms = 10000;
    }
    start = sim->now;
    last_change = sim->now;
    settle_ms = quiet_ms < 1500u ? 1500u : quiet_ms;
    changes = sim->stats.parent_changes;
    while (sim->now - start <= timeout_ms) {
        if (sim->stats.parent_changes != changes) {
            changes = sim->stats.parent_changes;
            last_change = sim->now;
        }
        if (sim->now - last_change >= settle_ms) {
            if (elapsed_ms != NULL) {
                *elapsed_ms = sim->now - start;
            }
            return JNET_OK;
        }
        jnet_sim_run_until(sim, sim->now + sim->tick_ms);
    }
    return JNET_ERR_TIMEOUT;
}
