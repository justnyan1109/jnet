/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Link-state mesh routing backend for sparse service-node cells.
 * Neighbour link-state advertisements are flooded over direct links; every
 * node computes shortest paths by link cost and forwards DATA hop by hop.
 * There are no root/parent/coordinate roles, so topology-metric jitter only
 * changes a next hop when a link metric or neighbour set actually changes.
 */

#include "jnet/route.h"

#include <string.h>

#define MESH_MAGIC 0x4Du
#define MESH_FRAME_LSA 1u
#define MESH_FRAME_DATA 2u
#define MESH_MAX_LINKS 64u
#define MESH_MAX_NODES 64u
#define MESH_MAX_NEIGHBORS 16u
#define MESH_FRAME_MAX 67000u
#define MESH_LSA_TTL 16u
#define MESH_LSA_HEADER 40u
#define MESH_LSA_ENTRY_SIZE (JNET_NODE_ID_SIZE + 4u)
#define MESH_LSA_SIZE \
    (MESH_LSA_HEADER + MESH_MAX_NEIGHBORS * MESH_LSA_ENTRY_SIZE)
#define MESH_DATA_HEADER (2u + JNET_NODE_ID_SIZE * 2u + 1u)

typedef struct mesh_link {
    int used;
    int up;
    jnet_link_id id;
    jnet_node_id peer;
    uint32_t latency_ms;
} mesh_link;

typedef struct mesh_lsa {
    int used;
    jnet_node_id origin;
    uint32_t seq;
    size_t count;
    jnet_node_id neighbors[MESH_MAX_NEIGHBORS];
    uint32_t costs[MESH_MAX_NEIGHBORS];
    jnet_time_ms updated;
} mesh_lsa;

typedef struct mesh_route_entry {
    int used;
    jnet_node_id dst;
    jnet_node_id next_hop;
    jnet_link_id next_link;
    uint32_t cost;
} mesh_route_entry;

typedef struct mesh_state {
    jnet_route_config cfg;
    jnet_route_host host;
    jnet_node_id self;
    jnet_time_ms now;
    jnet_time_ms last_announce;
    uint32_t ls_seq;
    mesh_link links[MESH_MAX_LINKS];
    mesh_lsa lsa[MESH_MAX_NODES];
    mesh_route_entry routes[MESH_MAX_NODES];
    uint8_t tx[MESH_FRAME_MAX];
} mesh_state;

static void mesh_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t mesh_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static int mesh_id_equal(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) == 0;
}

static int mesh_id_less(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) < 0;
}

static mesh_link *mesh_link_find(mesh_state *s, jnet_link_id id)
{
    size_t i;

    for (i = 0u; i < MESH_MAX_LINKS; i++) {
        if (s->links[i].used && s->links[i].id == id) {
            return &s->links[i];
        }
    }
    return NULL;
}

static mesh_link *mesh_link_by_peer(mesh_state *s, const jnet_node_id *peer)
{
    size_t i;

    for (i = 0u; i < MESH_MAX_LINKS; i++) {
        if (s->links[i].used && s->links[i].up &&
            mesh_id_equal(&s->links[i].peer, peer)) {
            return &s->links[i];
        }
    }
    return NULL;
}

static mesh_lsa *mesh_lsa_find(mesh_state *s, const jnet_node_id *origin)
{
    size_t i;

    for (i = 0u; i < MESH_MAX_NODES; i++) {
        if (s->lsa[i].used && mesh_id_equal(&s->lsa[i].origin, origin)) {
            return &s->lsa[i];
        }
    }
    return NULL;
}

static mesh_lsa *mesh_lsa_alloc(mesh_state *s, const jnet_node_id *origin)
{
    mesh_lsa *entry = mesh_lsa_find(s, origin);
    size_t i;

    if (entry != NULL) {
        return entry;
    }
    for (i = 0u; i < MESH_MAX_NODES; i++) {
        if (!s->lsa[i].used) {
            entry = &s->lsa[i];
            memset(entry, 0, sizeof(*entry));
            entry->used = 1;
            entry->origin = *origin;
            return entry;
        }
    }
    return NULL;
}

static mesh_route_entry *mesh_route_find(mesh_state *s,
                                         const jnet_node_id *dst)
{
    size_t i;

    for (i = 0u; i < MESH_MAX_NODES; i++) {
        if (s->routes[i].used && mesh_id_equal(&s->routes[i].dst, dst)) {
            return &s->routes[i];
        }
    }
    return NULL;
}

static void mesh_update_self_lsa(mesh_state *s)
{
    static const jnet_node_id zero_id = {{0u}};
    mesh_lsa *self = mesh_lsa_find(s, &s->self);
    size_t i;

    if (self == NULL) {
        self = mesh_lsa_alloc(s, &s->self);
    }
    if (self == NULL) {
        return;
    }
    self->used = 1;
    self->origin = s->self;
    self->seq = ++s->ls_seq;
    self->updated = s->now;
    self->count = 0u;
    for (i = 0u; i < MESH_MAX_LINKS; i++) {
        mesh_link *link = &s->links[i];
        size_t j;
        uint32_t cost;

        if (!link->used || !link->up || mesh_id_equal(&link->peer, &zero_id)) {
            continue;
        }
        cost = link->latency_ms != 0u ? link->latency_ms : 1u;
        for (j = 0u; j < self->count; j++) {
            if (mesh_id_equal(&self->neighbors[j], &link->peer)) {
                if (cost < self->costs[j]) {
                    self->costs[j] = cost;
                }
                break;
            }
        }
        if (j == self->count && self->count < MESH_MAX_NEIGHBORS) {
            self->neighbors[self->count] = link->peer;
            self->costs[self->count] = cost;
            self->count++;
        }
    }
}

static size_t mesh_collect_nodes(mesh_state *s, jnet_node_id *nodes)
{
    size_t count = 0u;
    size_t i;
    size_t j;

    nodes[count++] = s->self;
    for (i = 0u; i < MESH_MAX_LINKS; i++) {
        if (!s->links[i].used || !s->links[i].up) {
            continue;
        }
        for (j = 0u; j < count; j++) {
            if (mesh_id_equal(&nodes[j], &s->links[i].peer)) {
                break;
            }
        }
        if (j == count && count < MESH_MAX_NODES) {
            nodes[count++] = s->links[i].peer;
        }
    }
    for (i = 0u; i < MESH_MAX_NODES; i++) {
        mesh_lsa *entry = &s->lsa[i];
        size_t k;

        if (!entry->used) {
            continue;
        }
        for (j = 0u; j < count; j++) {
            if (mesh_id_equal(&nodes[j], &entry->origin)) {
                break;
            }
        }
        if (j == count && count < MESH_MAX_NODES) {
            nodes[count++] = entry->origin;
        }
        for (k = 0u; k < entry->count; k++) {
            for (j = 0u; j < count; j++) {
                if (mesh_id_equal(&nodes[j], &entry->neighbors[k])) {
                    break;
                }
            }
            if (j == count && count < MESH_MAX_NODES) {
                nodes[count++] = entry->neighbors[k];
            }
        }
    }
    return count;
}

static int mesh_node_index(const jnet_node_id *nodes, size_t count,
                           const jnet_node_id *id)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (mesh_id_equal(&nodes[i], id)) {
            return (int)i;
        }
    }
    return -1;
}

static void mesh_recompute(mesh_state *s)
{
    jnet_node_id nodes[MESH_MAX_NODES];
    uint32_t dist[MESH_MAX_NODES];
    int prev[MESH_MAX_NODES];
    uint8_t done[MESH_MAX_NODES];
    size_t node_count;
    size_t i;
    size_t step;

    memset(s->routes, 0, sizeof(s->routes));
    node_count = mesh_collect_nodes(s, nodes);
    if (node_count == 0u) {
        return;
    }
    for (i = 0u; i < node_count; i++) {
        dist[i] = UINT32_MAX;
        prev[i] = -1;
        done[i] = 0u;
    }
    dist[0] = 0u;
    for (step = 0u; step < node_count; step++) {
        int best = -1;
        mesh_lsa *lsa;
        size_t k;

        for (i = 0u; i < node_count; i++) {
            if (done[i] || dist[i] == UINT32_MAX) {
                continue;
            }
            if (best < 0 || dist[i] < dist[best] ||
                (dist[i] == dist[best] &&
                 mesh_id_less(&nodes[i], &nodes[best]))) {
                best = (int)i;
            }
        }
        if (best < 0) {
            break;
        }
        done[best] = 1u;
        lsa = mesh_lsa_find(s, &nodes[best]);
        if (lsa == NULL) {
            continue;
        }
        for (k = 0u; k < lsa->count; k++) {
            int v = mesh_node_index(nodes, node_count, &lsa->neighbors[k]);
            uint32_t cost = lsa->costs[k] != 0u ? lsa->costs[k] : 1u;
            uint64_t candidate;

            if (v < 0 || done[v]) {
                continue;
            }
            candidate = (uint64_t)dist[best] + (uint64_t)cost;
            if (candidate > UINT32_MAX) {
                candidate = UINT32_MAX;
            }
            if ((uint32_t)candidate < dist[v] ||
                ((uint32_t)candidate == dist[v] && prev[v] >= 0 &&
                 best >= 0 &&
                 mesh_id_less(&nodes[best], &nodes[prev[v]]))) {
                dist[v] = (uint32_t)candidate;
                prev[v] = best;
            }
        }
    }
    for (i = 1u; i < node_count; i++) {
        int next_idx;
        int walk;
        mesh_link *link;

        if (dist[i] == UINT32_MAX || prev[i] < 0) {
            continue;
        }
        walk = (int)i;
        {
            size_t guard = 0u;

            while (walk > 0 && prev[walk] > 0 && guard < node_count) {
                walk = prev[walk];
                guard++;
            }
        }
        if (walk <= 0 || prev[walk] != 0) {
            continue;
        }
        next_idx = walk;
        link = mesh_link_by_peer(s, &nodes[next_idx]);
        if (link == NULL) {
            continue;
        }
        for (step = 0u; step < MESH_MAX_NODES; step++) {
            if (!s->routes[step].used) {
                s->routes[step].used = 1;
                s->routes[step].dst = nodes[i];
                s->routes[step].next_hop = nodes[next_idx];
                s->routes[step].next_link = link->id;
                s->routes[step].cost = dist[i];
                break;
            }
        }
    }
}

static void mesh_announce(mesh_state *s)
{
    mesh_lsa *self;
    uint8_t frame[MESH_LSA_SIZE];
    size_t pos = 0u;
    size_t i;

    mesh_update_self_lsa(s);
    mesh_recompute(s);
    self = mesh_lsa_find(s, &s->self);
    if (self == NULL) {
        return;
    }
    frame[pos++] = MESH_MAGIC;
    frame[pos++] = MESH_FRAME_LSA;
    memcpy(frame + pos, s->self.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    mesh_wr32(frame + pos, self->seq);
    pos += 4u;
    frame[pos++] = MESH_LSA_TTL;
    frame[pos++] = (uint8_t)self->count;
    for (i = 0u; i < self->count; i++) {
        memcpy(frame + pos, self->neighbors[i].bytes, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        mesh_wr32(frame + pos, self->costs[i]);
        pos += 4u;
    }
    for (i = 0u; i < MESH_MAX_LINKS; i++) {
        if (s->links[i].used && s->links[i].up) {
            (void)s->host.send(s->host.ctx, s->links[i].id, frame, pos);
        }
    }
    s->last_announce = s->now;
}

static int mesh_parse_lsa(mesh_state *s, const uint8_t *data, size_t len,
                          mesh_lsa *out, uint8_t *out_ttl)
{
    size_t count;
    size_t pos = MESH_LSA_HEADER;
    size_t i;

    if (len < MESH_LSA_HEADER) {
        return 0;
    }
    if (data[0] != MESH_MAGIC || data[1] != MESH_FRAME_LSA) {
        return 0;
    }
    count = data[39];
    if (count > MESH_MAX_NEIGHBORS ||
        len != MESH_LSA_HEADER + count * MESH_LSA_ENTRY_SIZE) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    out->used = 1;
    memcpy(out->origin.bytes, data + 2u, JNET_NODE_ID_SIZE);
    out->seq = mesh_rd32(data + 34u);
    *out_ttl = data[38];
    out->count = count;
    out->updated = s->now;
    for (i = 0u; i < count; i++) {
        memcpy(out->neighbors[i].bytes, data + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        out->costs[i] = mesh_rd32(data + pos);
        pos += 4u;
    }
    return 1;
}

static void mesh_handle_lsa(mesh_state *s, jnet_link_id link,
                            const uint8_t *data, size_t len)
{
    mesh_lsa parsed;
    uint8_t ttl = 0u;
    mesh_lsa *entry;
    size_t i;

    if (!mesh_parse_lsa(s, data, len, &parsed, &ttl) || ttl == 0u ||
        mesh_id_equal(&parsed.origin, &s->self)) {
        return;
    }
    entry = mesh_lsa_find(s, &parsed.origin);
    if (entry != NULL && parsed.seq <= entry->seq) {
        return;
    }
    entry = mesh_lsa_alloc(s, &parsed.origin);
    if (entry == NULL) {
        return;
    }
    *entry = parsed;
    entry->updated = s->now;
    mesh_recompute(s);
    if (ttl > 1u) {
        mesh_link *incoming = mesh_link_find(s, link);
        size_t copy_len = len;

        if (copy_len > sizeof(s->tx)) {
            return;
        }
        memcpy(s->tx, data, copy_len);
        s->tx[38] = (uint8_t)(ttl - 1u);
        for (i = 0u; i < MESH_MAX_LINKS; i++) {
            if (!s->links[i].used || !s->links[i].up ||
                (incoming != NULL && s->links[i].id == incoming->id)) {
                continue;
            }
            (void)s->host.send(s->host.ctx, s->links[i].id, s->tx,
                               copy_len);
        }
    }
}

static void mesh_handle_data(mesh_state *s, jnet_link_id incoming,
                             const uint8_t *data, size_t len)
{
    jnet_node_id src;
    jnet_node_id dst;
    uint8_t ttl;
    const uint8_t *payload;
    size_t payload_len;
    mesh_route_entry *route;

    if (len < MESH_DATA_HEADER || data[0] != MESH_MAGIC ||
        data[1] != MESH_FRAME_DATA) {
        return;
    }
    memcpy(src.bytes, data + 2u, JNET_NODE_ID_SIZE);
    memcpy(dst.bytes, data + 2u + JNET_NODE_ID_SIZE, JNET_NODE_ID_SIZE);
    ttl = data[2u + JNET_NODE_ID_SIZE * 2u];
    payload = data + MESH_DATA_HEADER;
    payload_len = len - MESH_DATA_HEADER;
    if (mesh_id_equal(&dst, &s->self)) {
        if (s->host.deliver != NULL) {
            s->host.deliver(s->host.ctx, &src, &dst, payload, payload_len);
        }
        return;
    }
    if (ttl <= 1u) {
        return;
    }
    route = mesh_route_find(s, &dst);
    if (route == NULL || route->next_link == incoming) {
        return;
    }
    if (len > sizeof(s->tx)) {
        return;
    }
    memcpy(s->tx, data, len);
    s->tx[2u + JNET_NODE_ID_SIZE * 2u] = (uint8_t)(ttl - 1u);
    (void)s->host.send(s->host.ctx, route->next_link, s->tx, len);
}

static jnet_status mesh_init(void *state_ptr, const jnet_route_config *config,
                             const jnet_route_host *host)
{
    mesh_state *s = (mesh_state *)state_ptr;

    if (s == NULL || config == NULL || host == NULL ||
        jnet_node_id_is_zero(&config->self) || config->max_links == 0u ||
        config->max_links > MESH_MAX_LINKS ||
        config->announce_interval_ms == 0u || host->send == NULL ||
        host->deliver == NULL || host->lookup_result == NULL) {
        return JNET_ERR_INVALID;
    }
    memset(s, 0, sizeof(*s));
    s->cfg = *config;
    s->host = *host;
    if (s->host.alloc.alloc == NULL || s->host.alloc.free == NULL) {
        s->host.alloc = jnet_allocator_default();
    }
    s->self = config->self;
    s->ls_seq = 1u;
    mesh_update_self_lsa(s);
    return JNET_OK;
}

static void mesh_fini(void *state_ptr)
{
    (void)state_ptr;
}

static jnet_status mesh_send_data(mesh_state *s, const jnet_node_id *dst,
                                  const uint8_t *data, size_t len)
{
    mesh_route_entry *route;
    size_t total;
    uint8_t *out = s->tx;

    if (len > s->cfg.max_payload ||
        len + MESH_DATA_HEADER > sizeof(s->tx)) {
        return JNET_ERR_LIMIT;
    }
    if (mesh_id_equal(dst, &s->self)) {
        if (s->host.deliver != NULL) {
            s->host.deliver(s->host.ctx, &s->self, dst, data, len);
        }
        return JNET_OK;
    }
    route = mesh_route_find(s, dst);
    if (route == NULL) {
        return JNET_ERR_NO_ROUTE;
    }
    out[0] = MESH_MAGIC;
    out[1] = MESH_FRAME_DATA;
    memcpy(out + 2u, s->self.bytes, JNET_NODE_ID_SIZE);
    memcpy(out + 2u + JNET_NODE_ID_SIZE, dst->bytes, JNET_NODE_ID_SIZE);
    out[2u + JNET_NODE_ID_SIZE * 2u] =
        s->cfg.max_hops != 0u ? s->cfg.max_hops : 32u;
    if (len != 0u) {
        memcpy(out + MESH_DATA_HEADER, data, len);
    }
    total = MESH_DATA_HEADER + len;
    return s->host.send(s->host.ctx, route->next_link, out, total);
}

static jnet_status mesh_lookup(mesh_state *s, const jnet_node_id *dst,
                               uint64_t request_id)
{
    jnet_node_id nodes[MESH_MAX_NODES];
    jnet_node_id path[32];
    uint32_t dist[MESH_MAX_NODES];
    int prev[MESH_MAX_NODES];
    uint8_t done[MESH_MAX_NODES];
    size_t node_count;
    size_t i;
    size_t step;
    int target;
    int cur;
    size_t path_len = 0u;

    if (mesh_id_equal(dst, &s->self)) {
        path[0] = s->self;
        s->host.lookup_result(s->host.ctx, dst, request_id, JNET_OK, path,
                              1u);
        return JNET_OK;
    }
    node_count = mesh_collect_nodes(s, nodes);
    target = mesh_node_index(nodes, node_count, dst);
    if (target < 0) {
        s->host.lookup_result(s->host.ctx, dst, request_id,
                              JNET_ERR_NO_ROUTE, NULL, 0u);
        return JNET_OK;
    }
    for (i = 0u; i < node_count; i++) {
        dist[i] = UINT32_MAX;
        prev[i] = -1;
        done[i] = 0u;
    }
    dist[0] = 0u;
    for (step = 0u; step < node_count; step++) {
        int best = -1;
        mesh_lsa *lsa;
        size_t k;

        for (i = 0u; i < node_count; i++) {
            if (done[i] || dist[i] == UINT32_MAX) {
                continue;
            }
            if (best < 0 || dist[i] < dist[best] ||
                (dist[i] == dist[best] &&
                 mesh_id_less(&nodes[i], &nodes[best]))) {
                best = (int)i;
            }
        }
        if (best < 0) {
            break;
        }
        done[best] = 1u;
        if (best == target) {
            break;
        }
        lsa = mesh_lsa_find(s, &nodes[best]);
        if (lsa == NULL) {
            continue;
        }
        for (k = 0u; k < lsa->count; k++) {
            int v = mesh_node_index(nodes, node_count, &lsa->neighbors[k]);
            uint32_t cost = lsa->costs[k] != 0u ? lsa->costs[k] : 1u;
            uint64_t candidate;

            if (v < 0 || done[v]) {
                continue;
            }
            candidate = (uint64_t)dist[best] + (uint64_t)cost;
            if (candidate > UINT32_MAX) {
                candidate = UINT32_MAX;
            }
            if ((uint32_t)candidate < dist[v] ||
                ((uint32_t)candidate == dist[v] && prev[v] >= 0 &&
                 best >= 0 &&
                 mesh_id_less(&nodes[best], &nodes[prev[v]]))) {
                dist[v] = (uint32_t)candidate;
                prev[v] = best;
            }
        }
    }
    if (dist[target] == UINT32_MAX) {
        s->host.lookup_result(s->host.ctx, dst, request_id,
                              JNET_ERR_NO_ROUTE, NULL, 0u);
        return JNET_OK;
    }
    cur = target;
    while (cur >= 0 && path_len < 32u) {
        path[path_len++] = nodes[cur];
        if (cur == 0) {
            break;
        }
        cur = prev[cur];
    }
    if (cur != 0 || path_len >= 32u) {
        s->host.lookup_result(s->host.ctx, dst, request_id,
                              JNET_ERR_NO_ROUTE, NULL, 0u);
        return JNET_OK;
    }
    for (i = 0u; i < path_len / 2u; i++) {
        jnet_node_id swap = path[i];

        path[i] = path[path_len - 1u - i];
        path[path_len - 1u - i] = swap;
    }
    s->host.lookup_result(s->host.ctx, dst, request_id, JNET_OK, path,
                          path_len);
    return JNET_OK;
}

static jnet_status mesh_event(void *state_ptr, const jnet_route_event *event)
{
    mesh_state *s = (mesh_state *)state_ptr;

    if (s == NULL || event == NULL) {
        return JNET_ERR_INVALID;
    }
    s->now = event->now_ms;
    switch (event->kind) {
    case JNET_ROUTE_EV_LINK_UP: {
        mesh_link *link = mesh_link_find(s, event->link);
        size_t i;

        if (link == NULL) {
            for (i = 0u; i < MESH_MAX_LINKS; i++) {
                if (!s->links[i].used) {
                    link = &s->links[i];
                    break;
                }
            }
        }
        if (link == NULL) {
            return JNET_ERR_FULL;
        }
        memset(link, 0, sizeof(*link));
        link->used = 1;
        link->up = 1;
        link->id = event->link;
        link->peer = event->peer;
        link->latency_ms = event->metrics.latency_ms != 0u
                               ? event->metrics.latency_ms
                               : 1u;
        mesh_announce(s);
        return JNET_OK;
    }
    case JNET_ROUTE_EV_LINK_DOWN: {
        mesh_link *link = mesh_link_find(s, event->link);

        if (link != NULL) {
            memset(link, 0, sizeof(*link));
            mesh_announce(s);
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_LINK_METRICS: {
        mesh_link *link = mesh_link_find(s, event->link);
        uint32_t latency = event->metrics.latency_ms != 0u
                               ? event->metrics.latency_ms
                               : 1u;

        if (link != NULL && link->latency_ms != latency) {
            uint32_t diff = link->latency_ms > latency
                                ? link->latency_ms - latency
                                : latency - link->latency_ms;
            if (diff > s->cfg.latency_hysteresis_ms) {
                link->latency_ms = latency;
                mesh_announce(s);
            }
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_RECV:
        if (event->data == NULL || event->len < 2u ||
            event->data[0] != MESH_MAGIC) {
            return JNET_OK;
        }
        if (event->data[1] == MESH_FRAME_LSA) {
            mesh_handle_lsa(s, event->link, event->data, event->len);
        } else if (event->data[1] == MESH_FRAME_DATA) {
            mesh_handle_data(s, event->link, event->data, event->len);
        }
        return JNET_OK;
    case JNET_ROUTE_EV_SEND:
        if (event->data == NULL && event->len != 0u) {
            return JNET_ERR_INVALID;
        }
        return mesh_send_data(s, &event->dst, event->data, event->len);
    case JNET_ROUTE_EV_LOOKUP:
        return mesh_lookup(s, &event->dst, event->request_id);
    case JNET_ROUTE_EV_TICK: {
        jnet_time_ms interval = s->cfg.announce_interval_ms;
        jnet_time_ms timeout = interval * 6u;
        size_t i;
        int expired = 0;

        for (i = 0u; i < MESH_MAX_NODES; i++) {
            mesh_lsa *entry = &s->lsa[i];

            if (!entry->used || mesh_id_equal(&entry->origin, &s->self)) {
                continue;
            }
            if (s->now >= entry->updated &&
                s->now - entry->updated > timeout) {
                memset(entry, 0, sizeof(*entry));
                expired = 1;
            }
        }
        if (expired) {
            mesh_recompute(s);
        }
        if (s->last_announce == 0u ||
            (s->now >= s->last_announce &&
             s->now - s->last_announce >= interval)) {
            mesh_announce(s);
        }
        return JNET_OK;
    }
    default:
        return JNET_OK;
    }
}

static size_t mesh_map_snapshot(void *state_ptr, jnet_map_entry *out,
                                size_t max)
{
    mesh_state *s = (mesh_state *)state_ptr;
    size_t total = 0u;
    size_t written = 0u;
    size_t i;

    if (s == NULL) {
        return 0u;
    }
    total++;
    if (out != NULL && written < max) {
        memset(&out[written], 0, sizeof(out[written]));
        out[written].id = s->self;
        out[written].last_seen_ms = s->now;
        out[written].flags = JNET_MAP_FLAG_SELF;
        written++;
    }
    for (i = 0u; i < MESH_MAX_LINKS; i++) {
        mesh_link *link = &s->links[i];

        if (!link->used) {
            continue;
        }
        total++;
        if (out != NULL && written < max) {
            memset(&out[written], 0, sizeof(out[written]));
            out[written].id = link->peer;
            out[written].latency_ms = link->latency_ms;
            out[written].last_seen_ms = s->now;
            out[written].flags = JNET_MAP_FLAG_PEER |
                                 (link->up ? JNET_MAP_FLAG_UP : 0u);
            written++;
        }
    }
    return total;
}

static size_t mesh_route_snapshot(void *state_ptr, jnet_route_entry *out,
                                  size_t max)
{
    mesh_state *s = (mesh_state *)state_ptr;
    size_t total = 0u;
    size_t written = 0u;
    size_t i;

    if (s == NULL) {
        return 0u;
    }
    for (i = 0u; i < MESH_MAX_NODES; i++) {
        if (!s->routes[i].used) {
            continue;
        }
        total++;
        if (out != NULL && written < max) {
            out[written].dst = s->routes[i].dst;
            out[written].next = s->routes[i].next_hop;
            out[written].expires_ms = s->now + s->cfg.cache_ttl_ms;
            written++;
        }
    }
    return total;
}

static int mesh_has_route(void *state_ptr, const jnet_node_id *dst)
{
    mesh_state *s = (mesh_state *)state_ptr;

    if (s == NULL || dst == NULL) {
        return 0;
    }
    if (mesh_id_equal(dst, &s->self)) {
        return 1;
    }
    if (mesh_link_by_peer(s, dst) != NULL) {
        return 1;
    }
    return mesh_route_find(s, dst) != NULL;
}

static const jnet_route_algo_ops mesh_ops = {
    "mesh",
    JNET_ROUTE_ABI_VERSION,
    sizeof(mesh_state),
    mesh_init,
    mesh_fini,
    mesh_event,
    mesh_map_snapshot,
    mesh_route_snapshot,
    mesh_has_route
};

const jnet_route_algo_ops *jnet_route_algo_mesh(void)
{
    return &mesh_ops;
}
