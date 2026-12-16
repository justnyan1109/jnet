/*
 * Reference routing algorithm: a Yggdrasil-inspired spanning tree with
 * on-demand path lookup.
 *
 * This file is deliberately free of OS, crypto and threading dependencies.
 * It is a pure state machine driven by jnet_route_event and host callbacks.
 *
 * Improvements over a straight Yggdrasil clone (the wire format is our own):
 *   - node IDs are opaque, not tied to IPv6 addresses;
 *   - forwarding uses a full node-ID path, so an overlay can choose a
 *     different address family or no addresses at all;
 *   - a lookup reply carries the target's tree coordinates and the reverse
 *     path separately, which keeps lookup and forwarding independent;
 *   - parent hysteresis, metrics and cache invalidation are explicit policy
 *     points for future multipath/link-state experiments.
 */

#include "jnet/route.h"

#include <string.h>

#include "jnet/locator.h"
#include "jnet/bloom.h"

#ifdef JNET_DEBUG_TREE
#include <stdio.h>
#define TDBG(...) fprintf(stderr, __VA_ARGS__)
#else
#define TDBG(...) ((void)0)
#endif

#define TREE_MAX_LINKS          64u
#define TREE_MAX_DEPTH          32u
#define TREE_MAX_COORDS         TREE_MAX_DEPTH
#define TREE_MAX_ROUTE          64u
#define TREE_MAX_PATH           (2u * TREE_MAX_COORDS)
#define TREE_MAX_FRAME          67000u
#define TREE_MAX_PAYLOAD        65280u
#define TREE_MAX_CACHE          64u
#define TREE_MAX_PENDING_DATA   16u
#define TREE_MAX_PENDING_LOOKUP 16u
#define TREE_MAX_SEEN           128u
#define TREE_MAX_WAITERS        4u
#define TREE_VERSION            1u
#define TREE_HEADER_SIZE        8u
#define TREE_LOCATOR_MARKER     0xF0u

enum {
    TREE_MSG_ANNOUNCE = 1,
    TREE_MSG_LOOKUP = 2,
    TREE_MSG_REPLY = 3,
    TREE_MSG_DATA = 4,
    TREE_MSG_SRC_DATA = 5,
    TREE_MSG_BLOOM_DATA = 6
};

typedef struct tree_writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int ok;
} tree_writer;

typedef struct tree_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int ok;
} tree_reader;

typedef struct tree_announce {
    uint32_t seq;
    uint32_t root_seq;
    uint16_t count;
    jnet_node_id coords[TREE_MAX_COORDS];
    uint16_t bloom_len;
    uint8_t bloom[256];
} tree_announce;

typedef struct tree_link {
    jnet_link_id id;
    jnet_node_id peer;
    int up;

    int has_ann;
    uint32_t ann_seq;
    jnet_node_id ann_root;
    uint32_t ann_root_seq;
    uint16_t ann_count;
    jnet_node_id ann_coords[TREE_MAX_COORDS];
    uint16_t ann_bloom_len;
    uint8_t ann_bloom[256];
    jnet_time_ms ann_at;

    int is_parent;
    int is_child;
    jnet_link_metrics metrics;
} tree_link;

typedef struct tree_path_entry {
    int used;
    jnet_node_id dst;
    jnet_node_id path[TREE_MAX_PATH];
    uint16_t len;
    jnet_time_ms expires;
} tree_path_entry;

typedef struct tree_cache_entry {
    int used;
    jnet_node_id dst;
    jnet_node_id coords[TREE_MAX_COORDS];
    uint16_t count;
    jnet_time_ms expires;
} tree_cache_entry;

typedef struct tree_pending_data {
    int used;
    jnet_node_id dst;
    uint8_t *data;
    size_t len;
    jnet_time_ms expires;
} tree_pending_data;

typedef struct tree_pending_lookup {
    int used;
    jnet_node_id dst;
    uint64_t waiters[TREE_MAX_WAITERS];
    uint8_t waiter_count;
    jnet_time_ms expires;
} tree_pending_lookup;

typedef struct tree_seen_entry {
    int used;
    jnet_node_id origin;
    uint64_t request_id;
    jnet_time_ms expires;
} tree_seen_entry;

typedef struct tree_state {
    jnet_route_config cfg;
    jnet_route_host host;

    tree_link links[TREE_MAX_LINKS];
    size_t link_count;

    int has_root;
    jnet_node_id root;
    uint32_t root_seq;
    uint16_t depth;
    jnet_node_id coords[TREE_MAX_COORDS];
    uint16_t coord_count;

    int has_parent;
    jnet_link_id parent_link;
    jnet_time_ms parent_since;

    uint32_t ann_seq;
    jnet_time_ms last_announce;
    jnet_time_ms now;
    uint64_t request_counter;
    jnet_locator *locator;
    jnet_bloom subtree;
    jnet_time_ms last_bloom_rebuild;
    tree_path_entry paths[TREE_MAX_CACHE];

    tree_cache_entry cache[TREE_MAX_CACHE];
    tree_pending_data pending_data[TREE_MAX_PENDING_DATA];
    tree_pending_lookup pending_lookup[TREE_MAX_PENDING_LOOKUP];
    tree_seen_entry seen[TREE_MAX_SEEN];
    size_t seen_next;
} tree_state;

static void tree_recompute(tree_state *state);

static jnet_time_ms tree_age(jnet_time_ms now, jnet_time_ms then)
{
    return now >= then ? now - then : 0;
}

static void tw_u8(tree_writer *w, uint8_t v)
{
    if (!w->ok || w->len + 1 > w->cap) {
        w->ok = 0;
        return;
    }
    w->buf[w->len++] = v;
}

static void tw_u16(tree_writer *w, uint16_t v)
{
    tw_u8(w, (uint8_t)(v >> 8));
    tw_u8(w, (uint8_t)v);
}

static void tw_u32(tree_writer *w, uint32_t v)
{
    tw_u8(w, (uint8_t)(v >> 24));
    tw_u8(w, (uint8_t)(v >> 16));
    tw_u8(w, (uint8_t)(v >> 8));
    tw_u8(w, (uint8_t)v);
}

static void tw_u64(tree_writer *w, uint64_t v)
{
    tw_u32(w, (uint32_t)(v >> 32));
    tw_u32(w, (uint32_t)v);
}

static void tw_bytes(tree_writer *w, const void *data, size_t len)
{
    if (!w->ok || w->len > w->cap || len > w->cap - w->len) {
        w->ok = 0;
        return;
    }
    if (len != 0) {
        memcpy(w->buf + w->len, data, len);
    }
    w->len += len;
}

static void tw_node(tree_writer *w, const jnet_node_id *id)
{
    tw_bytes(w, id->bytes, JNET_NODE_ID_SIZE);
}

static uint8_t tr_u8(tree_reader *r)
{
    if (!r->ok || r->pos >= r->len) {
        r->ok = 0;
        return 0;
    }
    return r->buf[r->pos++];
}

static uint16_t tr_u16(tree_reader *r)
{
    uint16_t hi = tr_u8(r);
    uint16_t lo = tr_u8(r);
    return (uint16_t)((hi << 8) | lo);
}

static uint32_t tr_u32(tree_reader *r)
{
    uint32_t a = tr_u8(r);
    uint32_t b = tr_u8(r);
    uint32_t c = tr_u8(r);
    uint32_t d = tr_u8(r);
    return (a << 24) | (b << 16) | (c << 8) | d;
}

static uint64_t tr_u64(tree_reader *r)
{
    uint64_t hi = tr_u32(r);
    uint64_t lo = tr_u32(r);
    return (hi << 32) | lo;
}

static const uint8_t *tr_bytes(tree_reader *r, size_t len)
{
    const uint8_t *p;

    if (!r->ok || r->pos > r->len || len > r->len - r->pos) {
        r->ok = 0;
        return NULL;
    }
    p = r->buf + r->pos;
    r->pos += len;
    return p;
}

static jnet_node_id tr_node(tree_reader *r)
{
    jnet_node_id id;
    const uint8_t *p = tr_bytes(r, JNET_NODE_ID_SIZE);

    if (p == NULL) {
        memset(id.bytes, 0, sizeof(id.bytes));
    } else {
        memcpy(id.bytes, p, sizeof(id.bytes));
    }
    return id;
}

static size_t tree_frame_build(uint8_t type, const uint8_t *body, size_t body_len,
                               uint8_t *out, size_t cap)
{
    if (body_len + TREE_HEADER_SIZE > cap) {
        return 0;
    }
    out[0] = type;
    out[1] = TREE_VERSION;
    out[2] = 0;
    out[3] = 0;
    out[4] = (uint8_t)(body_len >> 24);
    out[5] = (uint8_t)(body_len >> 16);
    out[6] = (uint8_t)(body_len >> 8);
    out[7] = (uint8_t)body_len;
    if (body_len != 0) {
        memcpy(out + TREE_HEADER_SIZE, body, body_len);
    }
    return body_len + TREE_HEADER_SIZE;
}

static int tree_frame_parse(const uint8_t *data, size_t len,
                            uint8_t *type, const uint8_t **body, size_t *body_len)
{
    uint32_t n;

    if (data == NULL || len < TREE_HEADER_SIZE) {
        return 0;
    }
    if (data[0] == 0 || data[1] != TREE_VERSION) {
        return 0;
    }
    n = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
        ((uint32_t)data[6] << 8) | (uint32_t)data[7];
    if ((size_t)n != len - TREE_HEADER_SIZE) {
        return 0;
    }
    *type = data[0];
    *body = data + TREE_HEADER_SIZE;
    *body_len = n;
    return 1;
}

static int tree_coords_valid(const jnet_node_id *coords, size_t count)
{
    size_t i;
    size_t j;

    if (count == 0 || count > TREE_MAX_COORDS) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        for (j = i + 1; j < count; ++j) {
            if (jnet_node_id_equal(&coords[i], &coords[j])) {
                return 0;
            }
        }
    }
    return 1;
}

static int tree_coords_contains(const jnet_node_id *coords, size_t count,
                                const jnet_node_id *id)
{
    size_t i;
    for (i = 0; i < count; ++i) {
        if (jnet_node_id_equal(&coords[i], id)) {
            return 1;
        }
    }
    return 0;
}

static int tree_coords_prefix(const jnet_node_id *prefix, size_t prefix_count,
                              const jnet_node_id *full, size_t full_count)
{
    if (prefix_count > full_count) {
        return 0;
    }
    return memcmp(prefix, full, prefix_count * sizeof(jnet_node_id)) == 0;
}

static size_t tree_build_path(const jnet_node_id *self, size_t self_count,
                              const jnet_node_id *dst, size_t dst_count,
                              jnet_node_id *out, size_t cap)
{
    size_t lcp = 0;
    size_t n = 0;
    size_t i;
    int j;

    while (lcp < self_count && lcp < dst_count &&
           jnet_node_id_equal(&self[lcp], &dst[lcp])) {
        ++lcp;
    }
    if (lcp == 0 || n >= cap) {
        return 0;
    }

    out[n++] = self[self_count - 1];
    for (j = (int)self_count - 2; j >= (int)lcp - 1; --j) {
        if (n >= cap) {
            return 0;
        }
        out[n++] = self[j];
    }
    for (i = lcp; i < dst_count; ++i) {
        if (n >= cap) {
            return 0;
        }
        out[n++] = dst[i];
    }
    return n;
}

static tree_link *tree_link_by_id(tree_state *state, jnet_link_id id)
{
    size_t i;
    for (i = 0; i < state->link_count; ++i) {
        if (state->links[i].id == id) {
            return &state->links[i];
        }
    }
    return NULL;
}

static tree_link *tree_link_by_peer(tree_state *state, const jnet_node_id *peer)
{
    size_t i;
    for (i = 0; i < state->link_count; ++i) {
        if (state->links[i].up && jnet_node_id_equal(&state->links[i].peer, peer)) {
            return &state->links[i];
        }
    }
    return NULL;
}

static void tree_send_frame(tree_state *state, jnet_link_id link,
                            const uint8_t *frame, size_t len)
{
    if (frame == NULL || len == 0 || link == JNET_LINK_NONE) {
        return;
    }
    state->host.send(state->host.ctx, link, frame, len);
}

static size_t tree_build_announce(tree_state *state, uint8_t *out, size_t cap)
{
    uint8_t body[TREE_MAX_FRAME];
    tree_writer w;
    size_t i;

    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    tw_u32(&w, state->ann_seq);
    tw_u32(&w, state->root_seq);
    tw_u16(&w, state->coord_count);
    for (i = 0; i < state->coord_count; ++i) {
        tw_node(&w, &state->coords[i]);
    }
    tw_u16(&w, (uint16_t)state->subtree.bytes);
    tw_bytes(&w, state->subtree.bits, state->subtree.bytes);
    if (!w.ok) {
        return 0;
    }
    return tree_frame_build(TREE_MSG_ANNOUNCE, body, w.len, out, cap);
}

static void tree_announce_all(tree_state *state)
{
    uint8_t frame[TREE_MAX_FRAME];
    size_t frame_len;
    size_t i;

    frame_len = tree_build_announce(state, frame, sizeof(frame));
    if (frame_len == 0) {
        return;
    }
    for (i = 0; i < state->link_count; ++i) {
        if (state->links[i].up) {
            tree_send_frame(state, state->links[i].id, frame, frame_len);
        }
    }
    state->last_announce = state->now;
}

static void tree_announce_link(tree_state *state, tree_link *link)
{
    uint8_t frame[TREE_MAX_FRAME];
    size_t frame_len;

    if (link == NULL || !link->up) {
        return;
    }
    frame_len = tree_build_announce(state, frame, sizeof(frame));
    if (frame_len != 0) {
        tree_send_frame(state, link->id, frame, frame_len);
    }
}

static void tree_invalidate_cache(tree_state *state)
{
    size_t i;
    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        state->cache[i].used = 0;
    }
}

static tree_cache_entry *tree_cache_find(tree_state *state, const jnet_node_id *dst)
{
    size_t i;
    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        tree_cache_entry *c = &state->cache[i];
        if (!c->used) {
            continue;
        }
        if (c->expires <= state->now) {
            c->used = 0;
            continue;
        }
        if (jnet_node_id_equal(&c->dst, dst)) {
            return c;
        }
    }
    return NULL;
}

static void tree_cache_put(tree_state *state, const jnet_node_id *dst,
                           const jnet_node_id *coords, size_t count)
{
    size_t i;
    tree_cache_entry *slot = NULL;

    if (count == 0 || count > TREE_MAX_COORDS) {
        return;
    }
    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        tree_cache_entry *c = &state->cache[i];
        if (c->used && jnet_node_id_equal(&c->dst, dst)) {
            slot = c;
            break;
        }
        if (!c->used || c->expires <= state->now) {
            if (slot == NULL) {
                slot = c;
            }
        }
    }
    if (slot == NULL) {
        slot = &state->cache[0];
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->count = (uint16_t)count;
    memcpy(slot->coords, coords, count * sizeof(jnet_node_id));
    slot->expires = state->now + state->cfg.cache_ttl_ms;
}

static tree_path_entry *tree_path_find(tree_state *state,
                                       const jnet_node_id *dst)
{
    size_t i;
    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        tree_path_entry *p = &state->paths[i];
        if (!p->used) {
            continue;
        }
        if (p->expires <= state->now) {
            p->used = 0;
            continue;
        }
        if (jnet_node_id_equal(&p->dst, dst)) {
            return p;
        }
    }
    return NULL;
}

static void tree_path_put(tree_state *state, const jnet_node_id *dst,
                          const jnet_node_id *path, size_t len)
{
    size_t i;
    tree_path_entry *slot = NULL;

    if (len == 0 || len > TREE_MAX_PATH) {
        return;
    }
    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        if (state->paths[i].used && jnet_node_id_equal(&state->paths[i].dst, dst)) {
            slot = &state->paths[i];
            break;
        }
        if (!state->paths[i].used || state->paths[i].expires <= state->now) {
            if (slot == NULL) {
                slot = &state->paths[i];
            }
        }
    }
    if (slot == NULL) {
        slot = &state->paths[0];
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->len = (uint16_t)len;
    memcpy(slot->path, path, len * sizeof(jnet_node_id));
    slot->expires = state->now + state->cfg.cache_ttl_ms;
}

static void tree_path_invalidate(tree_state *state)
{
    size_t i;
    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        state->paths[i].used = 0;
    }
}

static int tree_link_bloom_has(tree_link *link,
                               const jnet_node_id *dst)
{
    jnet_bloom b;
    if (link->ann_bloom_len == 0) {
        return 0;
    }
    b.bits = link->ann_bloom;
    b.bytes = link->ann_bloom_len;
    b.hashes = 4;
    return jnet_bloom_test(&b, dst->bytes, JNET_NODE_ID_SIZE);
}

static size_t tree_build_bloom_data(const jnet_node_id *src,
                                    const jnet_node_id *dst,
                                    const uint8_t *payload, size_t payload_len,
                                    uint8_t ttl, uint8_t *out, size_t cap)
{
    uint8_t body[TREE_MAX_FRAME];
    tree_writer w;

    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    tw_u8(&w, ttl);
    tw_node(&w, src);
    tw_node(&w, dst);
    tw_bytes(&w, payload, payload_len);
    if (!w.ok) {
        return 0;
    }
    return tree_frame_build(TREE_MSG_BLOOM_DATA, body, w.len, out, cap);
}

static void tree_route_bloom(tree_state *state,
                             const jnet_node_id *src, const jnet_node_id *dst,
                             const uint8_t *payload, size_t payload_len,
                             uint8_t ttl, jnet_link_id incoming)
{
    jnet_link_id out_link = JNET_LINK_NONE;
    uint8_t frame[TREE_MAX_FRAME];
    size_t frame_len;
    size_t i;

    if (jnet_node_id_equal(dst, &state->cfg.self)) {
        if (payload_len != 0 && payload[0] == TREE_LOCATOR_MARKER &&
            state->locator != NULL) {
            jnet_route_event le;
            memset(&le, 0, sizeof(le));
            le.kind = JNET_ROUTE_EV_RECV;
            le.now_ms = state->now;
            le.link = incoming;
            le.data = payload + 1;
            le.len = payload_len - 1;
            (void)jnet_locator_event(state->locator, &le);
        } else {
            state->host.deliver(state->host.ctx, src, dst, payload, payload_len);
        }
        return;
    }
    if (ttl == 0) {
        return;
    }
    if (state->subtree.bits != NULL &&
        jnet_bloom_test(&state->subtree, dst->bytes, JNET_NODE_ID_SIZE)) {
        for (i = 0; i < state->link_count; ++i) {
            if (state->links[i].up && state->links[i].is_child &&
                tree_link_bloom_has(&state->links[i], dst)) {
                out_link = state->links[i].id;
                break;
            }
        }
    }
    if (out_link == JNET_LINK_NONE && state->has_parent) {
        out_link = state->parent_link;
    }
    if (out_link == JNET_LINK_NONE || out_link == incoming) {
        return;
    }
    frame_len = tree_build_bloom_data(src, dst, payload, payload_len,
                                      (uint8_t)(ttl - 1), frame, sizeof(frame));
    if (frame_len != 0) {
        tree_send_frame(state, out_link, frame, frame_len);
    }
}

static void tree_handle_bloom_data(tree_state *state, tree_link *in,
                                   const uint8_t *body, size_t body_len)
{
    tree_reader r;
    jnet_node_id src;
    jnet_node_id dst;
    const uint8_t *payload;
    uint8_t ttl;
    size_t payload_len;

    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    ttl = tr_u8(&r);
    src = tr_node(&r);
    dst = tr_node(&r);
    if (!r.ok) {
        return;
    }
    payload_len = r.len - r.pos;
    payload = tr_bytes(&r, payload_len);
    if (!r.ok) {
        return;
    }
    tree_route_bloom(state, &src, &dst, payload, payload_len, ttl, in->id);
}

static size_t tree_build_src_data(const jnet_node_id *src,
                                  const jnet_node_id *dst,
                                  const jnet_node_id *path, size_t count,
                                  const uint8_t *payload, size_t payload_len,
                                  uint8_t ttl, uint8_t *out, size_t cap)
{
    uint8_t body[TREE_MAX_FRAME];
    tree_writer w;
    size_t i;

    if (count == 0 || count > TREE_MAX_PATH) {
        return 0;
    }
    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    tw_u8(&w, ttl);
    tw_u8(&w, (uint8_t)count);
    tw_node(&w, src);
    tw_node(&w, dst);
    for (i = 0; i < count; ++i) {
        tw_node(&w, &path[i]);
    }
    tw_bytes(&w, payload, payload_len);
    if (!w.ok) {
        return 0;
    }
    return tree_frame_build(TREE_MSG_SRC_DATA, body, w.len, out, cap);
}

static void tree_route_src(tree_state *state,
                           const jnet_node_id *src, const jnet_node_id *dst,
                           const jnet_node_id *path, size_t count,
                           const uint8_t *payload, size_t payload_len,
                           uint8_t ttl, jnet_link_id incoming)
{
    size_t i;
    size_t idx = count;
    jnet_link_id out_link = JNET_LINK_NONE;
    uint8_t frame[TREE_MAX_FRAME];
    size_t frame_len;

    if (jnet_node_id_equal(dst, &state->cfg.self)) {
        state->host.deliver(state->host.ctx, src, dst, payload, payload_len);
        return;
    }
    if (ttl == 0) {
        return;
    }
    for (i = 0; i < count; ++i) {
        if (jnet_node_id_equal(&path[i], &state->cfg.self)) {
            idx = i;
            break;
        }
    }
    if (idx == count || idx + 1 >= count) {
        return;
    }
    {
        tree_link *next = tree_link_by_peer(state, &path[idx + 1]);
        if (next != NULL) {
            out_link = next->id;
        }
    }
    if (out_link == JNET_LINK_NONE || out_link == incoming) {
        return;
    }
    frame_len = tree_build_src_data(src, dst, path, count, payload,
                                    payload_len, (uint8_t)(ttl - 1),
                                    frame, sizeof(frame));
    if (frame_len != 0) {
        tree_send_frame(state, out_link, frame, frame_len);
    }
}

static void tree_send_src(tree_state *state, const jnet_node_id *dst,
                          tree_path_entry *path, const uint8_t *payload,
                          size_t len)
{
    tree_link *next;
    uint8_t frame[TREE_MAX_FRAME];
    size_t frame_len;

    if (path->len < 2 || !jnet_node_id_equal(&path->path[0], &state->cfg.self)) {
        return;
    }
    next = tree_link_by_peer(state, &path->path[1]);
    if (next == NULL) {
        return;
    }
    frame_len = tree_build_src_data(&state->cfg.self, dst,
                                    path->path, path->len, payload, len,
                                    state->cfg.max_hops, frame, sizeof(frame));
    if (frame_len != 0) {
        tree_send_frame(state, next->id, frame, frame_len);
    }
}

static void tree_handle_src_data(tree_state *state, tree_link *in,
                                 const uint8_t *body, size_t body_len)
{
    tree_reader r;
    jnet_node_id src;
    jnet_node_id dst;
    jnet_node_id path[TREE_MAX_PATH];
    const uint8_t *payload;
    uint8_t ttl;
    uint8_t count;
    size_t payload_len;
    size_t i;

    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    ttl = tr_u8(&r);
    count = tr_u8(&r);
    src = tr_node(&r);
    dst = tr_node(&r);
    if (!r.ok || count == 0 || count > TREE_MAX_PATH) {
        return;
    }
    for (i = 0; i < count; ++i) {
        path[i] = tr_node(&r);
    }
    if (!r.ok) {
        return;
    }
    payload_len = r.len - r.pos;
    payload = tr_bytes(&r, payload_len);
    if (!r.ok || !jnet_node_id_equal(&path[count - 1], &dst)) {
        return;
    }
    tree_route_src(state, &src, &dst, path, count, payload, payload_len,
                   ttl, in->id);
}

static void tree_emit_result(tree_state *state, const jnet_node_id *dst,
                             uint64_t request_id, jnet_status status,
                             const jnet_node_id *coords, size_t count)
{
    jnet_node_id path[TREE_MAX_PATH];
    size_t path_len;

    if (status != JNET_OK || coords == NULL || count == 0) {
        state->host.lookup_result(state->host.ctx, dst, request_id, status, NULL, 0);
        return;
    }
    if (!tree_coords_valid(coords, count) ||
        !jnet_node_id_equal(&coords[count - 1], dst) ||
        !jnet_node_id_equal(&coords[0], &state->coords[0])) {
        state->host.lookup_result(state->host.ctx, dst, request_id,
                                  JNET_ERR_NO_ROUTE, NULL, 0);
        return;
    }
    path_len = tree_build_path(state->coords, state->coord_count, coords, count,
                               path, TREE_MAX_PATH);
    if (path_len == 0) {
        state->host.lookup_result(state->host.ctx, dst, request_id,
                                  JNET_ERR_NO_ROUTE, NULL, 0);
        return;
    }
    state->host.lookup_result(state->host.ctx, dst, request_id,
                              JNET_OK, path, path_len);
}

static int tree_seen_test(tree_state *state, const jnet_node_id *origin,
                          uint64_t request_id)
{
    size_t i;
    for (i = 0; i < TREE_MAX_SEEN; ++i) {
        tree_seen_entry *e = &state->seen[i];
        if (!e->used) {
            continue;
        }
        if (e->expires <= state->now) {
            e->used = 0;
            continue;
        }
        if (e->request_id == request_id &&
            jnet_node_id_equal(&e->origin, origin)) {
            return 1;
        }
    }
    return 0;
}

static void tree_seen_put(tree_state *state, const jnet_node_id *origin,
                          uint64_t request_id)
{
    size_t i;
    tree_seen_entry *slot = NULL;

    for (i = 0; i < TREE_MAX_SEEN; ++i) {
        tree_seen_entry *e = &state->seen[i];
        if (!e->used || e->expires <= state->now) {
            slot = e;
            break;
        }
    }
    if (slot == NULL) {
        slot = &state->seen[state->seen_next];
        state->seen_next = (state->seen_next + 1) % TREE_MAX_SEEN;
    }
    slot->used = 1;
    slot->origin = *origin;
    slot->request_id = request_id;
    slot->expires = state->now + state->cfg.lookup_timeout_ms * 2;
}

static tree_pending_lookup *tree_pending_lookup_by_dst(tree_state *state,
                                                       const jnet_node_id *dst)
{
    size_t i;
    for (i = 0; i < TREE_MAX_PENDING_LOOKUP; ++i) {
        tree_pending_lookup *p = &state->pending_lookup[i];
        if (p->used && p->expires > state->now &&
            jnet_node_id_equal(&p->dst, dst)) {
            return p;
        }
    }
    return NULL;
}

static tree_pending_lookup *tree_pending_lookup_by_request(tree_state *state,
                                                           const jnet_node_id *dst,
                                                           uint64_t request_id)
{
    size_t i;
    size_t j;
    for (i = 0; i < TREE_MAX_PENDING_LOOKUP; ++i) {
        tree_pending_lookup *p = &state->pending_lookup[i];
        if (!p->used || p->expires <= state->now ||
            !jnet_node_id_equal(&p->dst, dst)) {
            continue;
        }
        for (j = 0; j < p->waiter_count; ++j) {
            if (p->waiters[j] == request_id) {
                return p;
            }
        }
    }
    return NULL;
}

static size_t tree_build_lookup(const jnet_node_id *origin,
                                const jnet_node_id *dst,
                                uint64_t request_id, uint8_t ttl,
                                const jnet_node_id *route, size_t route_len,
                                uint8_t *out, size_t cap)
{
    uint8_t body[TREE_MAX_FRAME];
    tree_writer w;
    size_t i;

    if (route_len == 0 || route_len > TREE_MAX_ROUTE) {
        return 0;
    }
    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    tw_u64(&w, request_id);
    tw_node(&w, origin);
    tw_node(&w, dst);
    tw_u8(&w, ttl);
    tw_u8(&w, (uint8_t)route_len);
    for (i = 0; i < route_len; ++i) {
        tw_node(&w, &route[i]);
    }
    if (!w.ok) {
        return 0;
    }
    return tree_frame_build(TREE_MSG_LOOKUP, body, w.len, out, cap);
}

static size_t tree_build_reply(const jnet_node_id *origin,
                               const jnet_node_id *dst,
                               uint64_t request_id, uint8_t cursor,
                               const jnet_node_id *route, size_t route_len,
                               const jnet_node_id *coords, size_t coord_count,
                               uint8_t *out, size_t cap)
{
    uint8_t body[TREE_MAX_FRAME];
    tree_writer w;
    size_t i;

    if (route_len == 0 || route_len > TREE_MAX_ROUTE ||
        coord_count == 0 || coord_count > TREE_MAX_COORDS ||
        cursor >= route_len) {
        return 0;
    }
    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    tw_u64(&w, request_id);
    tw_node(&w, origin);
    tw_node(&w, dst);
    tw_u8(&w, cursor);
    tw_u8(&w, (uint8_t)route_len);
    for (i = 0; i < route_len; ++i) {
        tw_node(&w, &route[i]);
    }
    tw_u8(&w, (uint8_t)coord_count);
    for (i = 0; i < coord_count; ++i) {
        tw_node(&w, &coords[i]);
    }
    if (!w.ok) {
        return 0;
    }
    return tree_frame_build(TREE_MSG_REPLY, body, w.len, out, cap);
}

static size_t tree_build_data(const jnet_node_id *src, const jnet_node_id *dst,
                              const jnet_node_id *coords, size_t count,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t ttl, uint8_t *out, size_t cap)
{
    uint8_t body[TREE_MAX_FRAME];
    tree_writer w;
    size_t i;

    if (count == 0 || count > TREE_MAX_COORDS) {
        return 0;
    }
    w.buf = body;
    w.cap = sizeof(body);
    w.len = 0;
    w.ok = 1;
    tw_u8(&w, ttl);
    tw_u8(&w, (uint8_t)count);
    tw_node(&w, src);
    tw_node(&w, dst);
    for (i = 0; i < count; ++i) {
        tw_node(&w, &coords[i]);
    }
    tw_bytes(&w, payload, payload_len);
    if (!w.ok) {
        return 0;
    }
    return tree_frame_build(TREE_MSG_DATA, body, w.len, out, cap);
}

static void tree_route_data(tree_state *state,
                            const jnet_node_id *src, const jnet_node_id *dst,
                            const jnet_node_id *coords, size_t count,
                            const uint8_t *payload, size_t payload_len,
                            uint8_t ttl, jnet_link_id incoming)
{
    jnet_link_id out_link = JNET_LINK_NONE;
    uint8_t frame[TREE_MAX_FRAME];
    size_t frame_len;

    if (jnet_node_id_equal(dst, &state->cfg.self)) {
        state->host.deliver(state->host.ctx, src, dst, payload, payload_len);
        return;
    }
    if (ttl == 0) {
        return;
    }

    if (state->coord_count <= count &&
        tree_coords_prefix(state->coords, state->coord_count, coords, count)) {
        if (state->coord_count < count) {
            tree_link *next = tree_link_by_peer(state, &coords[state->coord_count]);
            if (next != NULL) {
                out_link = next->id;
            }
        }
    } else if (state->has_parent) {
        out_link = state->parent_link;
    }

    if (out_link == JNET_LINK_NONE || out_link == incoming) {
        return;
    }
    frame_len = tree_build_data(src, dst, coords, count, payload, payload_len,
                                (uint8_t)(ttl - 1), frame, sizeof(frame));
    if (frame_len != 0) {
        tree_send_frame(state, out_link, frame, frame_len);
    }
}

static void tree_flush_pending_data(tree_state *state, const jnet_node_id *dst)
{
    tree_cache_entry *cache = tree_cache_find(state, dst);
    size_t i;

    if (cache == NULL) {
        return;
    }
    for (i = 0; i < TREE_MAX_PENDING_DATA; ++i) {
        tree_pending_data *p = &state->pending_data[i];
        if (!p->used || !jnet_node_id_equal(&p->dst, dst)) {
            continue;
        }
        tree_route_data(state, &state->cfg.self, dst,
                        cache->coords, cache->count,
                        p->data, p->len, state->cfg.max_hops,
                        JNET_LINK_NONE);
        state->host.alloc.free(state->host.alloc.ctx, p->data);
        p->data = NULL;
        p->used = 0;
    }
}

static jnet_status tree_lookup_start(tree_state *state,
                                     const jnet_node_id *dst,
                                     uint64_t request_id)
{
    jnet_node_id route[1];
    uint8_t frame[TREE_MAX_FRAME];
    tree_cache_entry *cache;
    tree_pending_lookup *pending;
    size_t frame_len;
    size_t i;

    if (state->locator != NULL) {
        jnet_route_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = JNET_ROUTE_EV_LOOKUP;
        ev.now_ms = state->now;
        ev.dst = *dst;
        ev.request_id = request_id;
        return jnet_locator_event(state->locator, &ev);
    }

    if (jnet_node_id_equal(dst, &state->cfg.self)) {
        tree_emit_result(state, dst, request_id, JNET_OK,
                         state->coords, state->coord_count);
        return JNET_OK;
    }

    cache = tree_cache_find(state, dst);
    if (cache != NULL) {
        TDBG("lookup cache hit self=%02x dst=%02x root=%02x\n",
             state->cfg.self.bytes[0], dst->bytes[0], cache->coords[0].bytes[0]);
        tree_emit_result(state, dst, request_id, JNET_OK,
                         cache->coords, cache->count);
        return JNET_OK;
    }
    TDBG("lookup start self=%02x dst=%02x req=%llu\n",
         state->cfg.self.bytes[0], dst->bytes[0],
         (unsigned long long)request_id);

    pending = tree_pending_lookup_by_dst(state, dst);
    if (pending != NULL) {
        if (pending->waiter_count >= TREE_MAX_WAITERS) {
            return JNET_ERR_FULL;
        }
        pending->waiters[pending->waiter_count++] = request_id;
        return JNET_OK;
    }

    for (i = 0; i < TREE_MAX_PENDING_LOOKUP; ++i) {
        if (!state->pending_lookup[i].used ||
            state->pending_lookup[i].expires <= state->now) {
            pending = &state->pending_lookup[i];
            break;
        }
    }
    if (pending == NULL) {
        return JNET_ERR_FULL;
    }

    pending->used = 1;
    pending->dst = *dst;
    pending->waiters[0] = request_id;
    pending->waiter_count = 1;
    pending->expires = state->now + state->cfg.lookup_timeout_ms;

    route[0] = state->cfg.self;
    tree_seen_put(state, &state->cfg.self, request_id);
    frame_len = tree_build_lookup(&state->cfg.self, dst, request_id,
                                  state->cfg.lookup_ttl, route, 1,
                                  frame, sizeof(frame));
    if (frame_len == 0) {
        pending->used = 0;
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < state->link_count; ++i) {
        if (state->links[i].up) {
            tree_send_frame(state, state->links[i].id, frame, frame_len);
        }
    }
    return JNET_OK;
}

static void tree_rebuild_subtree(tree_state *state)
{
    size_t i;
    size_t j;
    if (state->subtree.bits == NULL) {
        return;
    }
    jnet_bloom_clear(&state->subtree);
    jnet_bloom_add(&state->subtree, state->cfg.self.bytes, JNET_NODE_ID_SIZE);
    for (i = 0; i < state->link_count; ++i) {
        tree_link *link = &state->links[i];
        if (!link->up || !link->is_child || link->ann_bloom_len == 0) {
            continue;
        }
        for (j = 0; j < link->ann_bloom_len &&
                    j < state->subtree.bytes; ++j) {
            state->subtree.bits[j] |= link->ann_bloom[j];
        }
    }
    state->last_bloom_rebuild = state->now;
}

static void tree_handle_announce(tree_state *state, tree_link *link,
                                 const uint8_t *body, size_t body_len)
{
    tree_announce a;
    tree_reader r;
    size_t i;

    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    a.seq = tr_u32(&r);
    a.root_seq = tr_u32(&r);
    a.count = tr_u16(&r);
    if (!r.ok || a.count == 0 || a.count > TREE_MAX_COORDS ||
        a.count > state->cfg.max_depth) {
        return;
    }
    for (i = 0; i < a.count; ++i) {
        a.coords[i] = tr_node(&r);
    }
    a.bloom_len = tr_u16(&r);
    if (!r.ok || a.bloom_len > sizeof(a.bloom)) {
        return;
    }
    {
        const uint8_t *bloom = tr_bytes(&r, a.bloom_len);
        if (!r.ok || bloom == NULL) {
            return;
        }
        memcpy(a.bloom, bloom, a.bloom_len);
    }
    if (!r.ok || r.pos != r.len || !tree_coords_valid(a.coords, a.count)) {
        return;
    }
    if (!jnet_node_id_equal(&a.coords[a.count - 1], &link->peer)) {
        return;
    }
    link->has_ann = 1;
    link->ann_seq = a.seq;
    link->ann_root = a.coords[0];
    link->ann_root_seq = a.root_seq;
    link->ann_count = a.count;
    link->ann_bloom_len = a.bloom_len;
    memcpy(link->ann_bloom, a.bloom, a.bloom_len);
    memcpy(link->ann_coords, a.coords, a.count * sizeof(jnet_node_id));
    link->ann_at = state->now;
    link->is_child = (a.count == (uint16_t)(state->coord_count + 1) &&
                      tree_coords_prefix(state->coords, state->coord_count,
                                         a.coords, a.count));
    tree_rebuild_subtree(state);
    tree_recompute(state);
}

static void tree_handle_lookup(tree_state *state, tree_link *in,
                               const uint8_t *body, size_t body_len)
{
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id route[TREE_MAX_ROUTE];
    uint64_t request_id;
    uint8_t ttl;
    uint8_t route_len;
    tree_reader r;
    size_t i;
    size_t frame_len;
    uint8_t frame[TREE_MAX_FRAME];

    if (state->locator != NULL) {
        return;
    }

    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    request_id = tr_u64(&r);
    origin = tr_node(&r);
    dst = tr_node(&r);
    ttl = tr_u8(&r);
    route_len = tr_u8(&r);
    if (!r.ok || route_len == 0 || route_len > TREE_MAX_ROUTE) {
        return;
    }
    for (i = 0; i < route_len; ++i) {
        route[i] = tr_node(&r);
    }
    if (!r.ok || r.pos != r.len) {
        return;
    }
    TDBG("lookup self=%02x origin=%02x dst=%02x route_len=%u ttl=%u\n",
         state->cfg.self.bytes[0], origin.bytes[0], dst.bytes[0],
         (unsigned)route_len, (unsigned)ttl);
    if (!jnet_node_id_equal(&route[0], &origin) ||
        !jnet_node_id_equal(&route[route_len - 1], &in->peer)) {
        return;
    }
    if (tree_coords_contains(route, route_len, &state->cfg.self)) {
        return;
    }
    if (tree_seen_test(state, &origin, request_id)) {
        return;
    }
    tree_seen_put(state, &origin, request_id);

    if (jnet_node_id_equal(&state->cfg.self, &dst)) {
        jnet_node_id coords[TREE_MAX_COORDS];

        if (route_len >= TREE_MAX_ROUTE) {
            return;
        }
        route[route_len++] = state->cfg.self;
        memcpy(coords, state->coords, state->coord_count * sizeof(jnet_node_id));
        TDBG("lookup target self=%02x route_len=%u cursor=%u\n",
             state->cfg.self.bytes[0], (unsigned)route_len,
             (unsigned)(route_len - 2));
        frame_len = tree_build_reply(&origin, &dst, request_id,
                                     (uint8_t)(route_len - 2),
                                     route, route_len,
                                     coords, state->coord_count,
                                     frame, sizeof(frame));
        if (frame_len != 0) {
            tree_link *next = tree_link_by_peer(state, &route[route_len - 2]);
            if (next != NULL) {
                tree_send_frame(state, next->id, frame, frame_len);
            }
        }
        return;
    }

    if (ttl <= 1) {
        return;
    }
    if (route_len >= TREE_MAX_ROUTE) {
        return;
    }
    route[route_len++] = state->cfg.self;
    frame_len = tree_build_lookup(&origin, &dst, request_id,
                                  (uint8_t)(ttl - 1),
                                  route, route_len, frame, sizeof(frame));
    if (frame_len == 0) {
        return;
    }
    if (state->subtree.bits != NULL &&
        !jnet_bloom_test(&state->subtree, dst.bytes, JNET_NODE_ID_SIZE)) {
        /* Destination is not in this subtree: only go up. */
        if (state->has_parent) {
            tree_link *parent = tree_link_by_id(state, state->parent_link);
            if (parent != NULL && parent->up && parent->id != in->id) {
                tree_send_frame(state, parent->id, frame, frame_len);
            }
        }
        return;
    }
    for (i = 0; i < state->link_count; ++i) {
        if (state->links[i].up && state->links[i].id != in->id) {
            tree_send_frame(state, state->links[i].id, frame, frame_len);
        }
    }
}

static void tree_handle_reply(tree_state *state, tree_link *in,
                              const uint8_t *body, size_t body_len)
{
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id route[TREE_MAX_ROUTE];
    jnet_node_id coords[TREE_MAX_COORDS];
    uint64_t request_id;
    uint8_t cursor;
    uint8_t route_len;
    uint8_t coord_count;
    tree_reader r;
    size_t i;
    size_t frame_len;
    uint8_t frame[TREE_MAX_FRAME];

    if (state->locator != NULL) {
        return;
    }

    (void)in;
    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    request_id = tr_u64(&r);
    origin = tr_node(&r);
    dst = tr_node(&r);
    cursor = tr_u8(&r);
    route_len = tr_u8(&r);
    if (!r.ok || route_len == 0 || route_len > TREE_MAX_ROUTE ||
        cursor >= route_len) {
        return;
    }
    for (i = 0; i < route_len; ++i) {
        route[i] = tr_node(&r);
    }
    coord_count = tr_u8(&r);
    if (!r.ok || coord_count == 0 || coord_count > TREE_MAX_COORDS) {
        return;
    }
    for (i = 0; i < coord_count; ++i) {
        coords[i] = tr_node(&r);
    }
    if (!r.ok || r.pos != r.len ||
        !tree_coords_valid(coords, coord_count) ||
        !jnet_node_id_equal(&coords[coord_count - 1], &dst) ||
        !jnet_node_id_equal(&route[cursor], &state->cfg.self)) {
        TDBG("reply drop self=%02x validation cursor=%u len=%u\n",
             state->cfg.self.bytes[0], (unsigned)cursor, (unsigned)route_len);
        return;
    }
    TDBG("reply self=%02x origin=%02x dst=%02x cursor=%u len=%u coord0=%02x\n",
         state->cfg.self.bytes[0], origin.bytes[0], dst.bytes[0],
         (unsigned)cursor, (unsigned)route_len, coords[0].bytes[0]);

    if (cursor == 0) {
        tree_pending_lookup *pending;

        TDBG("reply source self=%02x origin=%02x dst=%02x req=%llu coord0=%02x root0=%02x\n",
             state->cfg.self.bytes[0], origin.bytes[0], dst.bytes[0],
             (unsigned long long)request_id, coords[0].bytes[0],
             state->coords[0].bytes[0]);
        if (!jnet_node_id_equal(&origin, &state->cfg.self) ||
            !jnet_node_id_equal(&coords[0], &state->coords[0])) {
            TDBG("reply source drop identity/root\n");
            return;
        }
        pending = tree_pending_lookup_by_request(state, &dst, request_id);
        if (pending == NULL) {
            TDBG("reply source drop pending\n");
            return;
        }
        tree_cache_put(state, &dst, coords, coord_count);
        for (i = 0; i < pending->waiter_count; ++i) {
            tree_emit_result(state, &dst, pending->waiters[i], JNET_OK,
                             coords, coord_count);
        }
        pending->used = 0;
        tree_flush_pending_data(state, &dst);
        return;
    }

    frame_len = tree_build_reply(&origin, &dst, request_id,
                                 (uint8_t)(cursor - 1),
                                 route, route_len, coords, coord_count,
                                 frame, sizeof(frame));
    if (frame_len != 0) {
        tree_link *next = tree_link_by_peer(state, &route[cursor - 1]);
        if (next != NULL) {
            tree_send_frame(state, next->id, frame, frame_len);
        }
    }
}

static void tree_handle_data(tree_state *state, tree_link *in,
                             const uint8_t *body, size_t body_len)
{
    jnet_node_id src;
    jnet_node_id dst;
    jnet_node_id coords[TREE_MAX_COORDS];
    const uint8_t *payload;
    tree_reader r;
    uint8_t ttl;
    uint8_t count;
    size_t payload_len;
    size_t i;

    r.buf = body;
    r.len = body_len;
    r.pos = 0;
    r.ok = 1;
    ttl = tr_u8(&r);
    count = tr_u8(&r);
    src = tr_node(&r);
    dst = tr_node(&r);
    if (!r.ok || count == 0 || count > TREE_MAX_COORDS ||
        count > state->cfg.max_depth) {
        return;
    }
    for (i = 0; i < count; ++i) {
        coords[i] = tr_node(&r);
    }
    if (!r.ok || !tree_coords_valid(coords, count) ||
        !jnet_node_id_equal(&coords[count - 1], &dst)) {
        return;
    }
    payload_len = r.len - r.pos;
    payload = tr_bytes(&r, payload_len);
    if (!r.ok || payload_len > state->cfg.max_payload) {
        return;
    }
    tree_route_data(state, &src, &dst, coords, count, payload, payload_len,
                    ttl, in->id);
}

static jnet_status tree_on_recv(tree_state *state, const jnet_route_event *event)
{
    tree_link *link;
    uint8_t type;
    const uint8_t *body;
    size_t body_len;

    link = tree_link_by_id(state, event->link);
    if (link == NULL || !link->up) {
        return JNET_ERR_NOT_FOUND;
    }
    if (event->data == NULL && event->len != 0) {
        return JNET_ERR_INVALID;
    }
    if (!tree_frame_parse(event->data, event->len, &type, &body, &body_len)) {
        return JNET_ERR_PROTOCOL;
    }
    switch (type) {
    case TREE_MSG_ANNOUNCE:
        tree_handle_announce(state, link, body, body_len);
        return JNET_OK;
    case TREE_MSG_LOOKUP:
        tree_handle_lookup(state, link, body, body_len);
        return JNET_OK;
    case TREE_MSG_REPLY:
        tree_handle_reply(state, link, body, body_len);
        return JNET_OK;
    case TREE_MSG_DATA:
        tree_handle_data(state, link, body, body_len);
        return JNET_OK;
    case TREE_MSG_SRC_DATA:
        tree_handle_src_data(state, link, body, body_len);
        return JNET_OK;
    case TREE_MSG_BLOOM_DATA:
        tree_handle_bloom_data(state, link, body, body_len);
        return JNET_OK;
    default:
        return JNET_ERR_PROTOCOL;
    }
}

static jnet_status tree_on_send(tree_state *state, const jnet_route_event *event)
{
    tree_cache_entry *cache;
    tree_path_entry *path = NULL;
    tree_pending_data *pending = NULL;
    jnet_status status;
    size_t i;

    if (event->data == NULL && event->len != 0) {
        return JNET_ERR_INVALID;
    }
    if (event->len > state->cfg.max_payload || event->len > TREE_MAX_PAYLOAD) {
        return JNET_ERR_LIMIT;
    }
    if (jnet_node_id_equal(&event->dst, &state->cfg.self)) {
        state->host.deliver(state->host.ctx, &state->cfg.self, &event->dst,
                            event->data, event->len);
        return JNET_OK;
    }
    if (state->cfg.use_bloom_data) {
        tree_route_bloom(state, &state->cfg.self, &event->dst,
                         event->data, event->len, state->cfg.max_hops,
                         JNET_LINK_NONE);
        return JNET_OK;
    }

    if (state->locator != NULL) {
        path = tree_path_find(state, &event->dst);
        if (path != NULL && path->len >= 2) {
            tree_send_src(state, &event->dst, path, event->data, event->len);
            return JNET_OK;
        }
    } else {
        cache = tree_cache_find(state, &event->dst);
        if (cache != NULL) {
            tree_route_data(state, &state->cfg.self, &event->dst,
                            cache->coords, cache->count,
                            event->data, event->len, state->cfg.max_hops,
                            JNET_LINK_NONE);
            return JNET_OK;
        }
    }

    for (i = 0; i < TREE_MAX_PENDING_DATA; ++i) {
        tree_pending_data *slot = &state->pending_data[i];

        if (!slot->used) {
            pending = slot;
            break;
        }
        if (slot->expires <= state->now) {
            state->host.alloc.free(state->host.alloc.ctx, slot->data);
            slot->data = NULL;
            slot->used = 0;
            pending = slot;
            break;
        }
    }
    if (pending == NULL) {
        return JNET_ERR_FULL;
    }
    pending->data = (uint8_t *)state->host.alloc.alloc(state->host.alloc.ctx,
                                                       event->len == 0 ? 1 : event->len);
    if (pending->data == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (event->len != 0) {
        memcpy(pending->data, event->data, event->len);
    }
    pending->used = 1;
    pending->dst = event->dst;
    pending->len = event->len;
    pending->expires = state->now + state->cfg.pending_ttl_ms;

    status = tree_lookup_start(state, &event->dst, state->request_counter++);
    if (status != JNET_OK) {
        state->host.alloc.free(state->host.alloc.ctx, pending->data);
        pending->data = NULL;
        pending->used = 0;
        return status;
    }
    return JNET_OK;
}

static jnet_status tree_link_up(tree_state *state, const jnet_route_event *event)
{
    tree_link *link;

    link = tree_link_by_id(state, event->link);
    if (link != NULL && link->up) {
        link->metrics = event->metrics;
        if (!jnet_node_id_equal(&link->peer, &event->peer)) {
            link->peer = event->peer;
            link->has_ann = 0;
            link->is_parent = 0;
            link->is_child = 0;
        }
        tree_recompute(state);
        return JNET_OK;
    }

    if (link == NULL) {
        if (state->link_count >= state->cfg.max_links ||
            state->link_count >= TREE_MAX_LINKS) {
            return JNET_ERR_FULL;
        }
        link = &state->links[state->link_count++];
        memset(link, 0, sizeof(*link));
        link->id = event->link;
    }

    link->up = 1;
    link->peer = event->peer;
    link->metrics = event->metrics;
    link->has_ann = 0;
    link->is_parent = 0;
    link->is_child = 0;
    tree_announce_link(state, link);
    tree_recompute(state);
    return JNET_OK;
}

static jnet_status tree_link_down(tree_state *state, const jnet_route_event *event)
{
    tree_link *link = tree_link_by_id(state, event->link);

    if (link == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    link->up = 0;
    link->has_ann = 0;
    link->is_parent = 0;
    link->is_child = 0;
    if (state->locator != NULL) {
        tree_path_invalidate(state);
    }
    tree_rebuild_subtree(state);
    TDBG("link_down self=%02x link=%u had_parent=%d\n",
         state->cfg.self.bytes[0], (unsigned)link->id,
         state->has_parent && state->parent_link == link->id);
    tree_recompute(state);
    return JNET_OK;
}

static jnet_status tree_link_metrics(tree_state *state, const jnet_route_event *event)
{
    tree_link *link = tree_link_by_id(state, event->link);

    if (link == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    link->metrics = event->metrics;
    tree_recompute(state);
    return JNET_OK;
}

static void tree_expire(tree_state *state)
{
    size_t i;
    size_t j;

    for (i = 0; i < TREE_MAX_CACHE; ++i) {
        if (state->cache[i].used && state->cache[i].expires <= state->now) {
            state->cache[i].used = 0;
        }
        if (state->paths[i].used && state->paths[i].expires <= state->now) {
            state->paths[i].used = 0;
        }
    }
    for (i = 0; i < TREE_MAX_PENDING_DATA; ++i) {
        tree_pending_data *p = &state->pending_data[i];
        if (p->used && p->expires <= state->now) {
            state->host.alloc.free(state->host.alloc.ctx, p->data);
            p->data = NULL;
            p->used = 0;
        }
    }
    for (i = 0; i < TREE_MAX_PENDING_LOOKUP; ++i) {
        tree_pending_lookup *p = &state->pending_lookup[i];
        if (p->used && p->expires <= state->now) {
            for (j = 0; j < p->waiter_count; ++j) {
                tree_emit_result(state, &p->dst, p->waiters[j],
                                 JNET_ERR_TIMEOUT, NULL, 0);
            }
            p->used = 0;
        }
    }
    for (i = 0; i < TREE_MAX_SEEN; ++i) {
        if (state->seen[i].used && state->seen[i].expires <= state->now) {
            state->seen[i].used = 0;
        }
    }
}

static void tree_tick(tree_state *state)
{
    if (state->has_parent) {
        tree_link *parent = tree_link_by_id(state, state->parent_link);
        if (parent == NULL || !parent->up ||
            tree_age(state->now, parent->ann_at) > state->cfg.parent_timeout_ms) {
            /* Keep has_parent until recompute: if no candidate exists it must
             * turn this node into a root instead of silently keeping stale
             * coordinates. */
            tree_recompute(state);
        }
    }
    if (tree_age(state->now, state->last_announce) >= state->cfg.announce_interval_ms) {
        tree_announce_all(state);
    }
    if (tree_age(state->now, state->last_bloom_rebuild) >=
        state->cfg.announce_interval_ms) {
        tree_rebuild_subtree(state);
    }
    tree_expire(state);
}

static int tree_candidate_ok(tree_state *state, tree_link *link)
{
    if (!link->up || !link->has_ann) {
        return 0;
    }
    if (link->ann_count == 0 || link->ann_count >= state->cfg.max_depth) {
        return 0;
    }
    if (tree_age(state->now, link->ann_at) > state->cfg.parent_timeout_ms) {
        return 0;
    }
    if (!tree_coords_valid(link->ann_coords, link->ann_count)) {
        return 0;
    }
    if (!jnet_node_id_equal(&link->ann_coords[link->ann_count - 1], &link->peer)) {
        return 0;
    }
    if (tree_coords_contains(link->ann_coords, link->ann_count,
                             &state->cfg.self)) {
        return 0;
    }
    return 1;
}

static int tree_candidate_better(const tree_link *a, const tree_link *b)
{
    int cmp;

    if (a->ann_root_seq != b->ann_root_seq) {
        return a->ann_root_seq > b->ann_root_seq;
    }
    cmp = jnet_node_id_cmp(&a->ann_root, &b->ann_root);
    if (cmp != 0) {
        return cmp < 0;
    }
    if (a->ann_count != b->ann_count) {
        return a->ann_count < b->ann_count;
    }
    if (a->metrics.latency_ms != b->metrics.latency_ms) {
        return a->metrics.latency_ms < b->metrics.latency_ms;
    }
    return a->id < b->id;
}

static void tree_adopt(tree_state *state, tree_link *link)
{
    size_t count = link->ann_count;
    int changed;
    int parent_changed;
    size_t i;

    if (count == 0 || count + 1 > state->cfg.max_depth) {
        return;
    }
    parent_changed = !state->has_parent || state->parent_link != link->id;
    changed = parent_changed ||              !jnet_node_id_equal(&state->root, &link->ann_root) ||
              state->root_seq != link->ann_root_seq ||
              state->coord_count != (uint16_t)(count + 1) ||
              memcmp(state->coords, link->ann_coords,
                     count * sizeof(jnet_node_id)) != 0;

    state->has_parent = 1;
    state->has_root = 1;
    state->parent_link = link->id;
    if (parent_changed) {
        state->parent_since = state->now;
    }
    state->root = link->ann_root;
    state->root_seq = link->ann_root_seq;
    state->coord_count = (uint16_t)(count + 1);
    memcpy(state->coords, link->ann_coords, count * sizeof(jnet_node_id));
    state->coords[count] = state->cfg.self;
    state->depth = (uint16_t)count;

    for (i = 0; i < state->link_count; ++i) {
        state->links[i].is_parent = (&state->links[i] == link);
    }
    link->is_child = 0;

    if (changed) {
        ++state->ann_seq;
        tree_invalidate_cache(state);
        TDBG("adopt self=%02x parent=%02x root=%02x count=%u seq=%u\n",
             state->cfg.self.bytes[0], link->peer.bytes[0],
             state->root.bytes[0], (unsigned)state->coord_count,
             (unsigned)state->root_seq);
        if (state->host.parent_changed != NULL) {
            state->host.parent_changed(state->host.ctx, link->id, &link->peer);
        }
        tree_announce_all(state);
    }
}

static void tree_become_root(tree_state *state)
{
    int was_root = !state->has_parent && state->has_root &&
                   jnet_node_id_equal(&state->root, &state->cfg.self);
    size_t i;

    if (!was_root) {
        if (state->cfg.root_seq_bump) {
            state->root_seq = state->root_seq + 1;
            if (state->root_seq == 0) {
                state->root_seq = 1;
            }
        }
        ++state->ann_seq;
        tree_invalidate_cache(state);
        TDBG("become_root self=%02x seq=%u\n",
             state->cfg.self.bytes[0], (unsigned)state->root_seq);
    }

    state->has_parent = 0;
    state->parent_link = JNET_LINK_NONE;
    state->parent_since = state->now;
    state->has_root = 1;
    state->root = state->cfg.self;
    state->coord_count = 1;
    state->coords[0] = state->cfg.self;
    state->depth = 0;
    for (i = 0; i < state->link_count; ++i) {
        state->links[i].is_parent = 0;
    }

    if (!was_root) {
        if (state->host.parent_changed != NULL) {
            state->host.parent_changed(state->host.ctx, JNET_LINK_NONE, NULL);
        }
        tree_announce_all(state);
    }
}

static int tree_switch_allowed(tree_state *state,
                               const tree_link *best,
                               const tree_link *current)
{
    int better_root;

    if (current == NULL) {
        return 1;
    }
    better_root = best->ann_root_seq > current->ann_root_seq ||
                  (best->ann_root_seq == current->ann_root_seq &&
                   jnet_node_id_cmp(&best->ann_root, &current->ann_root) < 0);
    if (better_root) {
        return 1;
    }
    if (!jnet_node_id_equal(&best->ann_root, &current->ann_root)) {
        return 0;
    }
    /* A shorter tree path is always worth taking. */
    if (best->ann_count < current->ann_count) {
        return 1;
    }
    if (tree_age(state->now, state->parent_since) < state->cfg.parent_hold_ms) {
        return 0;
    }
    if (best->metrics.latency_ms + state->cfg.latency_hysteresis_ms <
        current->metrics.latency_ms) {
        return 1;
    }
    return 0;
}

static void tree_recompute(tree_state *state)
{
    tree_link *current = NULL;
    tree_link *best = NULL;
    size_t i;

    if (state->has_parent) {
        current = tree_link_by_id(state, state->parent_link);
        if (current != NULL && !tree_candidate_ok(state, current)) {
            current = NULL;
        }
    }
    for (i = 0; i < state->link_count; ++i) {
        tree_link *link = &state->links[i];
        if (!tree_candidate_ok(state, link)) {
            continue;
        }
        if (best == NULL || tree_candidate_better(link, best)) {
            best = link;
        }
    }

    if (best == NULL) {
        if (state->has_parent || !state->has_root) {
            tree_become_root(state);
        }
        return;
    }

    if (!state->has_parent) {
        int better = best->ann_root_seq > state->root_seq ||
                     (best->ann_root_seq == state->root_seq &&
                      jnet_node_id_cmp(&best->ann_root, &state->root) < 0);
        if (!better) {
            return;
        }
    }

    if (current != NULL && best != current &&
        !tree_switch_allowed(state, best, current)) {
        best = current;
    }
    tree_adopt(state, best);
}
#define TREE_LOCATOR_MARKER 0xF0u

static void tree_drop_pending_dst(tree_state *state, const jnet_node_id *dst)
{
    size_t i;
    for (i = 0; i < TREE_MAX_PENDING_DATA; ++i) {
        tree_pending_data *p = &state->pending_data[i];
        if (p->used && jnet_node_id_equal(&p->dst, dst)) {
            state->host.alloc.free(state->host.alloc.ctx, p->data);
            p->data = NULL;
            p->used = 0;
        }
    }
}

static void tree_flush_pending_src(tree_state *state, const jnet_node_id *dst)
{
    tree_path_entry *path = tree_path_find(state, dst);
    size_t i;

    if (path == NULL) {
        return;
    }
    for (i = 0; i < TREE_MAX_PENDING_DATA; ++i) {
        tree_pending_data *p = &state->pending_data[i];
        if (!p->used || !jnet_node_id_equal(&p->dst, dst)) {
            continue;
        }
        if (state->cfg.use_bloom_data) {
            tree_route_bloom(state, &state->cfg.self, dst, p->data, p->len,
                             state->cfg.max_hops, JNET_LINK_NONE);
        } else {
            tree_send_src(state, dst, path, p->data, p->len);
        }
        state->host.alloc.free(state->host.alloc.ctx, p->data);
        p->data = NULL;
        p->used = 0;
    }
}

static void tree_locator_send(void *ctx, jnet_link_id link,
                              const uint8_t *data, size_t len)
{
    tree_state *state = (tree_state *)ctx;
    uint8_t frame[TREE_MAX_FRAME + 1];
    if (len + 1 > sizeof(frame)) {
        return;
    }
    frame[0] = TREE_LOCATOR_MARKER;
    memcpy(frame + 1, data, len);
    state->host.send(state->host.ctx, link, frame, len + 1);
}

static void tree_locator_send_node(void *ctx, const jnet_node_id *dst,
                                   const uint8_t *data, size_t len)
{
    tree_state *state = (tree_state *)ctx;
    uint8_t buffer[TREE_MAX_FRAME];
    if (len + 1 > sizeof(buffer)) {
        return;
    }
    buffer[0] = TREE_LOCATOR_MARKER;
    memcpy(buffer + 1, data, len);
    tree_route_bloom(state, &state->cfg.self, dst, buffer, len + 1,
                     state->cfg.max_hops, JNET_LINK_NONE);
}

static int tree_locator_bloom(void *ctx, const jnet_node_id *dst)
{
    tree_state *state = (tree_state *)ctx;
    return state->subtree.bits != NULL &&
           jnet_bloom_test(&state->subtree, dst->bytes, JNET_NODE_ID_SIZE);
}

static jnet_link_id tree_locator_parent(void *ctx)
{
    tree_state *state = (tree_state *)ctx;
    return state->has_parent ? state->parent_link : JNET_LINK_NONE;
}

static jnet_link_id tree_locator_best_child(void *ctx,
                                            const jnet_node_id *dst)
{
    tree_state *state = (tree_state *)ctx;
    size_t i;
    for (i = 0; i < state->link_count; ++i) {
        tree_link *link = &state->links[i];
        if (link->up && link->is_child && tree_link_bloom_has(link, dst)) {
            return link->id;
        }
    }
    return JNET_LINK_NONE;
}

static void tree_locator_result(void *ctx, const jnet_node_id *dst,
                                uint64_t request_id, jnet_status status,
                                const jnet_node_id *path, size_t path_len)
{
    tree_state *state = (tree_state *)ctx;
    if (status == JNET_OK && path != NULL && path_len != 0) {
        tree_path_put(state, dst, path, path_len);
        tree_flush_pending_src(state, dst);
    } else {
        tree_drop_pending_dst(state, dst);
    }
    state->host.lookup_result(state->host.ctx, dst, request_id, status,
                              path, path_len);
}

static jnet_status tree_init(void *state_ptr, const jnet_route_config *config,
                             const jnet_route_host *host)
{
    tree_state *state = (tree_state *)state_ptr;

    if (state == NULL || config == NULL || host == NULL) {
        return JNET_ERR_INVALID;
    }
    if (jnet_node_id_is_zero(&config->self)) {
        return JNET_ERR_INVALID;
    }
    if (config->max_links == 0 || config->max_links > TREE_MAX_LINKS ||
        config->max_depth == 0 || config->max_depth > TREE_MAX_DEPTH ||
        config->max_payload == 0 || config->max_payload > TREE_MAX_PAYLOAD) {
        return JNET_ERR_INVALID;
    }
    if (config->announce_interval_ms == 0 ||
        config->parent_timeout_ms == 0 ||
        config->lookup_timeout_ms == 0 ||
        config->cache_ttl_ms == 0 ||
        config->pending_ttl_ms == 0 ||
        config->lookup_ttl == 0 ||
        config->max_hops == 0) {
        return JNET_ERR_INVALID;
    }
    if (host->send == NULL || host->deliver == NULL ||
        host->lookup_result == NULL) {
        return JNET_ERR_INVALID;
    }

    memset(state, 0, sizeof(*state));
    state->cfg = *config;
    state->host = *host;
    if (state->host.alloc.alloc == NULL || state->host.alloc.free == NULL) {
        state->host.alloc = jnet_allocator_default();
    }
    state->has_root = 1;
    state->root = config->self;
    state->root_seq = 1;
    state->coord_count = 1;
    state->coords[0] = config->self;
    state->depth = 0;
    state->ann_seq = 1;
    state->request_counter = 1;
    if (jnet_bloom_init(&state->subtree, 128, 4) != JNET_OK) {
        return JNET_ERR_NOMEM;
    }
    jnet_bloom_add(&state->subtree, state->cfg.self.bytes, JNET_NODE_ID_SIZE);
    if (config->locator_ops != NULL || config->use_locator) {
        const jnet_locator_ops *lops = config->locator_ops != NULL
                                           ? config->locator_ops
                                           : jnet_locator_flood();
        jnet_locator_config lc = jnet_locator_config_default(config->self);
        jnet_locator_host lh;
        lc.timeout_ms = config->lookup_timeout_ms;
        lc.max_links = config->max_links;
        lc.ttl = config->lookup_ttl;
        memset(&lh, 0, sizeof(lh));
        lh.ctx = state;
        lh.alloc = state->host.alloc;
        lh.send = tree_locator_send;
        lh.send_to_node = tree_locator_send_node;
        lh.result = tree_locator_result;
        lh.bloom_contains = tree_locator_bloom;
        lh.parent_link = tree_locator_parent;
        lh.best_child = tree_locator_best_child;
        if (jnet_locator_create(lops, &lc, &lh,
                                &state->locator) != JNET_OK) {
            jnet_bloom_free(&state->subtree);
            return JNET_ERR_UNSUPPORTED;
        }
    }
    return JNET_OK;
}

static void tree_fini(void *state_ptr)
{
    tree_state *state = (tree_state *)state_ptr;
    size_t i;

    if (state == NULL) {
        return;
    }
    jnet_locator_destroy(state->locator);
    state->locator = NULL;
    jnet_bloom_free(&state->subtree);
    for (i = 0; i < TREE_MAX_PENDING_DATA; ++i) {
        if (state->pending_data[i].used) {
            state->host.alloc.free(state->host.alloc.ctx,
                                   state->pending_data[i].data);
            state->pending_data[i].used = 0;
        }
    }
}

static jnet_status tree_event(void *state_ptr, const jnet_route_event *event)
{
    tree_state *state = (tree_state *)state_ptr;

    if (state == NULL || event == NULL) {
        return JNET_ERR_INVALID;
    }
    state->now = event->now_ms;

    if (state->locator != NULL) {
        if (event->kind == JNET_ROUTE_EV_LINK_UP ||
            event->kind == JNET_ROUTE_EV_LINK_DOWN ||
            event->kind == JNET_ROUTE_EV_TICK ||
            event->kind == JNET_ROUTE_EV_LOOKUP) {
            jnet_status st = jnet_locator_event(state->locator, event);
            if (event->kind == JNET_ROUTE_EV_LOOKUP || st != JNET_OK) {
                return st;
            }
        } else if (event->kind == JNET_ROUTE_EV_RECV &&
                   event->data != NULL && event->len != 0 &&
                   event->data[0] == TREE_LOCATOR_MARKER) {
            jnet_route_event le = *event;
            le.data = event->data + 1;
            le.len = event->len - 1;
            return jnet_locator_event(state->locator, &le);
        }
    }

    switch (event->kind) {
    case JNET_ROUTE_EV_TICK:
        tree_tick(state);
        return JNET_OK;
    case JNET_ROUTE_EV_LINK_UP:
        return tree_link_up(state, event);
    case JNET_ROUTE_EV_LINK_DOWN:
        return tree_link_down(state, event);
    case JNET_ROUTE_EV_LINK_METRICS:
        return tree_link_metrics(state, event);
    case JNET_ROUTE_EV_RECV:
        return tree_on_recv(state, event);
    case JNET_ROUTE_EV_SEND:
        return tree_on_send(state, event);
    case JNET_ROUTE_EV_LOOKUP:
        return tree_lookup_start(state, &event->dst, event->request_id);
    default:
        return JNET_ERR_INVALID;
    }
}

static const jnet_route_algo_ops tree_ops = {
    "tree",
    JNET_ROUTE_ABI_VERSION,
    sizeof(tree_state),
    tree_init,
    tree_fini,
    tree_event,
    NULL,
    NULL,
    NULL
};

const jnet_route_algo_ops *jnet_route_algo_tree(void)
{
    return &tree_ops;
}
