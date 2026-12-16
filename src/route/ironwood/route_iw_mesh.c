/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Ironwood-inspired pure routing model: spanning tree + greedy forwarding +
 * per-link Bloom lookup + path-broken. No sockets, clocks or crypto.
 *
 * Mesh variant (copied from route_iw.c, kept as a separate backend so the
 * shipped compact Ironwood stays untouched): sticky parent selection with
 * parent_hold_ms/latency_hysteresis_ms, deterministic equal-metric tie-break
 * and quieter re-announces for sparse degree 3-5 overlay meshes.
 */

#include "jnet/route.h"

#include <string.h>

#include "jnet/crypto.h"
#include "jnet/trace.h"

#include "iw_bloom.h"
#include "iw_wire.h"

#define IW_MAGIC 0xA7u
#define IW_FRAME_MAX 67000u
#define IW_MAX_LINKS 64u
#define IW_MAX_PENDING 64u
#define IW_MAX_PENDING_DATA 128u
#define IW_MAX_PATHS 32u
#define IW_MAX_COORDS 8u
#define IW_MAX_PATH_NODES 32u
#define IW_MAX_REVERSE 16u
#define IW_COORD_MAX 32u
#define IW_TAG_BYTES 8u
#define IW_TTL_MAX 64u
#define IW_BROKEN_RATE 100u
#define IW_BROKEN_BURST 200u
#define IW_COORD_TTL_MS 30000u
/* Internal re-lookups get their own id space so they cannot collide with
 * host-supplied request ids in the pending/reverse tables. */
#define IW_INTERNAL_LOOKUP_BIT 0x8000000000000000ULL

typedef struct iw_neighbor {
    int used;
    int up;
    jnet_link_id id;
    jnet_node_id peer;
    jnet_node_id root;
    jnet_node_id parent_id;
    uint32_t root_seq;
    uint8_t depth;
    uint32_t latency_ms;
    jnet_time_ms last_seen;
    uint64_t *coord;
    uint8_t coord_cap;
    uint8_t coord_len;
    int coord_ok;
    uint64_t announce_seq;
    uint8_t announce_hash[32];
    int announce_hash_valid;
    int announce_bad;
    iw_bloom *bloom;
} iw_neighbor;

typedef struct iw_pending {
    int used;
    int internal; /* data-triggered lookup; do not report to the host */
    uint64_t request_id;
    uint64_t data_id;
    jnet_node_id dst;
    jnet_time_ms expires;
} iw_pending;

typedef struct iw_pending_data {
    int used;
    int wire_sent;
    uint64_t request_id;
    jnet_node_id dst;
    unsigned int attempts;
    jnet_time_ms retry_at;
    jnet_time_ms expires;
    size_t len;
    uint8_t *data;
} iw_pending_data;

/*
 * Path-informed next-hop cache. A successful PATH_LOOKUP returns the ordered
 * forward path; every node on it learns the next hop toward that destination.
 * Data forwarding prefers this cache over greedy/Bloom, which is the part the
 * compact model was missing compared with Ironwood's source-route pathfinder.
 */
typedef struct iw_path_entry {
    int used;
    jnet_node_id dst;
    jnet_node_id next;
    uint64_t seq;
    jnet_time_ms learned;
    jnet_time_ms expires;
} iw_path_entry;

/*
 * Destination coordinates learned from PATH_NOTIFY. Kept independently from
 * the next-hop path cache so coordinates survive cache expiry / cache_ttl=0
 * and can be used as a tree-routing fallback.
 */
typedef struct iw_coord_entry {
    int used;
    jnet_node_id dst;
    uint64_t seq;
    uint64_t coord[IW_COORD_MAX];
    uint8_t coord_len;
    jnet_time_ms expires;
} iw_coord_entry;

typedef struct iw_throttle {
    int used;
    jnet_node_id dst;
    jnet_time_ms last;
} iw_throttle;

/*
 * Reverse-link entry for an in-flight lookup. Without it, PATH_NOTIFY has to
 * find the origin through Bloom again and can fail on a churned branch even
 * though the forward lookup succeeded. The notify then returns on the exact
 * link the lookup arrived from.
 */
typedef struct iw_reverse {
    int used;
    uint64_t request_id;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_link_id link;
    jnet_time_ms expires;
} iw_reverse;

typedef struct iw_state {
    jnet_route_config cfg;
    jnet_route_host host;
    jnet_node_id self;
    jnet_node_id root;
    uint32_t root_seq;
    uint8_t depth;
    int has_parent;
    jnet_link_id parent_link;
    jnet_node_id parent_id;
    uint64_t coord[IW_COORD_MAX];
    uint8_t coord_len;
    jnet_time_ms now;
    jnet_time_ms last_announce;
    jnet_time_ms last_heartbeat;
    jnet_time_ms parent_since;
    iw_neighbor links[IW_MAX_LINKS];
    iw_pending pending[IW_MAX_PENDING];
    iw_pending_data pending_data[IW_MAX_PENDING_DATA];
    iw_path_entry paths[IW_MAX_PATHS];
    iw_coord_entry coords[IW_MAX_COORDS];
    iw_throttle throttle[8];
    iw_reverse reverse[IW_MAX_REVERSE];
    uint64_t next_data_id;
    uint64_t next_lookup_id;
    uint64_t path_seq;
    uint64_t announce_seq;
    uint32_t broken_tokens;
    jnet_time_ms last_refill;
} iw_state;

static int iw_id_less(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) < 0;
}

static int iw_id_equal(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) == 0;
}

static uint64_t iw_tag_of(const jnet_node_id *id)
{
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        h ^= (uint64_t)id->bytes[i];
        h *= 1099511628211ULL;
    }
    return h != 0 ? h : 1;
}

static void iw_put_tag(uint8_t *out, size_t *pos, uint64_t tag)
{
    size_t i;

    for (i = 0; i < IW_TAG_BYTES; ++i) {
        out[(*pos)++] = (uint8_t)(tag >> (56u - 8u * i));
    }
}

static uint64_t iw_get_tag(const uint8_t *in, size_t *pos)
{
    uint64_t tag = 0;
    size_t i;

    for (i = 0; i < IW_TAG_BYTES; ++i) {
        tag = (tag << 8) | in[(*pos)++];
    }
    return tag;
}

static iw_bloom *iw_bloom_new(iw_state *s)
{
    return (iw_bloom *)s->host.alloc.alloc(s->host.alloc.ctx,
                                            sizeof(iw_bloom));
}

static void iw_bloom_free(iw_state *s, iw_bloom *bloom)
{
    if (bloom != NULL) {
        s->host.alloc.free(s->host.alloc.ctx, bloom);
    }
}

static void iw_data_clear(iw_state *s, iw_pending_data *p)
{
    if (p->data != NULL) {
        s->host.alloc.free(s->host.alloc.ctx, p->data);
    }
    memset(p, 0, sizeof(*p));
}

static int iw_take(const uint8_t *buf, size_t len, size_t *pos, void *out,
                   size_t n)
{
    if (*pos > len || len - *pos < n) {
        return 0;
    }
    if (out != NULL) {
        memcpy(out, buf + *pos, n);
    }
    *pos += n;
    return 1;
}

static iw_neighbor *iw_link_by_id(iw_state *s, jnet_link_id id)
{
    size_t i;

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        if (s->links[i].used && s->links[i].id == id) {
            return &s->links[i];
        }
    }
    return NULL;
}

static iw_neighbor *iw_link_by_peer(iw_state *s, const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        if (s->links[i].used && s->links[i].up &&
            iw_id_equal(&s->links[i].peer, peer)) {
            return &s->links[i];
        }
    }
    return NULL;
}

static iw_neighbor *iw_link_alloc(iw_state *s, jnet_link_id id)
{
    size_t i;

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        if (!s->links[i].used) {
            memset(&s->links[i], 0, sizeof(s->links[i]));
            s->links[i].used = 1;
            s->links[i].id = id;
            s->links[i].depth = 255u;
            return &s->links[i];
        }
    }
    return NULL;
}

/*
 * Neighbour coordinates are allocated at their real depth instead of reserving
 * IW_COORD_MAX tags for every possible link. Most links are used and deep
 * coordinates are rare, so this keeps per-node state close to the tree size.
 */
static int iw_neighbor_coord_set(iw_state *s, iw_neighbor *n,
                                 const uint64_t *coord, uint8_t coord_len)
{
    if (coord_len == 0) {
        n->coord_len = 0;
        return 1;
    }
    if (n->coord_cap < coord_len) {
        uint64_t *fresh =
            s->host.alloc.alloc(s->host.alloc.ctx,
                                (size_t)coord_len * sizeof(uint64_t));

        if (fresh == NULL) {
            n->coord_len = 0;
            return 0;
        }
        if (n->coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, n->coord);
        }
        n->coord = fresh;
        n->coord_cap = coord_len;
    }
    memcpy(n->coord, coord, (size_t)coord_len * sizeof(uint64_t));
    n->coord_len = coord_len;
    return 1;
}

static jnet_status iw_send_frame(iw_state *s, jnet_link_id link,
                                 const uint8_t *buf, size_t len)
{
    if (link != JNET_LINK_NONE && len != 0 && s->host.send != NULL) {
        return s->host.send(s->host.ctx, link, buf, len);
    }
    return JNET_ERR_INVALID;
}

static void iw_stat(iw_state *s, jnet_route_stat stat, uint64_t value)
{
    if (s->host.stat != NULL) {
        s->host.stat(s->host.ctx, stat, value);
    }
}

static int iw_is_child(const iw_state *s, const iw_neighbor *n)
{
    return n->used && n->up && iw_id_equal(&n->parent_id, &s->self);
}

static int iw_is_parent(const iw_state *s, const iw_neighbor *n)
{
    return s->has_parent && n->used && n->up && n->id == s->parent_link;
}

static uint64_t iw_next_announce_seq(iw_state *s)
{
    uint64_t next = s->now * 1000u;

    if (next <= s->announce_seq) {
        next = s->announce_seq + 1u;
    }
    s->announce_seq = next;
    return next;
}

static size_t iw_build_announce(iw_state *s, iw_neighbor *target,
                                uint8_t *out, size_t cap)
{
    iw_bloom bloom;
    uint8_t enc[IW_BLOOM_ENCODED_MAX];
    size_t enc_len = 0;
    size_t pos = 0;
    size_t i;

    iw_bloom_init(&bloom);
    iw_bloom_add(&bloom, s->self.bytes, JNET_NODE_ID_SIZE);
    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];
        int include = 0;

        if (!n->used || !n->up || n == target) {
            continue;
        }
        if (iw_is_parent(s, target)) {
            /* Toward parent: only our subtree (children). */
            include = iw_is_child(s, n);
        } else if (iw_is_child(s, target)) {
            /* Toward a child: rest of the tree, not other children's back
             * edges. */
            include = iw_is_parent(s, n) ||
                      (iw_is_child(s, n) && n != target);
        }
        if (include) {
            iw_bloom_merge(&bloom, n->bloom);
        }
    }
    if (!iw_bloom_encode(&bloom, enc, sizeof(enc), &enc_len)) {
        return 0;
    }
    if (cap < 2u + JNET_NODE_ID_SIZE * 3u + 42u +
                  s->coord_len * IW_TAG_BYTES + enc_len) {
        return 0;
    }
    out[pos++] = IW_MAGIC;
    out[pos++] = (uint8_t)IW_PKT_PROTO_ANNOUNCE;
    memcpy(out + pos, s->self.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, s->root.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    if (s->has_parent) {
        memcpy(out + pos, s->parent_id.bytes, JNET_NODE_ID_SIZE);
    } else {
        memset(out + pos, 0, JNET_NODE_ID_SIZE);
    }
    pos += JNET_NODE_ID_SIZE;
    if (!iw_put_varint(out, cap, &pos, s->root_seq) ||
        !iw_put_varint(out, cap, &pos, s->depth) ||
        !iw_put_varint(out, cap, &pos, s->coord_len)) {
        return 0;
    }
    for (i = 0; i < s->coord_len; ++i) {
        iw_put_tag(out, &pos, s->coord[i]);
    }
    if (!iw_put_varint(out, cap, &pos, enc_len)) {
        return 0;
    }
    memcpy(out + pos, enc, enc_len);
    pos += enc_len;
    if (!iw_put_varint(out, cap, &pos, iw_next_announce_seq(s))) {
        return 0;
    }
    return pos;
}

static void iw_send_announce_sig(iw_state *s, iw_neighbor *target,
                                 const uint8_t *frame, size_t frame_len)
{
    uint8_t hash[32];
    uint8_t sig[JNET_SIG_MAX_SIGNATURE];
    uint8_t out[2u + JNET_NODE_ID_SIZE + 32u + 10u +
                JNET_SIG_MAX_SIGNATURE];
    size_t hash_len = sizeof(hash);
    size_t sig_len = sizeof(sig);
    size_t pos = 0;

    if (s->host.sign == NULL || frame == NULL || frame_len <= 2u) {
        return;
    }
    if (jnet_crypto_hash(JNET_ALG_HASH_SHA256, frame + 2u, frame_len - 2u,
                         hash, &hash_len) != JNET_OK ||
        hash_len != sizeof(hash)) {
        return;
    }
    if (s->host.sign(s->host.ctx, hash, sizeof(hash), sig, &sig_len) !=
            JNET_OK ||
        sig_len == 0 || sig_len > sizeof(sig) ||
        sizeof(out) < 2u + JNET_NODE_ID_SIZE + 32u + 10u + sig_len) {
        return;
    }
    out[pos++] = IW_MAGIC;
    out[pos++] = (uint8_t)IW_PKT_ANNOUNCE_SIG;
    memcpy(out + pos, s->self.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, hash, sizeof(hash));
    pos += sizeof(hash);
    if (!iw_put_varint(out, sizeof(out), &pos, sig_len)) {
        return;
    }
    memcpy(out + pos, sig, sig_len);
    pos += sig_len;
    iw_send_frame(s, target->id, out, pos);
}

static void iw_heartbeat_all(iw_state *s)
{
    uint8_t frame[2u + JNET_NODE_ID_SIZE];
    size_t i;

    frame[0] = IW_MAGIC;
    frame[1] = (uint8_t)IW_PKT_KEEPALIVE;
    memcpy(frame + 2u, s->self.bytes, JNET_NODE_ID_SIZE);
    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (n->used && n->up) {
            iw_send_frame(s, n->id, frame, sizeof(frame));
        }
    }
    s->last_heartbeat = s->now;
}

static void iw_handle_heartbeat(iw_state *s, jnet_link_id link,
                                const uint8_t *body, size_t len)
{
    jnet_node_id sender;
    iw_neighbor *n = iw_link_by_id(s, link);

    if (n == NULL || len != JNET_NODE_ID_SIZE ||
        memcmp(body, n->peer.bytes, JNET_NODE_ID_SIZE) != 0) {
        return;
    }
    memcpy(sender.bytes, body, JNET_NODE_ID_SIZE);
    if (!iw_id_equal(&sender, &n->peer)) {
        return;
    }
    n->last_seen = s->now;
}

static void iw_announce_all(iw_state *s)
{
    size_t i;

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (n->used && n->up) {
            uint8_t frame[IW_FRAME_MAX];
            size_t len = iw_build_announce(s, n, frame, sizeof(frame));

            iw_send_frame(s, n->id, frame, len);
            iw_send_announce_sig(s, n, frame, len);
        }
    }
    s->last_announce = s->now;
}

static void iw_notify_parent(iw_state *s)
{
    if (s->host.parent_changed != NULL) {
        s->host.parent_changed(s->host.ctx, s->has_parent ? s->parent_link
                                                         : JNET_LINK_NONE,
                               s->has_parent ? &s->parent_id : NULL);
    }
}

static int iw_coord_contains(const uint64_t *coord, size_t coord_len,
                             uint64_t tag);
static int iw_coord_has_dup(const uint64_t *coord, size_t coord_len);

static void iw_update_coord(iw_state *s)
{
    uint64_t self_tag = iw_tag_of(&s->self);
    uint64_t root_tag = iw_tag_of(&s->root);
    iw_neighbor *parent;

    s->coord_len = 0;
    if (!s->cfg.use_coords) {
        return;
    }
    if (!s->has_parent) {
        s->coord[0] = self_tag;
        s->coord_len = 1;
        return;
    }
    parent = iw_link_by_id(s, s->parent_link);
    if (parent != NULL && parent->coord_ok && parent->coord != NULL &&
        parent->coord_len != 0 && parent->coord[0] == root_tag) {
        size_t copy = parent->coord_len;

        if (copy >= IW_COORD_MAX) {
            /* A coordinate longer than the fixed array cannot be represented
             * without inventing an ancestry; leave it empty instead. */
            s->coord_len = 0;
            return;
        }
        if (iw_coord_contains(parent->coord, parent->coord_len, self_tag)) {
            /* Parent ancestry already contains us: copying it would build a
             * loop into our own coordinate. */
            s->coord_len = 0;
            return;
        }
        memcpy(s->coord, parent->coord, copy * sizeof(uint64_t));
        s->coord_len = (uint8_t)copy;
        if (s->coord[s->coord_len - 1u] != self_tag) {
            s->coord[s->coord_len++] = self_tag;
        }
        return;
    }
    s->coord[0] = root_tag;
    s->coord_len = 1;
    if (self_tag != root_tag) {
        s->coord[s->coord_len++] = self_tag;
    }
}

/*
 * Recompute our coordinate when the parent's coordinate becomes available.
 * Announce processing can make a parent's path valid after we already picked
 * it; without this refresh, deep nodes keep a shallow fallback path and
 * coordinate routing cannot find their branch.
 */
static void iw_refresh_coord(iw_state *s)
{
    uint64_t old[IW_COORD_MAX];
    uint8_t old_len = s->coord_len;
    int same;

    if (old_len > IW_COORD_MAX) {
        old_len = 0;
    }
    memcpy(old, s->coord, (size_t)old_len * sizeof(uint64_t));
    iw_update_coord(s);
    same = old_len == s->coord_len &&
           memcmp(old, s->coord,
                  (size_t)old_len * sizeof(uint64_t)) == 0;
    if (!same) {
        iw_announce_all(s);
    }
}

static uint64_t iw_coord_dist(const uint64_t *a, size_t a_len,
                              const uint64_t *b, size_t b_len)
{
    size_t common = 0;
    size_t end;

    if (a_len == 0 || b_len == 0 || a[0] != b[0]) {
        return UINT64_MAX;
    }
    end = a_len < b_len ? a_len : b_len;
    while (common < end && a[common] == b[common]) {
        ++common;
    }
    return (uint64_t)(a_len + b_len - 2u * common);
}

static int iw_coord_prefix(const uint64_t *prefix, size_t prefix_len,
                           const uint64_t *path, size_t path_len);

static int iw_coord_contains(const uint64_t *coord, size_t coord_len,
                             uint64_t tag)
{
    size_t i;

    for (i = 0; i < coord_len; ++i) {
        if (coord[i] == tag) {
            return 1;
        }
    }
    return 0;
}

static int iw_coord_has_dup(const uint64_t *coord, size_t coord_len)
{
    size_t i;
    size_t j;

    for (i = 0; i < coord_len; ++i) {
        for (j = i + 1u; j < coord_len; ++j) {
            if (coord[i] == coord[j]) {
                return 1;
            }
        }
    }
    return 0;
}

static int iw_parent_hold_elapsed(const iw_state *s)
{
    if (s->cfg.parent_hold_ms == 0u) {
        return 1;
    }
    if (s->now < s->parent_since) {
        return 1;
    }
    return s->now - s->parent_since >= s->cfg.parent_hold_ms;
}

static int iw_parent_better(const iw_neighbor *candidate,
                            const iw_neighbor *best)
{
    if (best == NULL) {
        return 1;
    }
    if (candidate->depth != best->depth) {
        return candidate->depth < best->depth;
    }
    if (candidate->latency_ms != best->latency_ms) {
        return candidate->latency_ms < best->latency_ms;
    }
    return iw_id_less(&candidate->peer, &best->peer);
}

static void iw_recompute(iw_state *s)
{
    jnet_node_id best_root = s->self;
    uint32_t best_seq = s->root_seq;
    iw_neighbor *best_parent = NULL;
    iw_neighbor *current_parent = NULL;
    int changed = 0;
    int parent_switched = 0;
    size_t i;
    uint8_t new_depth;
    uint32_t new_root_seq = best_seq;
    int new_has_parent;
    jnet_link_id new_parent_link;
    jnet_node_id new_parent_id;

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (!n->used || !n->up) {
            continue;
        }
        if (s->now >= n->last_seen &&
            s->now - n->last_seen > s->cfg.parent_timeout_ms) {
            continue;
        }
        if (iw_id_less(&n->root, &best_root) ||
            (iw_id_equal(&n->root, &best_root) && n->root_seq > best_seq)) {
            best_root = n->root;
            best_seq = n->root_seq;
        }
    }
    if (!iw_id_equal(&best_root, &s->self)) {
        for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
            iw_neighbor *n = &s->links[i];

            if (!n->used || !n->up || n->announce_bad ||
                !iw_id_equal(&n->root, &best_root) || n->depth >= 254u ||
                iw_id_equal(&n->parent_id, &s->self)) {
                continue;
            }
            if (s->now >= n->last_seen &&
                s->now - n->last_seen > s->cfg.parent_timeout_ms) {
                continue;
            }
            /*
             * Ancestry guard: if the candidate's coordinate is an extension of
             * ours, it is inside our subtree. Choosing it as a parent would
             * create a cycle once both announcements are current.
             */
            if (s->coord_len != 0 && n->coord_ok && n->coord != NULL &&
                (iw_coord_prefix(s->coord, s->coord_len, n->coord,
                                 n->coord_len) ||
                 iw_coord_contains(n->coord, n->coord_len,
                                   iw_tag_of(&s->self)))) {
                continue;
            }
            if (s->has_parent && n->id == s->parent_link) {
                current_parent = n;
            }
            if (iw_parent_better(n, best_parent)) {
                best_parent = n;
            }
        }
    }
    /* Keep a healthy current parent unless the alternative is clearly better
     * after the hold period; a strictly shallower path is adopted at once. */
    if (current_parent != NULL && best_parent != NULL &&
        best_parent != current_parent) {
        int switch_parent = 0;

        if (best_parent->depth < current_parent->depth) {
            switch_parent = 1;
        } else if (best_parent->depth == current_parent->depth &&
                   iw_parent_hold_elapsed(s) &&
                   best_parent->latency_ms < current_parent->latency_ms &&
                   current_parent->latency_ms - best_parent->latency_ms >
                       s->cfg.latency_hysteresis_ms) {
            switch_parent = 1;
        }
        if (!switch_parent) {
            best_parent = current_parent;
        }
    }
    if (best_parent == NULL) {
        best_root = s->self;
        new_has_parent = 0;
        new_parent_link = JNET_LINK_NONE;
        memset(&new_parent_id, 0, sizeof(new_parent_id));
        new_depth = 0;
        if (!iw_id_equal(&s->root, &best_root) || s->has_parent ||
            s->depth != 0) {
            changed = 1;
        }
        if (changed) {
            parent_switched = 1;
            new_root_seq =
                (best_seq > s->root_seq ? best_seq : s->root_seq) + 1;
        }
    } else {
        new_has_parent = 1;
        new_parent_link = best_parent->id;
        new_parent_id = best_parent->peer;
        new_depth = (uint8_t)(best_parent->depth + 1u);
        if (!iw_id_equal(&s->root, &best_root) || !s->has_parent ||
            s->parent_link != new_parent_link || s->depth != new_depth) {
            changed = 1;
        }
        if (!s->has_parent || s->parent_link != new_parent_link ||
            !iw_id_equal(&s->root, &best_root)) {
            parent_switched = 1;
        }
    }
    s->root = best_root;
    s->root_seq = new_root_seq;
    s->has_parent = new_has_parent;
    s->parent_link = new_parent_link;
    s->parent_id = new_parent_id;
    s->depth = new_depth;
    if (changed) {
        if (parent_switched) {
            s->parent_since = s->now;
            JNET_TRACE_ID_AT(s->now, "parent", &s->parent_id);
        }
        iw_update_coord(s);
        if (parent_switched) {
            iw_notify_parent(s);
        }
        iw_announce_all(s);
    }
}

static iw_path_entry *iw_path_find(iw_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_PATHS; ++i) {
        iw_path_entry *p = &s->paths[i];

        if (!p->used || !iw_id_equal(&p->dst, dst)) {
            continue;
        }
        if (s->now >= p->expires) {
            p->used = 0;
            return NULL;
        }
        return p;
    }
    return NULL;
}

static void iw_path_remove(iw_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_PATHS; ++i) {
        if (s->paths[i].used && iw_id_equal(&s->paths[i].dst, dst)) {
            s->paths[i].used = 0;
        }
    }
}

/*
 * A next hop learned from a real PATH_NOTIFY is verified by the lookup that
 * produced it. Coordinates are only a hint derived from announces and can be
 * stale while the tree is moving, so data must prefer the cached next hop and
 * use coordinates only when the cache has nothing usable.
 */
static int iw_path_link_up(iw_state *s, const jnet_node_id *dst)
{
    iw_path_entry *p = iw_path_find(s, dst);
    iw_neighbor *n;

    if (p == NULL) {
        return 0;
    }
    n = iw_link_by_peer(s, &p->next);
    return n != NULL && n->up;
}

/*
 * PATH_NOTIFY carries a monotonic sequence from the destination. A newer
 * sequence wins; an older one must not overwrite a fresher path or its
 * coordinates. A zero sequence means the peer predates this field, so fall
 * back to last-writer-wins for compatibility.
 */
static iw_path_entry *iw_path_store(iw_state *s, const jnet_node_id *dst,
                                    const jnet_node_id *next, uint64_t seq)
{
    iw_path_entry *slot = NULL;
    size_t i;

    if (s->cfg.cache_ttl_ms == 0 ||
        iw_id_equal(dst, &s->self) || iw_id_equal(next, &s->self)) {
        return NULL;
    }
    for (i = 0; i < IW_MAX_PATHS; ++i) {
        iw_path_entry *p = &s->paths[i];

        if (p->used && iw_id_equal(&p->dst, dst)) {
            if (seq != 0 && p->seq != 0 && seq <= p->seq) {
                iw_stat(s, JNET_ROUTE_STAT_PATH_STALE, 1);
                return NULL;
            }
            slot = p;
            break;
        }
        if (!p->used && slot == NULL) {
            slot = p;
        }
    }
    if (slot == NULL) {
        slot = &s->paths[0];
        for (i = 1; i < IW_MAX_PATHS; ++i) {
            if (s->paths[i].expires < slot->expires) {
                slot = &s->paths[i];
            }
        }
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->next = *next;
    slot->seq = seq;
    slot->learned = s->now;
    slot->expires = s->now + s->cfg.cache_ttl_ms;
    return slot;
}

static void iw_path_invalidate_peer(iw_state *s, const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < IW_MAX_PATHS; ++i) {
        if (s->paths[i].used && iw_id_equal(&s->paths[i].next, peer)) {
            s->paths[i].used = 0;
        }
    }
}

/*
 * The notify path contains the forward path without the origin:
 *   [hop1, hop2, ..., dst]
 * The origin uses path[0] as its next hop. An intermediate node finds itself
 * in the path and learns the following node. The destination is last and does
 * not need an entry for itself.
 */
static void iw_cache_notify_path(iw_state *s, const jnet_node_id *dst,
                                 const jnet_node_id *path, size_t path_len,
                                 uint64_t seq)
{
    size_t i;
    jnet_node_id next;
    int have_next = 0;

    if (path == NULL || path_len == 0 || s->cfg.cache_ttl_ms == 0) {
        return;
    }
    for (i = 0; i < path_len; ++i) {
        if (iw_id_equal(&path[i], &s->self)) {
            if (i + 1 < path_len) {
                next = path[i + 1];
                have_next = 1;
            }
            break;
        }
    }
    if (!have_next && !iw_id_equal(&path[0], &s->self)) {
        next = path[0];
        have_next = 1;
    }
    if (!have_next) {
        return;
    }
    (void)iw_path_store(s, dst, &next, seq);
}

static iw_coord_entry *iw_coord_find(iw_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_COORDS; ++i) {
        iw_coord_entry *e = &s->coords[i];

        if (!e->used || !iw_id_equal(&e->dst, dst)) {
            continue;
        }
        if (s->now >= e->expires) {
            e->used = 0;
            return NULL;
        }
        return e;
    }
    return NULL;
}

static void iw_coord_store(iw_state *s, const jnet_node_id *dst,
                           const uint64_t *coord, size_t coord_len,
                           uint64_t seq)
{
    iw_coord_entry *slot = NULL;
    size_t i;
    jnet_time_ms ttl;

    if (!s->cfg.use_coords || coord == NULL || coord_len == 0 ||
        coord_len > IW_COORD_MAX || iw_id_equal(dst, &s->self)) {
        return;
    }
    for (i = 0; i < IW_MAX_COORDS; ++i) {
        iw_coord_entry *e = &s->coords[i];

        if (e->used && iw_id_equal(&e->dst, dst)) {
            if (seq != 0 && e->seq != 0 && seq <= e->seq) {
                iw_stat(s, JNET_ROUTE_STAT_PATH_STALE, 1);
                return;
            }
            slot = e;
            break;
        }
        if (!e->used && slot == NULL) {
            slot = e;
        }
    }
    if (slot == NULL) {
        slot = &s->coords[0];
        for (i = 1; i < IW_MAX_COORDS; ++i) {
            if (s->coords[i].expires < slot->expires) {
                slot = &s->coords[i];
            }
        }
    }
    ttl = s->cfg.cache_ttl_ms != 0 ? s->cfg.cache_ttl_ms : IW_COORD_TTL_MS;
    slot->used = 1;
    slot->dst = *dst;
    slot->seq = seq;
    memcpy(slot->coord, coord, coord_len * sizeof(uint64_t));
    slot->coord_len = (uint8_t)coord_len;
    slot->expires = s->now + ttl;
}

static int iw_data_have_route(iw_state *s, const jnet_node_id *dst)
{
    return iw_path_link_up(s, dst) || iw_coord_find(s, dst) != NULL ||
           iw_link_by_peer(s, dst) != NULL;
}

static void iw_coord_remove(iw_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_COORDS; ++i) {
        if (s->coords[i].used && iw_id_equal(&s->coords[i].dst, dst)) {
            s->coords[i].used = 0;
        }
    }
}

static iw_reverse *iw_reverse_find(iw_state *s, uint64_t request_id,
                                   const jnet_node_id *origin,
                                   const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_REVERSE; ++i) {
        iw_reverse *r = &s->reverse[i];

        if (!r->used || r->request_id != request_id ||
            !iw_id_equal(&r->origin, origin) || !iw_id_equal(&r->dst, dst)) {
            continue;
        }
        if (s->now >= r->expires) {
            r->used = 0;
            return NULL;
        }
        return r;
    }
    return NULL;
}

static void iw_reverse_store(iw_state *s, uint64_t request_id,
                             const jnet_node_id *origin,
                             const jnet_node_id *dst, jnet_link_id link)
{
    iw_reverse *slot = NULL;
    size_t i;

    if (link == JNET_LINK_NONE) {
        return;
    }
    for (i = 0; i < IW_MAX_REVERSE; ++i) {
        iw_reverse *r = &s->reverse[i];

        if (r->used && r->request_id == request_id &&
            iw_id_equal(&r->origin, origin) && iw_id_equal(&r->dst, dst)) {
            slot = r;
            break;
        }
        if (!r->used && slot == NULL) {
            slot = r;
        }
    }
    if (slot == NULL) {
        slot = &s->reverse[0];
        for (i = 1; i < IW_MAX_REVERSE; ++i) {
            if (s->reverse[i].expires < slot->expires) {
                slot = &s->reverse[i];
            }
        }
    }
    slot->used = 1;
    slot->request_id = request_id;
    slot->origin = *origin;
    slot->dst = *dst;
    slot->link = link;
    slot->expires = s->now + (s->cfg.lookup_timeout_ms * 2u);
}

static int iw_reverse_take(iw_state *s, uint64_t request_id,
                           const jnet_node_id *origin,
                           const jnet_node_id *dst, jnet_link_id *link)
{
    iw_reverse *r = iw_reverse_find(s, request_id, origin, dst);

    if (r == NULL) {
        return 0;
    }
    *link = r->link;
    /*
     * Do not consume the entry: a multicast lookup can have several NOTIFY
     * branches, and all of them should return on the same reverse link.
     * Expiry/LRU handles cleanup.
     */
    return 1;
}

/*
 * Return a NOTIFY along the lookup path instead of rediscovering the way back
 * through Bloom or the reverse table. The path vector is origin..destination,
 * so the previous element is the exact next hop toward the origin. This is the
 * compact equivalent of Ironwood's source-routed notify (`notify.path` plus
 * `_lookup`). The reverse table stays as a fallback for empty/truncated paths.
 */
static int iw_notify_path_link(iw_state *s, const jnet_node_id *path,
                               size_t path_len, jnet_link_id *out)
{
    size_t i;

    for (i = 1; i < path_len; ++i) {
        iw_neighbor *n;

        if (!iw_id_equal(&path[i], &s->self)) {
            continue;
        }
        n = iw_link_by_peer(s, &path[i - 1u]);
        if (n != NULL && n->up) {
            *out = n->id;
            return 1;
        }
        return 0;
    }
    return 0;
}

static int iw_path_contains(const jnet_node_id *path, size_t path_len,
                            const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < path_len; ++i) {
        if (iw_id_equal(&path[i], id)) {
            return 1;
        }
    }
    return 0;
}

static iw_neighbor *iw_pick_link(iw_state *s, const jnet_node_id *dst,
                                 jnet_link_id incoming)
{
    iw_neighbor *best = NULL;
    iw_path_entry *cached;
    size_t i;

    cached = iw_path_find(s, dst);
    if (cached != NULL) {
        iw_neighbor *next = iw_link_by_peer(s, &cached->next);

        if (next != NULL && next->up && next->id != incoming) {
            return next;
        }
        cached->used = 0;
    }
    /*
     * A direct neighbour is always one hop away. Do not depend on Bloom or
     * coordinates for it: at startup those are empty, and key gossip/announces
     * sent "down" the tree would otherwise be misrouted up to the parent,
     * delaying convergence until the periodic full broadcast.
     */
    {
        iw_neighbor *direct = iw_link_by_peer(s, dst);

        if (direct != NULL && direct->up && direct->id != incoming) {
            return direct;
        }
    }

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming) {
            continue;
        }
        if (iw_is_child(s, n) && n->bloom != NULL &&
            iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            if (best == NULL || n->latency_ms < best->latency_ms) {
                best = n;
            }
        }
    }
    if (best != NULL) {
        return best;
    }
    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming) {
            continue;
        }
        if (iw_is_parent(s, n) && n->bloom != NULL &&
            iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            best = n;
            break;
        }
    }
    if (best != NULL) {
        return best;
    }
    if (s->has_parent && s->parent_link != incoming) {
        return iw_link_by_id(s, s->parent_link);
    }
    return NULL;
}

static int iw_forward(iw_state *s, const jnet_node_id *dst,
                      const uint8_t *frame, size_t len, jnet_link_id incoming)
{
    iw_neighbor *next;

    if (iw_id_equal(dst, &s->self)) {
        return 0;
    }
    next = iw_pick_link(s, dst, incoming);
    if (next == NULL) {
        return -1;
    }
    return iw_send_frame(s, next->id, frame, len) == JNET_OK ? 0 : -1;
}

static int iw_coord_prefix(const uint64_t *prefix, size_t prefix_len,
                           const uint64_t *path, size_t path_len)
{
    return prefix_len <= path_len &&
           memcmp(prefix, path, prefix_len * sizeof(uint64_t)) == 0;
}

/*
 * Tree-guided next hop (`_lookup` equivalent). With a full root-to-destination
 * coordinate we do not need to search by tree distance: the destination is
 * either a direct neighbor, inside our subtree (pick the child whose path is a
 * prefix of the destination path), or outside it (go to the parent). This
 * avoids choosing a cross-link by distance and then dead-ending when the
 * returning tree hop is the incoming link.
 */
static iw_neighbor *iw_pick_coord(iw_state *s, const jnet_node_id *dst,
                                  const uint64_t *coord, size_t coord_len,
                                  jnet_link_id incoming, uint64_t *watermark)
{
    iw_neighbor *best = NULL;
    uint64_t self_dist;
    size_t i;

    if (s->coord_len == 0 || coord_len == 0 || coord[0] != s->coord[0] ||
        iw_coord_has_dup(coord, coord_len)) {
        iw_stat(s, JNET_ROUTE_STAT_COORD_NO_ROOT, 1);
        return NULL;
    }
    self_dist = iw_coord_dist(coord, coord_len, s->coord, s->coord_len);
    if (self_dist == UINT64_MAX || self_dist == 0 || self_dist > *watermark) {
        iw_stat(s, JNET_ROUTE_STAT_COORD_NO_ROOT, 1);
        return NULL;
    }
    *watermark = self_dist;

    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming || !n->coord_ok ||
            n->coord == NULL || n->coord_len != coord_len) {
            continue;
        }
        if (memcmp(n->coord, coord, coord_len * sizeof(uint64_t)) == 0) {
            return n; /* destination itself, direct link */
        }
    }
    if (coord_len > s->coord_len &&
        iw_coord_prefix(s->coord, s->coord_len, coord, coord_len)) {
        for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
            iw_neighbor *n = &s->links[i];

            if (!n->used || !n->up || n->id == incoming || !n->coord_ok ||
                n->coord == NULL || !iw_is_child(s, n) ||
                n->coord_len != s->coord_len + 1u) {
                continue;
            }
            if (!iw_coord_prefix(n->coord, n->coord_len, coord, coord_len)) {
                continue;
            }
            if (best == NULL || n->latency_ms < best->latency_ms) {
                best = n;
            }
        }
        if (best == NULL) {
            iw_stat(s, JNET_ROUTE_STAT_COORD_NO_CHILD, 1);
        }
        return best;
    }
    if (s->has_parent && s->parent_link != incoming) {
        best = iw_link_by_id(s, s->parent_link);
        if (best != NULL && best->up) {
            return best;
        }
    }
    iw_stat(s, JNET_ROUTE_STAT_COORD_NO_PARENT, 1);
    (void)dst;
    return NULL;
}

static int iw_forward_coord(iw_state *s, const jnet_node_id *dst,
                            const uint64_t *coord, size_t coord_len,
                            uint64_t *watermark, const uint8_t *frame,
                            size_t len, jnet_link_id incoming)
{
    iw_neighbor *next = iw_pick_coord(s, dst, coord, coord_len, incoming,
                                      watermark);

    if (next != NULL) {
        iw_stat(s, JNET_ROUTE_STAT_COORD_ROUTE, 1);
        if (iw_send_frame(s, next->id, frame, len) == JNET_OK) {
            return 0;
        }
        return -1;
    }
    iw_stat(s, JNET_ROUTE_STAT_COORD_FALLBACK, 1);
    return iw_forward(s, dst, frame, len, incoming);
}

static int iw_forward_lookup(iw_state *s, const jnet_node_id *dst,
                             const uint8_t *frame, size_t len,
                             jnet_link_id incoming)
{
    int sent = 0;
    size_t i;

    /*
     * Every link carries a Bloom of the nodes reachable on the far side:
     * child links hold that child's subtree, the parent link holds the rest of
     * the tree, and a non-tree link holds at least that peer. A lookup is
     * multicast to every link whose Bloom may contain the destination.
     *
     * Do not treat children as an exclusive alternative to the parent: at high
     * degrees a child Bloom false-positives on a large subtree, and the old
     * "parent only if no child matched" rule then pruned the only valid
     * upward branch.
     */
    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming || n->bloom == NULL) {
            continue;
        }
        if (iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            iw_send_frame(s, n->id, frame, len);
            sent = 1;
        }
    }
    if (sent == 0) {
        iw_stat(s, s->has_parent ? JNET_ROUTE_STAT_LOOKUP_DEAD_INCOMING
                                 : JNET_ROUTE_STAT_LOOKUP_DEAD_ROOT,
                1);
    }
    return sent ? 0 : -1;
}

static size_t iw_build_lookup(uint8_t *out, size_t cap, uint64_t request_id,
                              const jnet_node_id *origin,
                              const jnet_node_id *dst, uint8_t ttl,
                              const jnet_node_id *path, size_t path_len)
{
    size_t pos = 0;

    if (path_len > IW_MAX_PATH_NODES ||
        cap < 2u + JNET_NODE_ID_SIZE * 2u + 10u +
                  (path_len * JNET_NODE_ID_SIZE) + 10u) {
        return 0;
    }
    out[pos++] = IW_MAGIC;
    out[pos++] = (uint8_t)IW_PKT_PROTO_PATH_LOOKUP;
    if (!iw_put_varint(out, cap, &pos, request_id) ||
        !iw_put_varint(out, cap, &pos, ttl)) {
        return 0;
    }
    memcpy(out + pos, origin->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, dst->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    if (!iw_put_varint(out, cap, &pos, path_len)) {
        return 0;
    }
    if (path_len != 0) {
        if (cap - pos < path_len * JNET_NODE_ID_SIZE) {
            return 0;
        }
        memcpy(out + pos, path, path_len * JNET_NODE_ID_SIZE);
        pos += path_len * JNET_NODE_ID_SIZE;
    }
    return pos;
}

static int iw_notify_digest(uint8_t type, uint64_t request_id,
                            const jnet_node_id *origin,
                            const jnet_node_id *dst,
                            const jnet_node_id *path, size_t path_len,
                            const uint64_t *coord, size_t coord_len,
                            uint64_t seq, uint8_t out[32])
{
    static const char domain[] = "jnet-notify-v1";
    uint8_t buf[4096];
    size_t pos = 0;
    size_t i;
    size_t out_len = 32;
    size_t need = sizeof(domain) - 1u + 1u + 8u + 64u + 2u +
                  path_len * JNET_NODE_ID_SIZE + 1u +
                  coord_len * IW_TAG_BYTES + 8u;

    if (path_len > IW_MAX_PATH_NODES || coord_len > IW_COORD_MAX ||
        need > sizeof(buf)) {
        return 0;
    }
    memcpy(buf + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    buf[pos++] = type;
    for (i = 8; i != 0; --i) {
        buf[pos++] = (uint8_t)(request_id >> ((i - 1u) * 8u));
    }
    memcpy(buf + pos, origin->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(buf + pos, dst->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    buf[pos++] = (uint8_t)(path_len >> 8);
    buf[pos++] = (uint8_t)path_len;
    if (path_len != 0) {
        memcpy(buf + pos, path, path_len * JNET_NODE_ID_SIZE);
        pos += path_len * JNET_NODE_ID_SIZE;
    }
    buf[pos++] = (uint8_t)coord_len;
    for (i = 0; i < coord_len; ++i) {
        uint64_t value = coord[i];
        size_t b;

        for (b = 8; b != 0; --b) {
            buf[pos++] = (uint8_t)(value >> ((b - 1u) * 8u));
        }
    }
    for (i = 8; i != 0; --i) {
        buf[pos++] = (uint8_t)(seq >> ((i - 1u) * 8u));
    }
    return jnet_crypto_hash(JNET_ALG_HASH_SHA256, buf, pos, out, &out_len) ==
               JNET_OK &&
           out_len == 32;
}

static size_t iw_build_notify(iw_state *s, uint8_t *out, size_t cap,
                              uint64_t request_id,
                              const jnet_node_id *origin,
                              const jnet_node_id *dst, uint8_t type,
                              const jnet_node_id *path, size_t path_len,
                              const uint64_t *coord, uint8_t coord_len,
                              uint64_t seq, const uint8_t *signature,
                              size_t signature_len)
{
    size_t pos = 0;
    size_t i;

    if (path_len > IW_MAX_PATH_NODES || coord_len > IW_COORD_MAX ||
        cap < 2u + JNET_NODE_ID_SIZE * 2u + 10u +
                  (path_len * JNET_NODE_ID_SIZE) +
                  (coord_len * IW_TAG_BYTES) + 20u) {
        return 0;
    }
    out[pos++] = IW_MAGIC;
    out[pos++] = type;
    if (!iw_put_varint(out, cap, &pos, request_id)) {
        return 0;
    }
    memcpy(out + pos, origin->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, dst->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    if (!iw_put_varint(out, cap, &pos, path_len)) {
        return 0;
    }
    if (path_len != 0) {
        if (cap - pos < path_len * JNET_NODE_ID_SIZE) {
            return 0;
        }
        memcpy(out + pos, path, path_len * JNET_NODE_ID_SIZE);
        pos += path_len * JNET_NODE_ID_SIZE;
    }
    if (!iw_put_varint(out, cap, &pos, coord_len)) {
        return 0;
    }
    for (i = 0; i < coord_len; ++i) {
        iw_put_tag(out, &pos, coord[i]);
    }
    if (!iw_put_varint(out, cap, &pos, seq)) {
        return 0;
    }
    if (signature != NULL && signature_len != 0) {
        if (cap - pos >= 10u + signature_len &&
            iw_put_varint(out, cap, &pos, signature_len)) {
            memcpy(out + pos, signature, signature_len);
            pos += signature_len;
        }
    } else if ((type == (uint8_t)IW_PKT_PROTO_PATH_NOTIFY ||
                type == (uint8_t)IW_PKT_DATA_ACK) &&
               s->host.sign != NULL && iw_id_equal(&s->self, dst)) {
        uint8_t digest[32];
        uint8_t sig[JNET_SIG_MAX_SIGNATURE];
        size_t sig_len = sizeof(sig);

        if (iw_notify_digest(type, request_id, origin, dst, path, path_len,
                             coord, coord_len, seq, digest) &&
            s->host.sign(s->host.ctx, digest, sizeof(digest), sig,
                         &sig_len) == JNET_OK &&
            sig_len != 0 && sig_len <= 128u && cap - pos >= 10u + sig_len &&
            iw_put_varint(out, cap, &pos, sig_len)) {
            memcpy(out + pos, sig, sig_len);
            pos += sig_len;
        }
    }
    return pos;
}

static int iw_parse_notify(const uint8_t *body, size_t len, size_t *pos,
                           uint64_t *request_id, jnet_node_id *origin,
                           jnet_node_id *dst, jnet_node_id *path,
                           size_t *path_len, uint64_t *coord,
                           size_t *coord_len, uint64_t *seq,
                           const uint8_t **sig, size_t *sig_len)
{
    uint64_t count;
    uint64_t ccount;
    size_t i;

    if (!iw_get_varint(body, len, pos, request_id) ||
        !iw_take(body, len, pos, origin->bytes, sizeof(*origin)) ||
        !iw_take(body, len, pos, dst->bytes, sizeof(*dst)) ||
        !iw_get_varint(body, len, pos, &count) ||
        count > IW_MAX_PATH_NODES ||
        (size_t)count * JNET_NODE_ID_SIZE > len - *pos) {
        return 0;
    }
    if (count != 0 && !iw_take(body, len, pos, path,
                               (size_t)count * JNET_NODE_ID_SIZE)) {
        return 0;
    }
    if (!iw_get_varint(body, len, pos, &ccount) ||
        ccount > IW_COORD_MAX ||
        (size_t)ccount * IW_TAG_BYTES > len - *pos) {
        return 0;
    }
    for (i = 0; i < (size_t)ccount; ++i) {
        coord[i] = iw_get_tag(body, pos);
    }
    *seq = 0;
    if (*pos < len && !iw_get_varint(body, len, pos, seq)) {
        return 0;
    }
    *sig = NULL;
    *sig_len = 0;
    if (*pos < len) {
        uint64_t sl;

        if (!iw_get_varint(body, len, pos, &sl) ||
            sl > JNET_SIG_MAX_SIGNATURE || sl > len - *pos) {
            return 0;
        }
        *sig = body + *pos;
        *sig_len = (size_t)sl;
        *pos += (size_t)sl;
    }
    *path_len = (size_t)count;
    *coord_len = (size_t)ccount;
    return 1;
}

static int iw_verify_notify(iw_state *s, uint8_t type, uint64_t request_id,
                            const jnet_node_id *origin,
                            const jnet_node_id *dst,
                            const jnet_node_id *path, size_t path_len,
                            const uint64_t *coord, size_t coord_len,
                            uint64_t seq, const uint8_t *sig, size_t sig_len)
{
    uint8_t sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    uint8_t pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t sig_pk_len = sizeof(sig_pk);
    size_t pq_pk_len = sizeof(pq_pk);
    uint8_t digest[32];

    if (s->host.lookup_key == NULL) {
        return 1; /* no key directory on this host (sim/tests) */
    }
    if (s->host.lookup_key(s->host.ctx, dst, sig_pk, &sig_pk_len, pq_pk,
                           &pq_pk_len) != JNET_OK) {
        return 1; /* key not gossiped yet: keep availability */
    }
    if (sig == NULL || sig_len == 0) {
        return 0; /* key known: an unsigned notify is not acceptable */
    }
    if (!iw_notify_digest(type, request_id, origin, dst, path, path_len, coord,
                          coord_len, seq, digest)) {
        return 0;
    }
    return jnet_crypto_verify(JNET_ALG_SIG_ED25519, sig_pk, sig_pk_len, digest,
                              sizeof(digest), sig, sig_len) == JNET_OK;
}

static iw_pending *iw_pending_new_ex(iw_state *s, uint64_t request_id,
                                     const jnet_node_id *dst, int internal,
                                     uint64_t data_id)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING; ++i) {
        if (!s->pending[i].used) {
            s->pending[i].used = 1;
            s->pending[i].internal = internal;
            s->pending[i].request_id = request_id;
            s->pending[i].data_id = data_id;
            s->pending[i].dst = *dst;
            s->pending[i].expires = s->now + s->cfg.lookup_timeout_ms;
            return &s->pending[i];
        }
    }
    return NULL;
}

static iw_pending *iw_pending_new(iw_state *s, uint64_t request_id,
                                  const jnet_node_id *dst)
{
    return iw_pending_new_ex(s, request_id, dst, 0, 0);
}

static iw_pending *iw_pending_find(iw_state *s, uint64_t request_id)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING; ++i) {
        if (s->pending[i].used &&
            s->pending[i].request_id == request_id) {
            return &s->pending[i];
        }
    }
    return NULL;
}

static iw_pending *iw_pending_for_data(iw_state *s, uint64_t data_id)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING; ++i) {
        if (s->pending[i].used && s->pending[i].internal &&
            s->pending[i].data_id == data_id) {
            return &s->pending[i];
        }
    }
    return NULL;
}

static iw_pending *iw_pending_for_dst(iw_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING; ++i) {
        if (s->pending[i].used && s->pending[i].internal &&
            iw_id_equal(&s->pending[i].dst, dst)) {
            return &s->pending[i];
        }
    }
    return NULL;
}

static iw_pending_data *iw_data_find(iw_state *s, uint64_t request_id);

static void iw_data_retry_dst(iw_state *s, const jnet_node_id *dst,
                              jnet_time_ms delay)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        iw_pending_data *d = &s->pending_data[i];

        if (!d->used || d->wire_sent || !iw_id_equal(&d->dst, dst)) {
            continue;
        }
        if (d->attempts >= 3u) {
            iw_data_clear(s, d);
        } else {
            d->retry_at = s->now + delay;
        }
    }
}

static void iw_complete_lookup(iw_state *s, iw_pending *p, jnet_status status,
                               const jnet_node_id *path, size_t path_len)
{
    int internal = p->internal;
    jnet_node_id full[IW_MAX_PATH_NODES + 1u];

    if (status == JNET_OK) {
        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_OK, 1);
    } else if (status == JNET_ERR_TIMEOUT) {
        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_TIMEOUT, 1);
    } else {
        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_NO_ROUTE, 1);
    }
    size_t full_len = 0;
    size_t i;

    if (status == JNET_OK) {
        full[full_len++] = s->self;
        for (i = 0; i < path_len && full_len < IW_MAX_PATH_NODES + 1u; ++i) {
            if (!iw_id_equal(&path[i], &s->self)) {
                full[full_len++] = path[i];
            }
        }
    }
    if (internal) {
        iw_data_retry_dst(s, &p->dst,
                          status == JNET_OK ? 1u : 200u);
    }
    if (!internal && s->host.lookup_result != NULL) {
        s->host.lookup_result(s->host.ctx, &p->dst, p->request_id, status,
                              status == JNET_OK ? full : NULL,
                              status == JNET_OK ? full_len : 0u);
    }
    p->used = 0;
}

static int iw_throttle_allow(iw_state *s, const jnet_node_id *dst)
{
    jnet_time_ms window = s->cfg.lookup_timeout_ms / 4u;
    iw_throttle *slot = NULL;
    size_t i;

    if (window < 100u) {
        window = 100u;
    }
    for (i = 0; i < sizeof(s->throttle) / sizeof(s->throttle[0]); ++i) {
        iw_throttle *t = &s->throttle[i];

        if (t->used && iw_id_equal(&t->dst, dst)) {
            if (s->now >= t->last && s->now - t->last < window) {
                return 0;
            }
            slot = t;
            break;
        }
        if (!t->used && slot == NULL) {
            slot = t;
        }
    }
    if (slot == NULL) {
        slot = &s->throttle[0];
        for (i = 1; i < sizeof(s->throttle) / sizeof(s->throttle[0]); ++i) {
            if (s->throttle[i].last < slot->last) {
                slot = &s->throttle[i];
            }
        }
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->last = s->now;
    return 1;
}

static int iw_start_internal_lookup(iw_state *s, iw_pending_data *d,
                                    int force)
{
    uint8_t frame[IW_FRAME_MAX];
    uint64_t request_id;
    iw_pending *p;
    size_t len;

    d->wire_sent = 0;
    if (d->attempts >= 3u || iw_pending_for_data(s, d->request_id) != NULL ||
        iw_pending_for_dst(s, &d->dst) != NULL) {
        return 0;
    }
    if (!force && !iw_throttle_allow(s, &d->dst)) {
        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_THROTTLED, 1);
        return 1;
    }
    JNET_TRACE_ID_AT(s->now, "lookup", &d->dst);
    request_id = IW_INTERNAL_LOOKUP_BIT | (++s->next_lookup_id);
    p = iw_pending_new_ex(s, request_id, &d->dst, 1, d->request_id);
    if (p == NULL) {
        return -1;
    }
    len = iw_build_lookup(frame, sizeof(frame), request_id, &s->self, &d->dst,
                          s->cfg.max_hops != 0 ? s->cfg.max_hops
                                               : IW_TTL_MAX,
                          NULL, 0);
    if (len == 0 || iw_forward_lookup(s, &d->dst, frame, len,
                                      JNET_LINK_NONE) != 0) {
        iw_complete_lookup(s, p, JNET_ERR_NO_ROUTE, NULL, 0);
        return -1;
    }
    return 0;
}

static int iw_allow_broken(iw_state *s)
{
    if (s->last_refill == 0) {
        s->last_refill = s->now;
        s->broken_tokens = IW_BROKEN_BURST;
    }
    if (s->now > s->last_refill) {
        uint64_t elapsed = (uint64_t)(s->now - s->last_refill);
        uint64_t add = (elapsed * IW_BROKEN_RATE) / 1000u;

        if (add != 0) {
            uint64_t tokens = (uint64_t)s->broken_tokens + add;
            if (tokens > IW_BROKEN_BURST) {
                tokens = IW_BROKEN_BURST;
            }
            s->broken_tokens = (uint32_t)tokens;
            s->last_refill = s->now;
        }
    }
    if (s->broken_tokens == 0) {
        return 0;
    }
    --s->broken_tokens;
    return 1;
}

/*
 * Destination sequence for PATH_NOTIFY. `now` is monotonic uptime in the real
 * host (and sim time in tests), so multiplying by 1000 keeps sequences
 * increasing across process restarts without a wall clock in the route API.
 */
static uint64_t iw_next_path_seq(iw_state *s)
{
    uint64_t next = s->now * 1000u;

    if (next <= s->path_seq) {
        next = s->path_seq + 1u;
    }
    s->path_seq = next;
    return next;
}

static void iw_send_notify_link(iw_state *s, jnet_link_id link,
                                const jnet_node_id *origin,
                                const jnet_node_id *dst, uint64_t request_id,
                                uint8_t type, const jnet_node_id *path,
                                size_t path_len, const uint64_t *coord,
                                uint8_t coord_len, uint64_t seq)
{
    uint8_t frame[IW_FRAME_MAX];
    size_t len = iw_build_notify(s, frame, sizeof(frame), request_id, origin,
                                 dst, type, path, path_len, coord, coord_len,
                                 seq, NULL, 0);

    if (len != 0) {
        iw_send_frame(s, link, frame, len);
    }
}

static void iw_send_notify_coord(iw_state *s, const jnet_node_id *origin,
                                 const jnet_node_id *dst, uint64_t request_id,
                                 uint8_t type, const uint64_t *coord,
                                 uint8_t coord_len, uint64_t seq)
{
    uint8_t frame[IW_FRAME_MAX];
    size_t len;

    if (type == (uint8_t)IW_PKT_PROTO_PATH_BROKEN && !iw_allow_broken(s)) {
        return;
    }
    len = iw_build_notify(s, frame, sizeof(frame), request_id, origin, dst,
                          type, NULL, 0, coord, coord_len, seq, NULL, 0);
    if (len == 0) {
        return;
    }
    if (coord != NULL && coord_len != 0) {
        uint64_t watermark = UINT64_MAX;

        if (iw_forward_coord(s, origin, coord, coord_len, &watermark, frame,
                             len, JNET_LINK_NONE) == 0) {
            return;
        }
    }
    (void)iw_forward_lookup(s, origin, frame, len, JNET_LINK_NONE);
}

static void iw_send_ack(iw_state *s, const jnet_node_id *src,
                        const jnet_node_id *dst, uint64_t request_id,
                        const uint64_t *from, uint8_t from_len)
{
    iw_send_notify_coord(s, src, dst, request_id, (uint8_t)IW_PKT_DATA_ACK,
                         from, from_len, 0);
}

static void iw_handle_announce_sig(iw_state *s, jnet_link_id link,
                                   const uint8_t *body, size_t len)
{
    jnet_node_id sender;
    uint8_t hash[32];
    uint64_t sig_len_raw;
    const uint8_t *sig;
    uint8_t sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    uint8_t pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    size_t sig_pk_len = sizeof(sig_pk);
    size_t pq_pk_len = sizeof(pq_pk);
    size_t pos = 0;
    iw_neighbor *n = iw_link_by_id(s, link);

    if (n == NULL ||
        !iw_take(body, len, &pos, sender.bytes, sizeof(sender)) ||
        !iw_take(body, len, &pos, hash, sizeof(hash)) ||
        !iw_get_varint(body, len, &pos, &sig_len_raw) ||
        sig_len_raw == 0 || sig_len_raw > JNET_SIG_MAX_SIGNATURE ||
        sig_len_raw > len - pos) {
        return;
    }
    sig = body + pos;
    if (!iw_id_equal(&sender, &n->peer) || !n->announce_hash_valid ||
        memcmp(hash, n->announce_hash, sizeof(hash)) != 0 ||
        s->host.lookup_key == NULL) {
        return;
    }
    if (s->host.lookup_key(s->host.ctx, &sender, sig_pk, &sig_pk_len, pq_pk,
                           &pq_pk_len) != JNET_OK) {
        return;
    }
    if (jnet_crypto_verify(JNET_ALG_SIG_ED25519, sig_pk, sig_pk_len, hash,
                           sizeof(hash), sig, (size_t)sig_len_raw) != JNET_OK) {
        if (!n->announce_bad) {
            n->announce_bad = 1;
            iw_recompute(s);
        }
        return;
    }
    n->announce_bad = 0;
}

static void iw_handle_announce(iw_state *s, jnet_link_id link,
                               const uint8_t *body, size_t len)
{
    jnet_node_id sender;
    jnet_node_id root;
    jnet_node_id parent;
    uint64_t root_seq;
    uint64_t depth;
    uint64_t coord_len;
    uint64_t coord[IW_COORD_MAX];
    uint64_t bloom_len;
    uint64_t announce_seq = 0;
    int has_announce_seq = 0;
    size_t pos = 0;
    size_t i;
    const uint8_t *bloom_data;
    iw_neighbor *n = iw_link_by_id(s, link);

    if (n == NULL || !iw_take(body, len, &pos, sender.bytes, sizeof(sender)) ||
        !iw_take(body, len, &pos, root.bytes, sizeof(root)) ||
        !iw_take(body, len, &pos, parent.bytes, sizeof(parent)) ||
        !iw_get_varint(body, len, &pos, &root_seq) ||
        !iw_get_varint(body, len, &pos, &depth) ||
        !iw_get_varint(body, len, &pos, &coord_len) ||
        coord_len > IW_COORD_MAX ||
        coord_len * IW_TAG_BYTES > len - pos) {
        return;
    }
    if (!jnet_node_id_equal(&sender, &n->peer)) {
        return; /* announce sender must match the authenticated link peer */
    }
    for (i = 0; i < (size_t)coord_len; ++i) {
        coord[i] = iw_get_tag(body, &pos);
    }
    if (!iw_get_varint(body, len, &pos, &bloom_len) ||
        bloom_len > len - pos || depth > 254u) {
        return;
    }
    bloom_data = body + pos;
    pos += (size_t)bloom_len;
    if (pos < len) {
        if (!iw_get_varint(body, len, &pos, &announce_seq)) {
            return;
        }
        has_announce_seq = 1;
    }
    if (has_announce_seq && n->announce_seq != 0 &&
        announce_seq <= n->announce_seq) {
        /* Duplicates still prove liveness, but must not roll back state. */
        n->last_seen = s->now;
        iw_stat(s, JNET_ROUTE_STAT_ANNOUNCE_STALE, 1);
        return;
    }
    if (has_announce_seq) {
        n->announce_seq = announce_seq;
    }
    if (n->bloom == NULL) {
        n->bloom = iw_bloom_new(s);
        if (n->bloom == NULL) {
            return;
        }
    }
    if (!iw_bloom_decode(n->bloom, bloom_data, (size_t)bloom_len)) {
        return;
    }
    n->coord_len = 0;
    if (coord_len != 0) {
        if (!iw_neighbor_coord_set(s, n, coord, (uint8_t)coord_len)) {
            n->coord_ok = 0;
        }
    }
    n->coord_ok = coord_len != 0 &&
                  n->coord != NULL &&
                  coord[0] == iw_tag_of(&root) &&
                  coord[coord_len - 1u] == iw_tag_of(&sender) &&
                  coord_len == depth + 1u &&
                  !iw_coord_has_dup(coord, (size_t)coord_len);
    if (n->coord_ok && !jnet_node_id_is_zero(&parent) &&
        !iw_id_equal(&parent, &sender)) {
        if (coord_len < 2u ||
            coord[coord_len - 2u] != iw_tag_of(&parent)) {
            n->coord_ok = 0;
        }
    }
    n->peer = sender;
    n->root = root;
    n->parent_id = parent;
    n->root_seq = (uint32_t)root_seq;
    n->depth = (uint8_t)depth;
    n->last_seen = s->now;
    {
        uint8_t hash[32];
        size_t hash_len = sizeof(hash);

        if (jnet_crypto_hash(JNET_ALG_HASH_SHA256, body, len, hash,
                             &hash_len) == JNET_OK &&
            hash_len == sizeof(hash)) {
            memcpy(n->announce_hash, hash, sizeof(hash));
            n->announce_hash_valid = 1;
        } else {
            n->announce_hash_valid = 0;
        }
    }
    iw_recompute(s);
    if (s->has_parent && s->parent_link == link) {
        iw_refresh_coord(s);
    }
}

static size_t iw_build_traffic(uint64_t request_id, const jnet_node_id *src,
                               const jnet_node_id *dst, uint8_t ttl,
                               const uint64_t *coord, uint8_t coord_len,
                               uint64_t watermark, const uint64_t *from,
                               uint8_t from_len, uint64_t path_seq,
                               const uint8_t *data, size_t len, uint8_t *out,
                               size_t cap)
{
    size_t pos = 0;
    size_t i;

    if (coord_len > IW_COORD_MAX || from_len > IW_COORD_MAX ||
        cap < 2u + 10u + JNET_NODE_ID_SIZE * 2u + 1u + 40u +
                  (coord_len + from_len) * IW_TAG_BYTES + len) {
        return 0;
    }
    out[pos++] = IW_MAGIC;
    out[pos++] = (uint8_t)IW_PKT_TRAFFIC;
    if (!iw_put_varint(out, cap, &pos, request_id)) {
        return 0;
    }
    memcpy(out + pos, src->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, dst->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    out[pos++] = ttl;
    if (!iw_put_varint(out, cap, &pos, coord_len)) {
        return 0;
    }
    for (i = 0; i < coord_len; ++i) {
        iw_put_tag(out, &pos, coord[i]);
    }
    if (!iw_put_varint(out, cap, &pos, watermark)) {
        return 0;
    }
    if (!iw_put_varint(out, cap, &pos, from_len)) {
        return 0;
    }
    for (i = 0; i < from_len; ++i) {
        iw_put_tag(out, &pos, from[i]);
    }
    if (!iw_put_varint(out, cap, &pos, path_seq)) {
        return 0;
    }
    if (len != 0) {
        memcpy(out + pos, data, len);
        pos += len;
    }
    return pos;
}

static iw_pending_data *iw_data_find(iw_state *s, uint64_t request_id)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        if (s->pending_data[i].used &&
            s->pending_data[i].request_id == request_id) {
            return &s->pending_data[i];
        }
    }
    return NULL;
}

static iw_pending_data *iw_data_new(iw_state *s, const jnet_node_id *dst,
                                    const uint8_t *data, size_t len)
{
    size_t i;

    if (len > s->cfg.max_payload) {
        return NULL;
    }
    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        if (!s->pending_data[i].used) {
            iw_pending_data *p = &s->pending_data[i];

            memset(p, 0, sizeof(*p));
            p->used = 1;
            p->request_id = ++s->next_data_id;
            if (p->request_id == 0) {
                p->request_id = ++s->next_data_id;
            }
            p->dst = *dst;
            p->attempts = 1;
            p->expires = s->now +
                         (s->cfg.pending_ttl_ms != 0
                              ? s->cfg.pending_ttl_ms
                              : (s->cfg.lookup_timeout_ms * 3u));
            p->len = len;
            if (len != 0) {
                p->data = (uint8_t *)s->host.alloc.alloc(s->host.alloc.ctx,
                                                         len);
                if (p->data == NULL) {
                    memset(p, 0, sizeof(*p));
                    return NULL;
                }
                memcpy(p->data, data, len);
            }
            return p;
        }
    }
    return NULL;
}

static int iw_data_transmit(iw_state *s, iw_pending_data *p)
{
    uint8_t frame[IW_FRAME_MAX];
    const uint64_t *coord = NULL;
    uint8_t coord_len = 0;
    const uint64_t *from = s->cfg.use_coords ? s->coord : NULL;
    uint8_t from_len = s->cfg.use_coords ? s->coord_len : 0;
    uint64_t watermark = UINT64_MAX;
    uint64_t path_seq = 0;
    uint8_t ttl = s->cfg.max_hops != 0 ? s->cfg.max_hops : IW_TTL_MAX;
    size_t len;
    iw_path_entry *pe = iw_path_find(s, &p->dst);

    if (pe != NULL) {
        path_seq = pe->seq;
        pe->expires = s->now + (s->cfg.lookup_timeout_ms * 2u);
    }
    if (s->cfg.use_coords) {
        iw_coord_entry *ce = iw_coord_find(s, &p->dst);

        if (ce != NULL) {
            coord = ce->coord;
            coord_len = ce->coord_len;
            path_seq = ce->seq;
            /* Keep an actively used path warm across short idle gaps so the
             * next stream does not pay for a fresh lookup. */
            ce->expires = s->now + (s->cfg.lookup_timeout_ms * 2u);
        }
    }
    if (coord != NULL && s->coord_len != 0 && coord[0] == s->coord[0]) {
        watermark = iw_coord_dist(coord, coord_len, s->coord, s->coord_len);
    }
    if (coord != NULL) {
        iw_stat(s, JNET_ROUTE_STAT_COORD_DATA, 1);
    }
    len = iw_build_traffic(p->request_id, &s->self, &p->dst, ttl, coord,
                           coord_len, watermark, from, from_len, path_seq,
                           p->data, p->len, frame, sizeof(frame));
    if (len == 0 && coord_len != 0) {
        coord = NULL;
        coord_len = 0;
        watermark = UINT64_MAX;
        len = iw_build_traffic(p->request_id, &s->self, &p->dst, ttl, NULL, 0,
                               watermark, from, from_len, path_seq, p->data,
                               p->len, frame, sizeof(frame));
    }
    if (len == 0) {
        return -1;
    }
    if (coord != NULL) {
        int rc = iw_forward_coord(s, &p->dst, coord, coord_len, &watermark,
                                  frame, len, JNET_LINK_NONE);

        p->wire_sent = rc == 0;
        return rc;
    }
    {
        int rc = iw_forward(s, &p->dst, frame, len, JNET_LINK_NONE);

        p->wire_sent = rc == 0;
        return rc;
    }
}

static void iw_handle_data(iw_state *s, jnet_link_id link, const uint8_t *frame,
                           size_t len)
{
    uint64_t request_id;
    uint64_t coord_len_raw;
    uint64_t coord[IW_COORD_MAX];
    uint64_t from_len_raw;
    uint64_t from[IW_COORD_MAX];
    jnet_node_id src;
    jnet_node_id dst;
    uint8_t ttl;
    size_t pos = 2;
    size_t i;
    size_t ttl_pos;
    size_t payload_len;
    const uint8_t *payload;
    uint8_t coord_len;
    uint8_t from_len;
    uint64_t watermark;
    uint64_t path_seq;

    if (!iw_get_varint(frame, len, &pos, &request_id) ||
        !iw_take(frame, len, &pos, src.bytes, sizeof(src)) ||
        !iw_take(frame, len, &pos, dst.bytes, sizeof(dst)) ||
        !iw_take(frame, len, &pos, &ttl, sizeof(ttl))) {
        return;
    }
    ttl_pos = pos - 1u;
    if (!iw_get_varint(frame, len, &pos, &coord_len_raw) ||
        coord_len_raw > IW_COORD_MAX ||
        coord_len_raw * IW_TAG_BYTES > len - pos) {
        return;
    }
    for (i = 0; i < (size_t)coord_len_raw; ++i) {
        coord[i] = iw_get_tag(frame, &pos);
    }
    if (!iw_get_varint(frame, len, &pos, &watermark) ||
        !iw_get_varint(frame, len, &pos, &from_len_raw) ||
        from_len_raw > IW_COORD_MAX ||
        from_len_raw * IW_TAG_BYTES > len - pos) {
        return;
    }
    for (i = 0; i < (size_t)from_len_raw; ++i) {
        from[i] = iw_get_tag(frame, &pos);
    }
    if (!iw_get_varint(frame, len, &pos, &path_seq)) {
        return;
    }
    coord_len = (uint8_t)coord_len_raw;
    from_len = (uint8_t)from_len_raw;
    payload = frame + pos;
    payload_len = len - pos;
    if (iw_id_equal(&dst, &s->self)) {
        if (s->host.deliver != NULL) {
            s->host.deliver(s->host.ctx, &src, &dst, payload, payload_len);
        }
        if (!s->cfg.disable_data_ack) {
            iw_send_ack(s, &src, &dst, request_id, from, from_len);
        }
        return;
    }
    if (ttl <= 1u) {
        iw_stat(s, JNET_ROUTE_STAT_DATA_BROKEN, 1);
        iw_send_notify_coord(s, &src, &dst, request_id,
                             (uint8_t)IW_PKT_PROTO_PATH_BROKEN, from, from_len,
                             path_seq);
        return;
    }
    /*
     * Forward the received frame in place. Rebuilding it with
     * iw_build_traffic() copied the whole 64 KB payload at every hop, which
     * was the main per-hop cost on the 6-hop line. The only field that
     * changes on a normal forward is TTL; coord/from/path are preserved.
     */
    ((uint8_t *)(uintptr_t)frame)[ttl_pos] = (uint8_t)(ttl - 1u);
    if (coord_len != 0) {
        if (iw_forward_coord(s, &dst, coord, coord_len, &watermark, frame, len,
                             link) == 0) {
            return;
        }
    } else if (iw_forward(s, &dst, frame, len, link) == 0) {
        return;
    }
    iw_stat(s, JNET_ROUTE_STAT_DATA_BROKEN, 1);
    iw_send_notify_coord(s, &src, &dst, request_id,
                         (uint8_t)IW_PKT_PROTO_PATH_BROKEN, from, from_len,
                         path_seq);
}

static void iw_handle_lookup(iw_state *s, jnet_link_id link,
                             const uint8_t *body, size_t len)
{
    uint64_t request_id;
    uint64_t ttl;
    uint64_t path_count;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id path[IW_MAX_PATH_NODES];
    size_t pos = 0;

    if (!iw_get_varint(body, len, &pos, &request_id) ||
        !iw_get_varint(body, len, &pos, &ttl) ||
        !iw_take(body, len, &pos, origin.bytes, sizeof(origin)) ||
        !iw_take(body, len, &pos, dst.bytes, sizeof(dst)) ||
        !iw_get_varint(body, len, &pos, &path_count) ||
        path_count > IW_MAX_PATH_NODES ||
        (size_t)path_count * JNET_NODE_ID_SIZE > len - pos ||
        (path_count != 0 &&
         !iw_take(body, len, &pos, path,
                  (size_t)path_count * JNET_NODE_ID_SIZE))) {
        return;
    }
    if (iw_id_equal(&dst, &s->self)) {
        if ((request_id & IW_INTERNAL_LOOKUP_BIT) == 0) {
            iw_stat(s, JNET_ROUTE_STAT_LOOKUP_HIT, 1);
        }
        if ((size_t)path_count < IW_MAX_PATH_NODES &&
            !iw_path_contains(path, (size_t)path_count, &s->self)) {
            path[path_count++] = s->self;
        }
        iw_send_notify_link(s, link, &origin, &dst, request_id,
                            (uint8_t)IW_PKT_PROTO_PATH_NOTIFY,
                            path, (size_t)path_count, s->coord,
                            s->coord_len, iw_next_path_seq(s));
        return;
    }
    if (ttl <= 1u) {
        size_t send_len = (size_t)path_count;

        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_TTL, 1);
        if (send_len < IW_MAX_PATH_NODES &&
            !iw_path_contains(path, send_len, &s->self)) {
            path[send_len++] = s->self;
        }
        iw_send_notify_link(s, link, &origin, &dst, request_id,
                            (uint8_t)IW_PKT_PROTO_PATH_BROKEN, path, send_len,
                            NULL, 0, 0);
        return;
    }
    if ((size_t)path_count >= IW_MAX_PATH_NODES - 1u) {
        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_PATH_FULL, 1);
        iw_send_notify_link(s, link, &origin, &dst, request_id,
                            (uint8_t)IW_PKT_PROTO_PATH_BROKEN, path,
                            (size_t)path_count, NULL, 0, 0);
        return;
    }
    path[path_count++] = s->self;
    iw_reverse_store(s, request_id, &origin, &dst, link);
    {
        uint8_t frame[IW_FRAME_MAX];
        size_t frame_len = iw_build_lookup(frame, sizeof(frame), request_id,
                                           &origin, &dst, (uint8_t)(ttl - 1u),
                                           path, (size_t)path_count);

        if (frame_len == 0 ||
            iw_forward_lookup(s, &dst, frame, frame_len, link) != 0) {
            iw_stat(s, JNET_ROUTE_STAT_LOOKUP_DEAD_END, 1);
            iw_send_notify_link(s, link, &origin, &dst, request_id,
                                (uint8_t)IW_PKT_PROTO_PATH_BROKEN, path,
                                (size_t)path_count, NULL, 0, 0);
        }
    }
}

static void iw_handle_notify(iw_state *s, jnet_link_id link,
                             const uint8_t *body, size_t len, int broken)
{
    uint64_t request_id;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id path[IW_MAX_PATH_NODES];
    uint64_t coord[IW_COORD_MAX];
    size_t coord_len = 0;
    size_t path_len = 0;
    uint64_t seq = 0;
    size_t pos = 0;
    const uint8_t *sig = NULL;
    size_t sig_len = 0;
    iw_pending *p;

    if (!iw_parse_notify(body, len, &pos, &request_id, &origin, &dst,
                         path, &path_len, coord, &coord_len, &seq, &sig,
                         &sig_len)) {
        return;
    }
    if (!broken &&
        !iw_verify_notify(s, (uint8_t)IW_PKT_PROTO_PATH_NOTIFY, request_id,
                          &origin, &dst, path, path_len, coord, coord_len,
                          seq, sig, sig_len)) {
        return;
    }
    if (broken) {
        if (seq == 0) {
            iw_path_remove(s, &dst);
        } else {
            iw_path_entry *pe = iw_path_find(s, &dst);
            iw_coord_entry *ce = iw_coord_find(s, &dst);

            if (pe != NULL && pe->seq <= seq) {
                iw_path_remove(s, &dst);
            }
            if (ce != NULL && ce->seq <= seq) {
                iw_coord_remove(s, &dst);
            }
        }
    } else {
        iw_cache_notify_path(s, &dst, path, path_len, seq);
        iw_coord_store(s, &dst, coord, coord_len, seq);
        JNET_TRACE_ID_AT(s->now, "path", &dst);
    }
    if (iw_id_equal(&origin, &s->self)) {
        p = iw_pending_find(s, request_id);
        if (p != NULL) {
            if (broken) {
                /*
                 * PATH_BROKEN is advisory. A multicast lookup may have other
                 * live branches whose NOTIFY is still in flight; failing the
                 * whole lookup on the first broken branch caused most of the
                 * 5000/10000 no-route losses. Keep waiting for a successful
                 * NOTIFY or the normal lookup timeout.
                 */
                iw_stat(s, JNET_ROUTE_STAT_LOOKUP_BROKEN, 1);
                return;
            }
            iw_complete_lookup(s, p, JNET_OK, path, path_len);
            return;
        }
        if (broken) {
            iw_pending_data *d = iw_data_find(s, request_id);

            if (d != NULL) {
                /* Keep the frame (the upper layer thinks it was sent) and
                 * refresh the lookup instead of dropping it on the third
                 * broken branch. */
                d->attempts = 0;
                d->wire_sent = 0;
                (void)iw_start_internal_lookup(s, d, 0);
            }
        }
        return;
    }
    {
        uint8_t frame[IW_FRAME_MAX];
        size_t frame_len = iw_build_notify(
            s, frame, sizeof(frame), request_id, &origin, &dst,
            broken ? (uint8_t)IW_PKT_PROTO_PATH_BROKEN
                   : (uint8_t)IW_PKT_PROTO_PATH_NOTIFY,
            path, path_len, coord, (uint8_t)coord_len, seq, sig, sig_len);

        if (frame_len != 0) {
            jnet_link_id back = JNET_LINK_NONE;

            if (iw_notify_path_link(s, path, path_len, &back) ||
                iw_reverse_take(s, request_id, &origin, &dst, &back)) {
                iw_send_frame(s, back, frame, frame_len);
            } else {
                int routed = 0;

                if (coord_len != 0) {
                    uint64_t watermark = UINT64_MAX;

                    routed = iw_forward_coord(s, &origin, coord, coord_len,
                                              &watermark, frame, frame_len,
                                              link) == 0;
                }
                if (!routed) {
                    iw_stat(s, JNET_ROUTE_STAT_NOTIFY_REVERSE_MISS, 1);
                    (void)iw_forward_lookup(s, &origin, frame, frame_len,
                                            link);
                }
            }
        }
    }
}

static void iw_handle_ack(iw_state *s, jnet_link_id link,
                          const uint8_t *body, size_t len)
{
    uint64_t request_id;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id path[IW_MAX_PATH_NODES];
    uint64_t coord[IW_COORD_MAX];
    size_t coord_len = 0;
    size_t path_len = 0;
    uint64_t seq = 0;
    size_t pos = 0;
    const uint8_t *sig = NULL;
    size_t sig_len = 0;

    if (!iw_parse_notify(body, len, &pos, &request_id, &origin, &dst,
                         path, &path_len, coord, &coord_len, &seq, &sig,
                         &sig_len)) {
        return;
    }
    if (!iw_verify_notify(s, (uint8_t)IW_PKT_DATA_ACK, request_id, &origin,
                          &dst, path, path_len, coord, coord_len, seq, sig,
                          sig_len)) {
        return;
    }
    if (iw_id_equal(&origin, &s->self)) {
        iw_pending_data *d = iw_data_find(s, request_id);

        if (d != NULL) {
            iw_data_clear(s, d);
        }
        return;
    }
    {
        uint8_t frame[IW_FRAME_MAX];
        size_t frame_len = iw_build_notify(s, frame, sizeof(frame),
                                           request_id, &origin, &dst,
                                           (uint8_t)IW_PKT_DATA_ACK,
                                           path, path_len, coord,
                                           (uint8_t)coord_len, seq, sig,
                                           sig_len);

        if (frame_len != 0) {
            uint64_t watermark = UINT64_MAX;

            if (coord_len != 0 &&
                iw_forward_coord(s, &origin, coord, coord_len, &watermark,
                                 frame, frame_len, link) == 0) {
                return;
            }
            (void)iw_forward_lookup(s, &origin, frame, frame_len, link);
        }
    }
}

static jnet_status iw_init(void *state_ptr, const jnet_route_config *config,
                           const jnet_route_host *host)
{
    iw_state *s = (iw_state *)state_ptr;

    if (s == NULL || config == NULL || host == NULL ||
        jnet_node_id_is_zero(&config->self) || config->max_links == 0 ||
        config->max_links > IW_MAX_LINKS || config->announce_interval_ms == 0 ||
        config->parent_timeout_ms == 0 || config->lookup_timeout_ms == 0 ||
        config->max_payload == 0 || host->send == NULL ||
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
    s->root = config->self;
    s->root_seq = 1;
    s->depth = 0;
    s->parent_link = JNET_LINK_NONE;
    s->parent_since = 0u;
    s->broken_tokens = IW_BROKEN_BURST;
    iw_update_coord(s);
    return JNET_OK;
}

static void iw_fini(void *state_ptr)
{
    iw_state *s = (iw_state *)state_ptr;
    size_t i;

    if (s == NULL) {
        return;
    }
    for (i = 0; i < IW_MAX_LINKS; ++i) {
        iw_bloom_free(s, s->links[i].bloom);
        s->links[i].bloom = NULL;
        if (s->links[i].coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, s->links[i].coord);
            s->links[i].coord = NULL;
            s->links[i].coord_cap = 0;
        }
    }
    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        iw_data_clear(s, &s->pending_data[i]);
    }
}

static jnet_status iw_event(void *state_ptr, const jnet_route_event *event)
{
    iw_state *s = (iw_state *)state_ptr;

    if (s == NULL || event == NULL) {
        return JNET_ERR_INVALID;
    }
    s->now = event->now_ms;
    switch (event->kind) {
    case JNET_ROUTE_EV_LINK_UP: {
        iw_neighbor *n = iw_link_by_id(s, event->link);

        if (n == NULL) {
            n = iw_link_alloc(s, event->link);
        }
        if (n == NULL) {
            return JNET_ERR_FULL;
        }
        n->up = 1;
        n->coord_len = 0;
        n->coord_ok = 0;
        n->peer = event->peer;
        n->root = event->peer;
        memset(&n->parent_id, 0, sizeof(n->parent_id));
        n->root_seq = 0;
        n->announce_seq = 0;
        n->depth = 255u;
        n->announce_hash_valid = 0;
        n->announce_bad = 0;
        n->latency_ms = event->metrics.latency_ms;
        n->last_seen = s->now;
        if (n->bloom == NULL) {
            n->bloom = iw_bloom_new(s);
            if (n->bloom == NULL) {
                return JNET_ERR_NOMEM;
            }
        }
        iw_bloom_init(n->bloom);
        iw_recompute(s);
        iw_announce_all(s);
        return JNET_OK;
    }
    case JNET_ROUTE_EV_LINK_DOWN: {
        iw_neighbor *n = iw_link_by_id(s, event->link);

        if (n != NULL) {
            n->up = 0;
            n->coord_len = 0;
            n->coord_ok = 0;
            if (n->coord != NULL) {
                s->host.alloc.free(s->host.alloc.ctx, n->coord);
                n->coord = NULL;
                n->coord_cap = 0;
            }
            iw_path_invalidate_peer(s, &n->peer);
            if (s->has_parent && s->parent_link == n->id) {
                s->has_parent = 0;
            }
            iw_bloom_free(s, n->bloom);
            n->bloom = NULL;
            n->used = 0;
        }
        iw_recompute(s);
        iw_announce_all(s);
        return JNET_OK;
    }
    case JNET_ROUTE_EV_RECV: {
        size_t pos = 2;

        if (event->data == NULL || event->len < 2 ||
            event->data[0] != IW_MAGIC) {
            return JNET_ERR_PROTOCOL;
        }
        switch (event->data[1]) {
        case IW_PKT_KEEPALIVE:
            iw_handle_heartbeat(s, event->link, event->data + 2u,
                                event->len - 2u);
            break;
        case IW_PKT_PROTO_ANNOUNCE:
            iw_handle_announce(s, event->link, event->data + pos,
                               event->len - pos);
            break;
        case IW_PKT_ANNOUNCE_SIG:
            iw_handle_announce_sig(s, event->link, event->data + pos,
                                   event->len - pos);
            break;
        case IW_PKT_TRAFFIC:
            iw_handle_data(s, event->link, event->data, event->len);
            break;
        case IW_PKT_PROTO_PATH_LOOKUP:
            iw_handle_lookup(s, event->link, event->data + pos,
                             event->len - pos);
            break;
        case IW_PKT_PROTO_PATH_NOTIFY:
            iw_handle_notify(s, event->link, event->data + pos,
                             event->len - pos, 0);
            break;
        case IW_PKT_PROTO_PATH_BROKEN:
            iw_handle_notify(s, event->link, event->data + pos,
                             event->len - pos, 1);
            break;
        case IW_PKT_DATA_ACK:
            iw_handle_ack(s, event->link, event->data + pos,
                          event->len - pos);
            break;
        default:
            break;
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_SEND: {
        iw_pending_data *p;

        if (event->data == NULL && event->len != 0) {
            return JNET_ERR_INVALID;
        }
        if (event->len > s->cfg.max_payload) {
            return JNET_ERR_LIMIT;
        }
        if (iw_id_equal(&event->dst, &s->self)) {
            if (s->host.deliver != NULL) {
                s->host.deliver(s->host.ctx, &s->self, &event->dst,
                                event->data, event->len);
            }
            return JNET_OK;
        }
        if (s->cfg.disable_data_ack) {
            iw_pending_data local;

            memset(&local, 0, sizeof(local));
            local.used = 1;
            local.request_id = ++s->next_data_id;
            if (local.request_id == 0) {
                local.request_id = ++s->next_data_id;
            }
            local.dst = event->dst;
            local.data = (uint8_t *)(uintptr_t)event->data;
            local.len = event->len;
            if (!iw_data_have_route(s, &event->dst)) {
                JNET_TRACE_ID_AT(s->now, "no_route", &event->dst);
                (void)iw_start_internal_lookup(s, &local, 0);
                return JNET_OK; /* dropped; the transport above retransmits */
            }
            (void)iw_data_transmit(s, &local);
            return JNET_OK;
        }
        p = iw_data_new(s, &event->dst, event->data, event->len);
        if (p == NULL) {
            return JNET_ERR_FULL;
        }
        if (!iw_data_have_route(s, &event->dst)) {
            /*
             * Ironwood queues traffic as a rumor while the pathfinder runs.
             * Without this, the first packet to an unknown destination went
             * out by greedy/coords and could be lost before any lookup.
             */
            if (iw_start_internal_lookup(s, p, 0) == 0) {
                iw_stat(s, JNET_ROUTE_STAT_DATA_RUMOR, 1);
                return JNET_OK;
            }
        }
        if (iw_data_transmit(s, p) != 0) {
            p->retry_at = s->now + 200u;
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_LOOKUP: {
        uint8_t frame[IW_FRAME_MAX];
        size_t len;
        iw_pending *p;
        uint64_t request_id = event->request_id;

        iw_stat(s, JNET_ROUTE_STAT_LOOKUP_START, 1);
        if (iw_id_equal(&event->dst, &s->self)) {
            jnet_node_id path[1] = { s->self };

            if (s->host.lookup_result != NULL) {
                s->host.lookup_result(s->host.ctx, &event->dst,
                                      event->request_id, JNET_OK, path, 1);
            }
            iw_stat(s, JNET_ROUTE_STAT_LOOKUP_OK, 1);
            return JNET_OK;
        }
        p = iw_pending_new(s, request_id, &event->dst);
        if (p == NULL) {
            return JNET_ERR_FULL;
        }
        len = iw_build_lookup(frame, sizeof(frame), request_id, &s->self,
                              &event->dst,
                              s->cfg.max_hops != 0 ? s->cfg.max_hops
                                                   : IW_TTL_MAX,
                              NULL, 0);
        if (len == 0 ||
            iw_forward_lookup(s, &event->dst, frame, len, JNET_LINK_NONE) !=
                0) {
            iw_complete_lookup(s, p, JNET_ERR_NO_ROUTE, NULL, 0);
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_TICK: {
        size_t i;
        int stale = 0;

        for (i = 0; i < IW_MAX_PENDING; ++i) {
            if (s->pending[i].used &&
                s->now >= s->pending[i].expires) {
                iw_complete_lookup(s, &s->pending[i], JNET_ERR_TIMEOUT,
                                   NULL, 0);
            }
        }
        for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
            iw_pending_data *d = &s->pending_data[i];

            if (!d->used) {
                continue;
            }
            if (s->now >= d->expires) {
                iw_data_clear(s, d);
                continue;
            }
            if (d->retry_at != 0 && s->now >= d->retry_at) {
                ++d->attempts;
                if (d->attempts >= 3u) {
                    /*
                     * Refresh the path after a few fruitless attempts but never
                     * drop the frame early: node/session already treats a
                     * successful route send as delivered. Only the TTL or an
                     * ACK releases it.
                     */
                    d->attempts = 0;
                    d->wire_sent = 0;
                    (void)iw_start_internal_lookup(s, d, 0);
                }
                if (iw_data_transmit(s, d) != 0) {
                    d->retry_at = s->now + 200u;
                } else {
                    d->retry_at = 0;
                }
            }
        }
        for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
            iw_neighbor *n = &s->links[i];

            if (n->used && n->up &&
                s->now >= n->last_seen &&
                s->now - n->last_seen > s->cfg.parent_timeout_ms) {
                if (s->has_parent && s->parent_link == n->id) {
                    s->has_parent = 0;
                    stale = 1;
                }
            }
        }
        if (stale) {
            iw_recompute(s);
        }
        if (s->cfg.heartbeat_interval_ms != 0 &&
            s->now - s->last_heartbeat >= s->cfg.heartbeat_interval_ms) {
            iw_heartbeat_all(s);
        }
        if (s->now - s->last_announce >= s->cfg.announce_interval_ms) {
            iw_announce_all(s);
        }
        return JNET_OK;
    }
    default:
        return JNET_OK;
    }
}

static size_t iw_map_snapshot(void *state, jnet_map_entry *out, size_t max)
{
    iw_state *s = (iw_state *)state;
    size_t total = 0;
    size_t written = 0;
    size_t i;

    if (s == NULL) {
        return 0;
    }
    ++total;
    if (out != NULL && written < max) {
        jnet_map_entry *e = &out[written++];

        memset(e, 0, sizeof(*e));
        e->id = s->self;
        e->root = s->root;
        if (s->has_parent) {
            e->parent = s->parent_id;
        }
        e->depth = s->depth;
        e->coords_len = s->coord_len;
        memcpy(e->coords, s->coord,
               (size_t)s->coord_len * sizeof(uint64_t));
        e->last_seen_ms = s->now;
        e->flags = JNET_MAP_FLAG_SELF |
                   (s->coord_len != 0 ? JNET_MAP_FLAG_COORDS : 0u);
    }
    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (!n->used) {
            continue;
        }
        ++total;
        if (out != NULL && written < max) {
            jnet_map_entry *e = &out[written++];

            memset(e, 0, sizeof(*e));
            e->id = n->peer;
            e->parent = n->parent_id;
            e->root = n->root;
            e->depth = n->depth;
            if (n->coord_ok && n->coord != NULL) {
                e->coords_len = n->coord_len;
                memcpy(e->coords, n->coord,
                       (size_t)n->coord_len * sizeof(uint64_t));
            }
            e->latency_ms = n->latency_ms;
            e->last_seen_ms = n->last_seen;
            e->flags = JNET_MAP_FLAG_PEER |
                       (n->up ? JNET_MAP_FLAG_UP : 0u) |
                       (e->coords_len != 0 ? JNET_MAP_FLAG_COORDS : 0u);
        }
    }
    return total;
}

static size_t iw_route_snapshot(void *state, jnet_route_entry *out,
                                size_t max)
{
    iw_state *s = (iw_state *)state;
    size_t total = 0;
    size_t written = 0;
    size_t i;

    if (s == NULL) {
        return 0;
    }
    for (i = 0; i < IW_MAX_PATHS; ++i) {
        const iw_path_entry *p = &s->paths[i];

        if (!p->used || p->expires <= s->now) {
            continue;
        }
        ++total;
        if (out != NULL && written < max) {
            out[written].dst = p->dst;
            out[written].next = p->next;
            out[written].expires_ms = p->expires;
            ++written;
        }
    }
    return total;
}

static int iw_has_route(void *state, const jnet_node_id *dst)
{
    iw_state *s = (iw_state *)state;
    size_t i;

    if (s == NULL || dst == NULL) {
        return 0;
    }
    if (iw_id_equal(dst, &s->self)) {
        return 1;
    }
    if (iw_link_by_peer(s, dst) != NULL) {
        return 1;
    }
    if (iw_path_find(s, dst) != NULL) {
        return 1;
    }
    if (iw_coord_find(s, dst) != NULL) {
        return 1;
    }
    for (i = 0; i < s->cfg.max_links && i < IW_MAX_LINKS; ++i) {
        iw_neighbor *n = &s->links[i];

        if (n->used && n->up && n->bloom != NULL &&
            iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            return 1;
        }
    }
    return 0;
}

static const jnet_route_algo_ops ironwood_mesh_ops = {
    "ironwood_mesh",
    JNET_ROUTE_ABI_VERSION,
    sizeof(iw_state),
    iw_init,
    iw_fini,
    iw_event,
    iw_map_snapshot,
    iw_route_snapshot,
    iw_has_route
};

const jnet_route_algo_ops *jnet_route_algo_ironwood_mesh(void)
{
    return &ironwood_mesh_ops;
}
