/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Exact-Ironwood backend (M1-16): routerInfo exchange, strict ancestry with
 * fallback, and port coordinates. This is a behavior-port of Ironwood routing,
 * not an upstream-wire implementation; jnet link/session/PQ layers and the
 * signed notify/announce additions still apply. Wire-incompatible with the
 * compact backend.
 */

#include "jnet/route.h"

#include <string.h>

#include "jnet/crypto.h"

#include "iw_bloom.h"
#include "iw_wire.h"

#define IW_MAGIC 0xA7u
#define IW_FRAME_MAX 67000u
#define IW_MAX_LINKS 64u
#define IW_LINK_MIN_CAP 4u
#define IW_MAX_PENDING 64u
#define IW_MAX_PENDING_DATA 128u
#define IW_MAX_PATHS 32u
#define IW_MAX_COORDS 8u
#define IW_MAX_PATH_NODES 32u
#define IW_MAX_REVERSE 16u
#define IW_COORD_MAX 32u
#define IW_TAG_BYTES 8u
/*
 * Port coordinates carry the root tag plus one port per hop and do not need
 * the tag-coordinate announce budget, so they get a larger depth limit. The
 * announce still uses IW_COORD_MAX tags to stay inside IW_FRAME_MAX with Bloom.
 */
#define IWF_COORD_CAP 64u
#define IW_TTL_MAX 64u
#define IW_BROKEN_RATE 100u
#define IW_BROKEN_BURST 200u
#define IW_COORD_TTL_MS 30000u
/* Internal re-lookups get their own id space so they cannot collide with
 * host-supplied request ids in the pending/reverse tables. */
#define IW_INTERNAL_LOOKUP_BIT 0x8000000000000000ULL
#define IWF_MAX_INFOS 32u
#define IWF_INFO_BATCH 8u
#define IWF_INFO_SIG_LEN 64u /* Ed25519 */
#define IWF_INFO_TTL_MS 120000u

typedef struct iwf_router_info {
    int used;
    jnet_node_id key;
    jnet_node_id parent;
    uint64_t port;
    uint64_t seq;
    uint32_t depth;
    jnet_time_ms expires;
    uint8_t sig[IWF_INFO_SIG_LEN];
    uint8_t sig_len;
    uint8_t psig[IWF_INFO_SIG_LEN];
    uint8_t psig_len;
} iwf_router_info;

typedef struct iwf_neighbor {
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
    uint64_t port;
    uint64_t peer_port;
    uint64_t *coord;
    uint8_t coord_cap;
    uint8_t coord_len;
    int coord_ok;
    uint64_t *port_coord; /* port path announced by this peer */
    uint8_t port_cap;
    uint8_t port_len;
    int port_ok;
    uint64_t announce_seq;
    jnet_time_ms last_sig_res;
    uint8_t announce_hash[32];
    int announce_hash_valid;
    int announce_bad;
    jnet_node_id info_parent;
    uint8_t info_depth;
    uint64_t info_self_seq;
    uint64_t info_sent_hash;
    int info_sent_once;
    iw_bloom *bloom;
} iwf_neighbor;

typedef struct iwf_pending {
    int used;
    int internal; /* data-triggered lookup; do not report to the host */
    uint64_t request_id;
    uint64_t data_id;
    jnet_node_id dst;
    jnet_time_ms expires;
} iwf_pending;

typedef struct iwf_pending_data {
    int used;
    int wire_sent;
    uint64_t request_id;
    jnet_node_id dst;
    unsigned int attempts;
    jnet_time_ms retry_at;
    jnet_time_ms expires;
    size_t len;
    uint8_t *data;
} iwf_pending_data;

/*
 * Path-informed next-hop cache. A successful PATH_LOOKUP returns the ordered
 * forward path; every node on it learns the next hop toward that destination.
 * Data forwarding prefers this cache over greedy/Bloom, which is the part the
 * compact model was missing compared with Ironwood's source-route pathfinder.
 */
typedef struct iwf_path_entry {
    int used;
    jnet_node_id dst;
    jnet_node_id next;
    uint64_t seq;
    jnet_time_ms learned;
    jnet_time_ms expires;
} iwf_path_entry;

/*
 * Destination coordinates learned from PATH_NOTIFY. Kept independently from
 * the next-hop path cache so coordinates survive cache expiry / cache_ttl=0
 * and can be used as a tree-routing fallback.
 */
typedef struct iwf_coord_entry {
    int used;
    jnet_node_id dst;
    uint64_t seq;
    uint64_t *coord;
    uint8_t coord_cap;
    uint8_t coord_len;
    jnet_time_ms expires;
} iwf_coord_entry;

typedef struct iwf_throttle {
    int used;
    jnet_node_id dst;
    jnet_time_ms last;
} iwf_throttle;

/*
 * Reverse-link entry for an in-flight lookup. Without it, PATH_NOTIFY has to
 * find the origin through Bloom again and can fail on a churned branch even
 * though the forward lookup succeeded. The notify then returns on the exact
 * link the lookup arrived from.
 */
typedef struct iwf_reverse {
    int used;
    uint64_t request_id;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_link_id link;
    jnet_time_ms expires;
} iwf_reverse;

typedef struct iwf_state {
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
    uint64_t self_port[IWF_COORD_CAP];
    uint8_t self_port_len;
    int self_port_ok;
    jnet_time_ms now;
    jnet_time_ms last_announce;
    jnet_time_ms last_heartbeat;
    iwf_neighbor *links;
    uint16_t links_cap;
    uint16_t links_max;
    iwf_pending pending[IW_MAX_PENDING];
    iwf_pending_data pending_data[IW_MAX_PENDING_DATA];
    iwf_path_entry paths[IW_MAX_PATHS];
    iwf_coord_entry coords[IW_MAX_COORDS];
    iwf_router_info infos[IWF_MAX_INFOS];
    uint64_t self_info_seq;
    int self_stmt_valid;
    jnet_node_id self_stmt_parent;
    uint64_t self_stmt_port;
    uint64_t self_stmt_seq;
    uint32_t self_stmt_depth;
    uint8_t self_stmt_sig[IWF_INFO_SIG_LEN];
    uint8_t self_stmt_sig_len;
    uint8_t self_psig[IWF_INFO_SIG_LEN];
    uint8_t self_psig_len;
    jnet_time_ms last_sig_req;
    iwf_throttle throttle[8];
    iwf_reverse reverse[IW_MAX_REVERSE];
    uint64_t next_data_id;
    uint64_t next_lookup_id;
    uint64_t path_seq;
    uint64_t announce_seq;
    uint32_t broken_tokens;
    jnet_time_ms last_refill;
} iwf_state;

static int iwf_id_less(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) < 0;
}

static int iwf_id_equal(const jnet_node_id *a, const jnet_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JNET_NODE_ID_SIZE) == 0;
}

static uint64_t iwf_tag_of(const jnet_node_id *id)
{
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        h ^= (uint64_t)id->bytes[i];
        h *= 1099511628211ULL;
    }
    return h != 0 ? h : 1;
}

static void iwf_put_tag(uint8_t *out, size_t *pos, uint64_t tag)
{
    size_t i;

    for (i = 0; i < IW_TAG_BYTES; ++i) {
        out[(*pos)++] = (uint8_t)(tag >> (56u - 8u * i));
    }
}

static uint64_t iwf_get_tag(const uint8_t *in, size_t *pos)
{
    uint64_t tag = 0;
    size_t i;

    for (i = 0; i < IW_TAG_BYTES; ++i) {
        tag = (tag << 8) | in[(*pos)++];
    }
    return tag;
}

static iw_bloom *iw_bloom_new(iwf_state *s)
{
    return (iw_bloom *)s->host.alloc.alloc(s->host.alloc.ctx,
                                            sizeof(iw_bloom));
}

static void iw_bloom_free(iwf_state *s, iw_bloom *bloom)
{
    if (bloom != NULL) {
        s->host.alloc.free(s->host.alloc.ctx, bloom);
    }
}

static void iwf_data_clear(iwf_state *s, iwf_pending_data *p)
{
    if (p->data != NULL) {
        s->host.alloc.free(s->host.alloc.ctx, p->data);
    }
    memset(p, 0, sizeof(*p));
}

static int iwf_take(const uint8_t *buf, size_t len, size_t *pos, void *out,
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

static int iwf_links_grow(iwf_state *s, size_t need)
{
    iwf_neighbor *new_links;
    size_t new_cap;

    if (need <= s->links_cap) {
        return 1;
    }
    if (need > s->links_max) {
        return 0;
    }
    new_cap = s->links_cap != 0 ? (size_t)s->links_cap * 2u : IW_LINK_MIN_CAP;
    if (new_cap < need) {
        new_cap = need;
    }
    if (new_cap > s->links_max) {
        new_cap = s->links_max;
    }
    new_links = (iwf_neighbor *)s->host.alloc.alloc(
        s->host.alloc.ctx, new_cap * sizeof(*new_links));
    if (new_links == NULL) {
        return 0;
    }
    memset(new_links, 0, new_cap * sizeof(*new_links));
    if (s->links != NULL && s->links_cap != 0) {
        memcpy(new_links, s->links,
               (size_t)s->links_cap * sizeof(*new_links));
        s->host.alloc.free(s->host.alloc.ctx, s->links);
    }
    s->links = new_links;
    s->links_cap = (uint16_t)new_cap;
    return 1;
}

static iwf_neighbor *iwf_link_by_id(iwf_state *s, jnet_link_id id)
{
    size_t i;

    for (i = 0; i < s->links_cap; ++i) {
        if (s->links[i].used && s->links[i].id == id) {
            return &s->links[i];
        }
    }
    return NULL;
}

static iwf_neighbor *iwf_link_by_peer(iwf_state *s, const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < s->links_cap; ++i) {
        if (s->links[i].used && s->links[i].up &&
            iwf_id_equal(&s->links[i].peer, peer)) {
            return &s->links[i];
        }
    }
    return NULL;
}

static iwf_neighbor *iwf_link_alloc(iwf_state *s, jnet_link_id id)
{
    size_t i;
    size_t slot;

    for (i = 0; i < s->links_cap; ++i) {
        if (!s->links[i].used) {
            memset(&s->links[i], 0, sizeof(s->links[i]));
            s->links[i].used = 1;
            s->links[i].id = id;
            s->links[i].depth = 255u;
            return &s->links[i];
        }
    }
    slot = s->links_cap;
    if (!iwf_links_grow(s, slot + 1u)) {
        return NULL;
    }
    memset(&s->links[slot], 0, sizeof(s->links[slot]));
    s->links[slot].used = 1;
    s->links[slot].id = id;
    s->links[slot].depth = 255u;
    return &s->links[slot];
}

/*
 * Neighbour coordinates are allocated at their real depth instead of reserving
 * IW_COORD_MAX tags for every possible link. Most links are used and deep
 * coordinates are rare, so this keeps per-node state close to the tree size.
 */
static int iwf_neighbor_coord_set(iwf_state *s, iwf_neighbor *n,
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

static int iwf_port_coord_set(iwf_state *s, iwf_neighbor *n,
                              const uint64_t *coord, uint8_t coord_len)
{
    if (coord_len == 0) {
        n->port_len = 0;
        n->port_ok = 0;
        return 1;
    }
    if (n->port_cap < coord_len) {
        uint64_t *fresh =
            s->host.alloc.alloc(s->host.alloc.ctx,
                                (size_t)coord_len * sizeof(uint64_t));

        if (fresh == NULL) {
            n->port_len = 0;
            n->port_ok = 0;
            return 0;
        }
        if (n->port_coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, n->port_coord);
        }
        n->port_coord = fresh;
        n->port_cap = coord_len;
    }
    memcpy(n->port_coord, coord, (size_t)coord_len * sizeof(uint64_t));
    n->port_len = coord_len;
    n->port_ok = 1;
    return 1;
}

static jnet_status iwf_send_frame(iwf_state *s, jnet_link_id link,
                                  const uint8_t *buf, size_t len)
{
    if (link != JNET_LINK_NONE && len != 0 && s->host.send != NULL) {
        return s->host.send(s->host.ctx, link, buf, len);
    }
    return JNET_ERR_INVALID;
}

static void iwf_stat(iwf_state *s, jnet_route_stat stat, uint64_t value)
{
    if (s->host.stat != NULL) {
        s->host.stat(s->host.ctx, stat, value);
    }
}

static int iwf_is_child(const iwf_state *s, const iwf_neighbor *n)
{
    return n->used && n->up && iwf_id_equal(&n->parent_id, &s->self);
}

static int iwf_is_parent(const iwf_state *s, const iwf_neighbor *n)
{
    return s->has_parent && n->used && n->up && n->id == s->parent_link;
}

static uint64_t iwf_next_announce_seq(iwf_state *s)
{
    uint64_t next = s->now * 1000u;

    if (next <= s->announce_seq) {
        next = s->announce_seq + 1u;
    }
    s->announce_seq = next;
    return next;
}

static size_t iwf_build_port_coord(iwf_state *s, const jnet_node_id *key,
                                   uint64_t *coord, size_t cap);
static void iwf_refresh_self_port(iwf_state *s);

static size_t iwf_build_announce(iwf_state *s, iwf_neighbor *target,
                                uint8_t *out, size_t cap)
{
    iw_bloom bloom;
    uint8_t enc[IW_BLOOM_ENCODED_MAX];
    size_t enc_len = 0;
    size_t pos = 0;
    size_t i;

    if (!s->self_port_ok) {
        iwf_refresh_self_port(s);
    }
    iw_bloom_init(&bloom);
    iw_bloom_add(&bloom, s->self.bytes, JNET_NODE_ID_SIZE);
    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];
        int include = 0;

        if (!n->used || !n->up || n == target) {
            continue;
        }
        if (iwf_is_parent(s, target)) {
            /* Toward parent: only our subtree (children). */
            include = iwf_is_child(s, n);
        } else if (iwf_is_child(s, target)) {
            /* Toward a child: rest of the tree, not other children's back
             * edges. */
            include = iwf_is_parent(s, n) ||
                      (iwf_is_child(s, n) && n != target);
        }
        if (include) {
            iw_bloom_merge(&bloom, n->bloom);
        }
    }
    if (!iw_bloom_encode(&bloom, enc, sizeof(enc), &enc_len)) {
        return 0;
    }
    if (cap < 2u + JNET_NODE_ID_SIZE * 3u + 52u +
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
        iwf_put_tag(out, &pos, s->coord[i]);
    }
    if (!iw_put_varint(out, cap, &pos, enc_len)) {
        return 0;
    }
    memcpy(out + pos, enc, enc_len);
    pos += enc_len;
    if (!iw_put_varint(out, cap, &pos, iwf_next_announce_seq(s))) {
        return 0;
    }
    /*
     * Our local port for the link this announce travels over. The receiver
     * stores it as the parent-side port of the link, which it needs to build
     * its own port path.
     */
    if (!iw_put_varint(out, cap, &pos, target->port)) {
        return 0;
    }
    /*
     * Our own port path. The receiver can use it directly for this peer and,
     * when we are its parent, derive its own path without consulting the
     * bounded routerInfo map.
     */
    if (!iw_put_varint(out, cap, &pos, s->self_port_len)) {
        return 0;
    }
    for (i = 0; i < s->self_port_len; ++i) {
        if (!iw_put_varint(out, cap, &pos, s->self_port[i])) {
            return 0;
        }
    }
    return pos;
}

static void iwf_send_infos(iwf_state *s, iwf_neighbor *target);

/* Companion to an announce: Ed25519 signature over SHA-256(announce body).
 * The Bloom/coords frame has no room for a 64-byte signature. */
static void iwf_send_announce_sig(iwf_state *s, iwf_neighbor *target,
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
    iwf_send_frame(s, target->id, out, pos);
}

static void iwf_heartbeat_all(iwf_state *s)
{
    uint8_t frame[2u + JNET_NODE_ID_SIZE];
    size_t i;

    frame[0] = IW_MAGIC;
    frame[1] = (uint8_t)IW_PKT_KEEPALIVE;
    memcpy(frame + 2u, s->self.bytes, JNET_NODE_ID_SIZE);
    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];

        if (n->used && n->up) {
            iwf_send_frame(s, n->id, frame, sizeof(frame));
        }
    }
    s->last_heartbeat = s->now;
}

static void iwf_handle_heartbeat(iwf_state *s, jnet_link_id link,
                                 const uint8_t *body, size_t len)
{
    iwf_neighbor *n = iwf_link_by_id(s, link);

    if (n == NULL || len != JNET_NODE_ID_SIZE ||
        memcmp(body, n->peer.bytes, JNET_NODE_ID_SIZE) != 0) {
        return;
    }
    n->last_seen = s->now;
}

static void iwf_announce_all(iwf_state *s)
{
    size_t i;

    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];

        if (n->used && n->up) {
            uint8_t frame[IW_FRAME_MAX];
            size_t len = iwf_build_announce(s, n, frame, sizeof(frame));

            iwf_send_frame(s, n->id, frame, len);
            iwf_send_announce_sig(s, n, frame, len);
            iwf_send_infos(s, n);
        }
    }
    s->last_announce = s->now;
}

static void iwf_notify_parent(iwf_state *s)
{
    if (s->host.parent_changed != NULL) {
        s->host.parent_changed(s->host.ctx, s->has_parent ? s->parent_link
                                                         : JNET_LINK_NONE,
                               s->has_parent ? &s->parent_id : NULL);
    }
}

static int iwf_coord_contains(const uint64_t *coord, size_t coord_len,
                             uint64_t tag);
static int iwf_coord_has_dup(const uint64_t *coord, size_t coord_len);

static void iwf_update_coord(iwf_state *s)
{
    uint64_t self_tag = iwf_tag_of(&s->self);
    uint64_t root_tag = iwf_tag_of(&s->root);
    iwf_neighbor *parent;

    s->coord_len = 0;
    if (!s->cfg.use_coords) {
        return;
    }
    if (!s->has_parent) {
        s->coord[0] = self_tag;
        s->coord_len = 1;
        return;
    }
    parent = iwf_link_by_id(s, s->parent_link);
    if (parent != NULL && parent->coord_ok && parent->coord != NULL &&
        parent->coord_len != 0 && parent->coord[0] == root_tag) {
        size_t copy = parent->coord_len;

        if (copy >= IW_COORD_MAX) {
            /* A coordinate longer than the fixed array cannot be represented
             * without inventing an ancestry; leave it empty instead. */
            s->coord_len = 0;
            return;
        }
        if (iwf_coord_contains(parent->coord, parent->coord_len, self_tag)) {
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
static void iwf_refresh_coord(iwf_state *s)
{
    uint64_t old[IW_COORD_MAX];
    uint8_t old_len = s->coord_len;
    int same;

    if (old_len > IW_COORD_MAX) {
        old_len = 0;
    }
    memcpy(old, s->coord, (size_t)old_len * sizeof(uint64_t));
    iwf_update_coord(s);
    same = old_len == s->coord_len &&
           memcmp(old, s->coord,
                  (size_t)old_len * sizeof(uint64_t)) == 0;
    if (!same) {
        iwf_announce_all(s);
    }
}

static uint64_t iwf_coord_dist(const uint64_t *a, size_t a_len,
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

static int iwf_coord_prefix(const uint64_t *prefix, size_t prefix_len,
                           const uint64_t *path, size_t path_len);

static int iwf_coord_contains(const uint64_t *coord, size_t coord_len,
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

static int iwf_coord_has_dup(const uint64_t *coord, size_t coord_len)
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

static iwf_router_info *iwf_info_find(iwf_state *s, const jnet_node_id *key)
{
    size_t i;

    for (i = 0; i < IWF_MAX_INFOS; ++i) {
        iwf_router_info *info = &s->infos[i];

        if (!info->used || !iwf_id_equal(&info->key, key)) {
            continue;
        }
        if (s->now >= info->expires) {
            info->used = 0;
            return NULL;
        }
        return info;
    }
    return NULL;
}

/*
 * Canonical routerInfo statement. Every node signs its own row, so a relay
 * cannot inject a fake parent/port/seq for somebody else's node_id. This is
 * the node half of Ironwood's signed routerInfo; the parent `psig` half is a
 * separate follow-up.
 */
static size_t iwf_info_message(const jnet_node_id *key,
                               const jnet_node_id *parent,
                               uint64_t port, uint64_t seq, uint32_t depth,
                               uint8_t *out, size_t cap)
{
    static const char domain[] = "jnet-router-info-v1";
    size_t need = sizeof(domain) - 1u + JNET_NODE_ID_SIZE * 2u +
                  8u + 8u + 4u;
    size_t pos = 0;
    size_t i;

    if (out == NULL || cap < need) {
        return 0;
    }
    memcpy(out + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(out + pos, key->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(out + pos, parent->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    for (i = 8u; i > 0u; --i) {
        out[pos++] = (uint8_t)(port >> ((i - 1u) * 8u));
    }
    for (i = 8u; i > 0u; --i) {
        out[pos++] = (uint8_t)(seq >> ((i - 1u) * 8u));
    }
    for (i = 4u; i > 0u; --i) {
        out[pos++] = (uint8_t)(depth >> ((i - 1u) * 8u));
    }
    return pos;
}

static int iwf_info_sign(iwf_state *s, const jnet_node_id *key,
                         const jnet_node_id *parent, uint64_t port,
                         uint64_t seq, uint32_t depth,
                         uint8_t out[IWF_INFO_SIG_LEN])
{
    uint8_t message[sizeof("jnet-router-info-v1") - 1u +
                    JNET_NODE_ID_SIZE * 2u + 8u + 8u + 4u];
    size_t message_len;
    size_t sig_len = IWF_INFO_SIG_LEN;

    if (s->host.sign == NULL) {
        return 0;
    }
    message_len = iwf_info_message(key, parent, port, seq, depth,
                                   message, sizeof(message));
    if (message_len == 0 ||
        s->host.sign(s->host.ctx, message, message_len, out, &sig_len) !=
            JNET_OK ||
        sig_len != IWF_INFO_SIG_LEN) {
        return 0;
    }
    return 1;
}

static int iwf_info_verify_by(iwf_state *s, const jnet_node_id *signer,
                              const jnet_node_id *key,
                              const jnet_node_id *parent, uint64_t port,
                              uint64_t seq, uint32_t depth,
                              const uint8_t *sig, size_t sig_len)
{
    uint8_t sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
    uint8_t pq_pk[JNET_SIG_MAX_PUBLIC_KEY];
    uint8_t message[sizeof("jnet-router-info-v1") - 1u +
                    JNET_NODE_ID_SIZE * 2u + 8u + 8u + 4u];
    size_t sig_pk_len = sizeof(sig_pk);
    size_t pq_pk_len = sizeof(pq_pk);
    size_t message_len;

    if (s->host.lookup_key == NULL || sig == NULL ||
        sig_len != IWF_INFO_SIG_LEN) {
        return 0;
    }
    if (s->host.lookup_key(s->host.ctx, signer, sig_pk, &sig_pk_len,
                           pq_pk, &pq_pk_len) != JNET_OK ||
        sig_pk_len != 32u) {
        return 0;
    }
    message_len = iwf_info_message(key, parent, port, seq, depth,
                                   message, sizeof(message));
    if (message_len == 0) {
        return 0;
    }
    return jnet_crypto_verify(JNET_ALG_SIG_ED25519,
                              sig_pk, sig_pk_len,
                              message, message_len,
                              sig, sig_len) == JNET_OK;
}

static int iwf_info_verify(iwf_state *s, const jnet_node_id *key,
                           const jnet_node_id *parent, uint64_t port,
                           uint64_t seq, uint32_t depth,
                           const uint8_t *sig, size_t sig_len)
{
    return iwf_info_verify_by(s, key, key, parent, port, seq, depth,
                              sig, sig_len);
}

static int iwf_info_verify_psig(iwf_state *s, const jnet_node_id *key,
                                const jnet_node_id *parent, uint64_t port,
                                uint64_t seq, uint32_t depth,
                                const uint8_t *sig, size_t sig_len)
{
    if (iwf_id_equal(key, parent)) {
        return 1; /* root signs its own row; no parent consent needed */
    }
    return iwf_info_verify_by(s, parent, key, parent, port, seq, depth,
                              sig, sig_len);
}

static int iwf_info_requires_signature(const iwf_state *s)
{
    return s->host.lookup_key != NULL;
}

static void iwf_info_store(iwf_state *s, const jnet_node_id *key,
                           const jnet_node_id *parent, uint64_t port,
                           uint64_t seq, uint32_t depth,
                           const uint8_t *sig, size_t sig_len,
                           const uint8_t *psig, size_t psig_len)
{
    iwf_router_info *slot = NULL;
    size_t i;

    if (jnet_node_id_is_zero(key) || depth > 254u ||
        sig_len > IWF_INFO_SIG_LEN ||
        (sig_len != 0 && sig == NULL) ||
        psig_len > IWF_INFO_SIG_LEN ||
        (psig_len != 0 && psig == NULL) ||
        (iwf_info_requires_signature(s) &&
         (sig_len != IWF_INFO_SIG_LEN ||
          (!iwf_id_equal(key, parent) && psig_len != IWF_INFO_SIG_LEN)))) {
        return;
    }
    for (i = 0; i < IWF_MAX_INFOS; ++i) {
        iwf_router_info *info = &s->infos[i];

        if (info->used && iwf_id_equal(&info->key, key)) {
            if (seq != 0 && info->seq != 0 && seq <= info->seq) {
                return;
            }
            slot = info;
            break;
        }
        if (!info->used && slot == NULL) {
            slot = info;
        }
    }
    if (slot == NULL) {
        for (i = 0; i < IWF_MAX_INFOS; ++i) {
            iwf_router_info *info = &s->infos[i];

            if (iwf_id_equal(&info->key, &s->self)) {
                continue; /* never evict ourselves */
            }
            if (slot == NULL || info->expires < slot->expires) {
                slot = info;
            }
        }
    }
    if (slot == NULL) {
        return;
    }
    slot->used = 1;
    slot->key = *key;
    slot->parent = *parent;
    slot->port = port;
    slot->seq = seq;
    slot->depth = depth;
    slot->expires = s->now + IWF_INFO_TTL_MS;
    if (sig_len != 0) {
        memcpy(slot->sig, sig, sig_len);
    }
    slot->sig_len = (uint8_t)sig_len;
    if (psig_len != 0) {
        memcpy(slot->psig, psig, psig_len);
    }
    slot->psig_len = (uint8_t)psig_len;
}

static uint64_t iwf_next_info_seq(iwf_state *s)
{
    uint64_t next = s->now * 1000u;

    if (next <= s->self_info_seq) {
        next = s->self_info_seq + 1u;
    }
    s->self_info_seq = next;
    return next;
}

static size_t iwf_ancestry(iwf_state *s, const jnet_node_id *start,
                           jnet_node_id *out, size_t cap);

/*
 * Ironwood-style _getRootAndPath: rebuild root and the port path from root to
 * key using the routerInfo parent pointers. Ports are encoded as uint64 values,
 * so the existing coord wire slots can later carry them unchanged.
 */
static int iwf_get_root_and_path(iwf_state *s, const jnet_node_id *key,
                                 uint64_t *path, size_t cap,
                                 size_t *path_len, jnet_node_id *root)
{
    jnet_node_id chain[IWF_COORD_CAP + 1u];
    size_t n = iwf_ancestry(s, key, chain, IWF_COORD_CAP + 1u);
    size_t i;

    if (n == 0 || n - 1u > cap) {
        return 0;
    }
    *root = chain[n - 1u];
    *path_len = n - 1u;
    /*
     * chain[0] is key and chain[n-1] is the root, so the port path must be
     * written back-to-front: chain[k].port is the parent-side port of the
     * link above chain[k], which belongs at path[n-2-k].
     */
    for (i = 0; i + 1u < n; ++i) {
        const iwf_router_info *info = iwf_info_find(s, &chain[i]);

        if (info == NULL) {
            return 0;
        }
        path[n - 2u - i] = info->port;
    }
    return 1;
}

/*
 * Port coordinate: root tag followed by the root->key port path. The root tag
 * keeps coordinates from different trees incomparable; the rest are ports, so
 * the exact backend no longer depends on node-id tags for forwarding.
 */
static size_t iwf_build_port_coord_infos(iwf_state *s, const jnet_node_id *key,
                                         uint64_t *coord, size_t cap)
{
    uint64_t path[IWF_COORD_CAP];
    jnet_node_id root;
    size_t path_len = 0;

    if (cap == 0 || !iwf_get_root_and_path(s, key, path, IWF_COORD_CAP,
                                           &path_len, &root) ||
        path_len + 1u > cap) {
        return 0;
    }
    coord[0] = iwf_tag_of(&root);
    if (path_len != 0) {
        memcpy(coord + 1, path, path_len * sizeof(uint64_t));
    }
    return path_len + 1u;
}

/*
 * Rebuild our own port path from the parent's announced path plus the port the
 * parent assigned to our link. This survives eviction from the bounded infos
 * map, which otherwise makes deep nodes lose coordinates at scale. Falls back
 * to the info-derived path until the parent's path has propagated.
 */
static void iwf_refresh_self_port(iwf_state *s)
{
    s->self_port_ok = 0;
    s->self_port_len = 0;
    if (!s->has_parent) {
        s->self_port[0] = iwf_tag_of(&s->self);
        s->self_port_len = 1;
        s->self_port_ok = 1;
        return;
    }
    {
        iwf_neighbor *pn = iwf_link_by_id(s, s->parent_link);

        if (pn != NULL && pn->port_ok && pn->peer_port != 0 &&
            (size_t)pn->port_len + 1u <= IWF_COORD_CAP) {
            memcpy(s->self_port, pn->port_coord,
                   (size_t)pn->port_len * sizeof(uint64_t));
            s->self_port[pn->port_len] = pn->peer_port;
            s->self_port_len = (uint8_t)(pn->port_len + 1u);
            s->self_port_ok = 1;
            return;
        }
    }
    {
        uint64_t tmp[IWF_COORD_CAP];
        size_t len = iwf_build_port_coord_infos(s, &s->self, tmp,
                                                IWF_COORD_CAP);

        if (len != 0) {
            memcpy(s->self_port, tmp, len * sizeof(uint64_t));
            s->self_port_len = (uint8_t)len;
            s->self_port_ok = 1;
        }
    }
}

/*
 * Port coordinate: root tag followed by the root->key port path. Prefer the
 * cached local path or a direct peer's announced path so forwarding does not
 * depend on the bounded infos map; fall back to infos for other nodes.
 */
static size_t iwf_build_port_coord(iwf_state *s, const jnet_node_id *key,
                                   uint64_t *coord, size_t cap)
{
    if (cap == 0) {
        return 0;
    }
    if (iwf_id_equal(key, &s->self) && s->self_port_ok &&
        (size_t)s->self_port_len <= cap) {
        memcpy(coord, s->self_port,
               (size_t)s->self_port_len * sizeof(uint64_t));
        return s->self_port_len;
    }
    {
        iwf_neighbor *n = iwf_link_by_peer(s, key);

        if (n != NULL && n->port_ok && n->port_len != 0 &&
            (size_t)n->port_len <= cap) {
            memcpy(coord, n->port_coord,
                   (size_t)n->port_len * sizeof(uint64_t));
            return n->port_len;
        }
    }
    return iwf_build_port_coord_infos(s, key, coord, cap);
}

static void iwf_store_self_now(iwf_state *s)
{
    if (!s->self_stmt_valid) {
        return;
    }
    iwf_info_store(s, &s->self, &s->self_stmt_parent, s->self_stmt_port,
                   s->self_stmt_seq, s->self_stmt_depth,
                   s->self_stmt_sig_len != 0 ? s->self_stmt_sig : NULL,
                   s->self_stmt_sig_len,
                   s->self_psig_len != 0 ? s->self_psig : NULL,
                   s->self_psig_len);
}

static void iwf_send_sig_req(iwf_state *s)
{
    iwf_neighbor *parent;
    uint8_t frame[2u + JNET_NODE_ID_SIZE * 2u + 4u * 10u +
                 IWF_INFO_SIG_LEN];
    size_t pos = 0;

    if (!s->self_stmt_valid || s->self_stmt_sig_len != IWF_INFO_SIG_LEN ||
        iwf_id_equal(&s->self_stmt_parent, &s->self)) {
        return;
    }
    if (s->last_sig_req != 0 && s->now >= s->last_sig_req &&
        s->now - s->last_sig_req < 1000u) {
        return;
    }
    parent = iwf_link_by_id(s, s->parent_link);
    if (parent == NULL || !parent->up) {
        return;
    }
    s->last_sig_req = s->now;
    frame[pos++] = IW_MAGIC;
    frame[pos++] = (uint8_t)IW_PKT_PROTO_SIG_REQ;
    memcpy(frame + pos, s->self.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(frame + pos, s->self_stmt_parent.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    if (!iw_put_varint(frame, sizeof(frame), &pos, s->self_stmt_port) ||
        !iw_put_varint(frame, sizeof(frame), &pos, s->self_stmt_seq) ||
        !iw_put_varint(frame, sizeof(frame), &pos, s->self_stmt_depth) ||
        !iw_put_varint(frame, sizeof(frame), &pos, s->self_stmt_sig_len)) {
        return;
    }
    memcpy(frame + pos, s->self_stmt_sig, s->self_stmt_sig_len);
    pos += s->self_stmt_sig_len;
    iwf_send_frame(s, parent->id, frame, pos);
}

static void iwf_info_store_self(iwf_state *s)
{
    jnet_node_id parent = s->has_parent ? s->parent_id : s->self;
    uint64_t port = 0;
    uint32_t depth = (uint32_t)s->depth;

    if (s->has_parent) {
        iwf_neighbor *pn = iwf_link_by_id(s, s->parent_link);

        if (pn != NULL) {
            port = pn->peer_port != 0 ? pn->peer_port : pn->port;
        }
    }
    if (!iwf_info_requires_signature(s)) {
        uint64_t seq = iwf_next_info_seq(s);

        iwf_info_store(s, &s->self, &parent, port, seq, depth,
                       NULL, 0, NULL, 0);
        return;
    }
    if (s->host.sign == NULL) {
        return;
    }
    if (!s->self_stmt_valid ||
        !iwf_id_equal(&s->self_stmt_parent, &parent) ||
        s->self_stmt_port != port || s->self_stmt_depth != depth) {
        s->self_stmt_parent = parent;
        s->self_stmt_port = port;
        s->self_stmt_depth = depth;
        s->self_stmt_seq = iwf_next_info_seq(s);
        s->self_stmt_valid = 1;
        s->self_stmt_sig_len = 0;
        s->self_psig_len = 0;
        s->last_sig_req = 0;
        if (!iwf_info_sign(s, &s->self, &parent, port, s->self_stmt_seq,
                           depth, s->self_stmt_sig)) {
            s->self_stmt_valid = 0;
            return;
        }
        s->self_stmt_sig_len = IWF_INFO_SIG_LEN;
        if (iwf_id_equal(&parent, &s->self)) {
            iwf_store_self_now(s);
            return;
        }
        iwf_send_sig_req(s);
        return;
    }
    if (iwf_id_equal(&parent, &s->self)) {
        iwf_store_self_now(s);
        return;
    }
    if (s->self_psig_len == IWF_INFO_SIG_LEN) {
        iwf_store_self_now(s);
        return;
    }
    iwf_send_sig_req(s);
}

static void iwf_handle_sig_req(iwf_state *s, jnet_link_id link,
                               const uint8_t *body, size_t len)
{
    jnet_node_id key;
    jnet_node_id parent;
    uint64_t port;
    uint64_t seq;
    uint64_t depth;
    uint64_t sig_len_raw;
    const uint8_t *sig;
    uint8_t psig[IWF_INFO_SIG_LEN];
    uint8_t frame[2u + JNET_NODE_ID_SIZE * 2u + 4u * 10u +
                 IWF_INFO_SIG_LEN];
    size_t pos = 0;

    if (!iwf_take(body, len, &pos, key.bytes, sizeof(key)) ||
        !iwf_take(body, len, &pos, parent.bytes, sizeof(parent)) ||
        !iw_get_varint(body, len, &pos, &port) ||
        !iw_get_varint(body, len, &pos, &seq) ||
        !iw_get_varint(body, len, &pos, &depth) ||
        !iw_get_varint(body, len, &pos, &sig_len_raw) ||
        depth > 254u || sig_len_raw != IWF_INFO_SIG_LEN ||
        sig_len_raw > len - pos) {
        return;
    }
    sig = body + pos;
    if (!iwf_id_equal(&parent, &s->self) || s->host.sign == NULL) {
        return;
    }
    {
        iwf_neighbor *n = iwf_link_by_id(s, link);

        if (n == NULL ||
            (n->last_sig_res != 0 && s->now >= n->last_sig_res &&
             s->now - n->last_sig_res < 100u)) {
            return;
        }
        n->last_sig_res = s->now;
    }
    if (!iwf_info_verify_by(s, &key, &key, &parent, port, seq,
                            (uint32_t)depth, sig, (size_t)sig_len_raw)) {
        return;
    }
    if (!iwf_info_sign(s, &key, &parent, port, seq, (uint32_t)depth,
                       psig)) {
        return;
    }
    frame[pos = 0] = IW_MAGIC;
    frame[++pos] = (uint8_t)IW_PKT_PROTO_SIG_RES;
    ++pos;
    memcpy(frame + pos, key.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    memcpy(frame + pos, parent.bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    if (!iw_put_varint(frame, sizeof(frame), &pos, port) ||
        !iw_put_varint(frame, sizeof(frame), &pos, seq) ||
        !iw_put_varint(frame, sizeof(frame), &pos, depth) ||
        !iw_put_varint(frame, sizeof(frame), &pos, IWF_INFO_SIG_LEN)) {
        return;
    }
    memcpy(frame + pos, psig, IWF_INFO_SIG_LEN);
    pos += IWF_INFO_SIG_LEN;
    iwf_send_frame(s, link, frame, pos);
}

static void iwf_handle_sig_res(iwf_state *s, jnet_link_id link,
                               const uint8_t *body, size_t len)
{
    jnet_node_id key;
    jnet_node_id parent;
    uint64_t port;
    uint64_t seq;
    uint64_t depth;
    uint64_t psig_len_raw;
    const uint8_t *psig;
    size_t pos = 0;

    (void)link;
    if (!iwf_take(body, len, &pos, key.bytes, sizeof(key)) ||
        !iwf_take(body, len, &pos, parent.bytes, sizeof(parent)) ||
        !iw_get_varint(body, len, &pos, &port) ||
        !iw_get_varint(body, len, &pos, &seq) ||
        !iw_get_varint(body, len, &pos, &depth) ||
        !iw_get_varint(body, len, &pos, &psig_len_raw) ||
        depth > 254u || psig_len_raw != IWF_INFO_SIG_LEN ||
        psig_len_raw > len - pos) {
        return;
    }
    psig = body + pos;
    if (!iwf_id_equal(&key, &s->self) || !s->self_stmt_valid ||
        !iwf_id_equal(&parent, &s->self_stmt_parent) ||
        port != s->self_stmt_port || seq != s->self_stmt_seq ||
        depth != s->self_stmt_depth) {
        return;
    }
    if (!iwf_info_verify_psig(s, &key, &parent, port, seq, (uint32_t)depth,
                              psig, (size_t)psig_len_raw)) {
        return;
    }
    memcpy(s->self_psig, psig, IWF_INFO_SIG_LEN);
    s->self_psig_len = IWF_INFO_SIG_LEN;
    iwf_store_self_now(s);
}

/*
 * Walk parent pointers from start to a self-parent root. Returns the number of
 * entries written to out, or zero when the chain is incomplete or loops.
 */
static size_t iwf_ancestry(iwf_state *s, const jnet_node_id *start,
                           jnet_node_id *out, size_t cap)
{
    jnet_node_id cur = *start;
    size_t count = 0;
    size_t i;

    while (count < cap) {
        const iwf_router_info *info;

        for (i = 0; i < count; ++i) {
            if (iwf_id_equal(&out[i], &cur)) {
                return 0;
            }
        }
        info = iwf_info_find(s, &cur);
        if (info == NULL) {
            return 0;
        }
        out[count++] = cur;
        if (iwf_id_equal(&info->parent, &cur)) {
            return count;
        }
        cur = info->parent;
    }
    return 0;
}

static void iwf_send_infos(iwf_state *s, iwf_neighbor *target)
{
    jnet_node_id ids[2u * (IWF_COORD_CAP + 1u)];
    jnet_node_id chain[IWF_COORD_CAP + 1u];
    size_t count = 0;
    size_t n;
    size_t i;
    uint64_t hash = 1469598103934665603ULL;

    n = iwf_ancestry(s, &s->self, chain, IWF_COORD_CAP + 1u);
    for (i = 0; i < n; ++i) {
        size_t j;
        int dup = 0;

        if (iwf_info_find(s, &chain[i]) == NULL) {
            continue;
        }
        for (j = 0; j < count; ++j) {
            if (iwf_id_equal(&ids[j], &chain[i])) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            ids[count++] = chain[i];
        }
    }
    n = iwf_ancestry(s, &target->peer, chain, IWF_COORD_CAP + 1u);
    for (i = 0; i < n; ++i) {
        size_t j;
        int dup = 0;

        if (iwf_info_find(s, &chain[i]) == NULL) {
            continue;
        }
        for (j = 0; j < count; ++j) {
            if (iwf_id_equal(&ids[j], &chain[i])) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            ids[count++] = chain[i];
        }
    }

    i = 0;
    while (i < count) {
        const iwf_router_info *info = iwf_info_find(s, &ids[i]);
        size_t b;

        if (info == NULL) {
            ++i;
            continue;
        }
        for (b = 0; b < JNET_NODE_ID_SIZE; ++b) {
            hash ^= info->key.bytes[b];
            hash *= 1099511628211ULL;
            hash ^= info->parent.bytes[b];
            hash *= 1099511628211ULL;
        }
        hash ^= info->seq;
        hash *= 1099511628211ULL;
        hash ^= info->depth;
        hash *= 1099511628211ULL;
        ++i;
    }
    if (target->info_sent_once && target->info_sent_hash == hash) {
        return;
    }
    i = 0;
    while (i < count) {
        uint8_t frame[IW_FRAME_MAX];
        size_t pos = 0;
        size_t end = i;

        while (end < count && end - i < IWF_INFO_BATCH) {
            ++end;
        }
        frame[pos++] = IW_MAGIC;
        frame[pos++] = (uint8_t)IW_PKT_ROUTER_INFO;
        if (!iw_put_varint(frame, sizeof(frame), &pos, end - i)) {
            return;
        }
        while (i < end) {
            const iwf_router_info *info = iwf_info_find(s, &ids[i]);

            if (info == NULL) {
                ++i;
                continue;
            }
            if (sizeof(frame) - pos <
                    JNET_NODE_ID_SIZE * 2u + 16u +
                    2u * IWF_INFO_SIG_LEN + 20u) {
                return;
            }
            memcpy(frame + pos, info->key.bytes, JNET_NODE_ID_SIZE);
            pos += JNET_NODE_ID_SIZE;
            memcpy(frame + pos, info->parent.bytes, JNET_NODE_ID_SIZE);
            pos += JNET_NODE_ID_SIZE;
            if (!iw_put_varint(frame, sizeof(frame), &pos, info->seq) ||
                !iw_put_varint(frame, sizeof(frame), &pos, info->depth) ||
                !iw_put_varint(frame, sizeof(frame), &pos, info->port) ||
                !iw_put_varint(frame, sizeof(frame), &pos, info->sig_len) ||
                !iw_put_varint(frame, sizeof(frame), &pos, info->psig_len) ||
                info->sig_len > IWF_INFO_SIG_LEN ||
                info->psig_len > IWF_INFO_SIG_LEN ||
                sizeof(frame) - pos <
                    (size_t)info->sig_len + info->psig_len) {
                return;
            }
            if (info->sig_len != 0) {
                memcpy(frame + pos, info->sig, info->sig_len);
                pos += info->sig_len;
            }
            if (info->psig_len != 0) {
                memcpy(frame + pos, info->psig, info->psig_len);
                pos += info->psig_len;
            }
            ++i;
        }
        iwf_send_frame(s, target->id, frame, pos);
    }
    target->info_parent = target->parent_id;
    target->info_depth = target->depth;
    target->info_self_seq = s->self_info_seq;
    target->info_sent_hash = hash;
    target->info_sent_once = 1;
}

static void iwf_recompute(iwf_state *s)
{
    jnet_node_id best_root = s->self;
    uint32_t best_seq = s->root_seq;
    iwf_neighbor *best_parent = NULL;
    iwf_neighbor *fallback_parent = NULL;
    iwf_neighbor *current_parent = NULL;
    int changed = 0;
    size_t i;
    uint8_t new_depth;
    uint32_t new_root_seq = best_seq;
    int new_has_parent;
    jnet_link_id new_parent_link;
    jnet_node_id new_parent_id;

    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];

        if (!n->used || !n->up) {
            continue;
        }
        if (s->now >= n->last_seen &&
            s->now - n->last_seen > s->cfg.parent_timeout_ms) {
            continue;
        }
        if (iwf_id_less(&n->root, &best_root) ||
            (iwf_id_equal(&n->root, &best_root) && n->root_seq > best_seq)) {
            best_root = n->root;
            best_seq = n->root_seq;
        }
    }
    if (!iwf_id_equal(&best_root, &s->self)) {
        for (i = 0; i < s->links_cap; ++i) {
            iwf_neighbor *n = &s->links[i];

            if (!n->used || !n->up || n->announce_bad ||
                !iwf_id_equal(&n->root, &best_root) || n->depth >= 254u ||
                iwf_id_equal(&n->parent_id, &s->self)) {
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
                (iwf_coord_prefix(s->coord, s->coord_len, n->coord,
                                 n->coord_len) ||
                 iwf_coord_contains(n->coord, n->coord_len,
                                   iwf_tag_of(&s->self)))) {
                continue;
            }
            if (n->id == s->parent_link) {
                current_parent = n;
            }
            {
                const iwf_router_info *ri = iwf_info_find(s, &n->peer);
                int ancestry_ok = 1;

                if (ri != NULL && iwf_id_equal(&ri->parent, &n->parent_id) &&
                    ri->depth == n->depth) {
                    jnet_node_id chain[IWF_COORD_CAP + 1u];
                    size_t chain_len =
                        iwf_ancestry(s, &n->peer, chain,
                                     IWF_COORD_CAP + 1u);
                    size_t k;
                    int loops = 0;

                    for (k = 0; k < chain_len; ++k) {
                        if (iwf_id_equal(&chain[k], &s->self)) {
                            loops = 1;
                            break;
                        }
                    }
                    if (loops) {
                        continue;
                    }
                    {
                        uint64_t ports[IWF_COORD_CAP];
                        size_t port_len = 0;
                        jnet_node_id port_root;

                        if (iwf_get_root_and_path(s, &n->peer, ports,
                                                  IWF_COORD_CAP, &port_len,
                                                  &port_root) &&
                            (!iwf_id_equal(&port_root, &n->root) ||
                             port_len != n->depth)) {
                            ancestry_ok = 0;
                        }
                    }
                }
                if (ancestry_ok) {
                    if (best_parent == NULL ||
                        n->depth < best_parent->depth ||
                        (n->depth == best_parent->depth &&
                         n->latency_ms < best_parent->latency_ms)) {
                        best_parent = n;
                    }
                } else if (fallback_parent == NULL ||
                           n->depth < fallback_parent->depth ||
                           (n->depth == fallback_parent->depth &&
                            n->latency_ms < fallback_parent->latency_ms)) {
                    fallback_parent = n;
                }
            }
        }
        if (best_parent == NULL) {
            best_parent = fallback_parent;
        }
        if (current_parent != NULL &&
            (best_parent == NULL ||
             current_parent->depth <= best_parent->depth)) {
            best_parent = current_parent;
        }
    }
    if (best_parent == NULL) {
        best_root = s->self;
        new_has_parent = 0;
        new_parent_link = JNET_LINK_NONE;
        memset(&new_parent_id, 0, sizeof(new_parent_id));
        new_depth = 0;
        if (!iwf_id_equal(&s->root, &best_root) || s->has_parent ||
            s->depth != 0) {
            changed = 1;
        }
        if (changed) {
            new_root_seq =
                (best_seq > s->root_seq ? best_seq : s->root_seq) + 1;
        }
    } else {
        new_has_parent = 1;
        new_parent_link = best_parent->id;
        new_parent_id = best_parent->peer;
        new_depth = (uint8_t)(best_parent->depth + 1u);
        if (!iwf_id_equal(&s->root, &best_root) || !s->has_parent ||
            s->parent_link != new_parent_link || s->depth != new_depth) {
            changed = 1;
        }
    }
    s->root = best_root;
    s->root_seq = new_root_seq;
    s->has_parent = new_has_parent;
    s->parent_link = new_parent_link;
    s->parent_id = new_parent_id;
    s->depth = new_depth;
    if (changed) {
        iwf_update_coord(s);
        iwf_refresh_self_port(s);
        iwf_info_store_self(s);
        iwf_notify_parent(s);
        iwf_announce_all(s);
    }
}

static iwf_path_entry *iwf_path_find(iwf_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_PATHS; ++i) {
        iwf_path_entry *p = &s->paths[i];

        if (!p->used || !iwf_id_equal(&p->dst, dst)) {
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

static void iwf_path_remove(iwf_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_PATHS; ++i) {
        if (s->paths[i].used && iwf_id_equal(&s->paths[i].dst, dst)) {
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
static int iwf_path_link_up(iwf_state *s, const jnet_node_id *dst)
{
    iwf_path_entry *p = iwf_path_find(s, dst);
    iwf_neighbor *n;

    if (p == NULL) {
        return 0;
    }
    n = iwf_link_by_peer(s, &p->next);
    return n != NULL && n->up;
}

/*
 * PATH_NOTIFY carries a monotonic sequence from the destination. A newer
 * sequence wins; an older one must not overwrite a fresher path or its
 * coordinates. A zero sequence means the peer predates this field, so fall
 * back to last-writer-wins for compatibility.
 */
static iwf_path_entry *iwf_path_store(iwf_state *s, const jnet_node_id *dst,
                                    const jnet_node_id *next, uint64_t seq)
{
    iwf_path_entry *slot = NULL;
    size_t i;

    if (s->cfg.cache_ttl_ms == 0 ||
        iwf_id_equal(dst, &s->self) || iwf_id_equal(next, &s->self)) {
        return NULL;
    }
    for (i = 0; i < IW_MAX_PATHS; ++i) {
        iwf_path_entry *p = &s->paths[i];

        if (p->used && iwf_id_equal(&p->dst, dst)) {
            if (seq != 0 && p->seq != 0 && seq <= p->seq) {
                iwf_stat(s, JNET_ROUTE_STAT_PATH_STALE, 1);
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

static void iwf_path_invalidate_peer(iwf_state *s, const jnet_node_id *peer)
{
    size_t i;

    for (i = 0; i < IW_MAX_PATHS; ++i) {
        if (s->paths[i].used && iwf_id_equal(&s->paths[i].next, peer)) {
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
static void iwf_cache_notify_path(iwf_state *s, const jnet_node_id *dst,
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
        if (iwf_id_equal(&path[i], &s->self)) {
            if (i + 1 < path_len) {
                next = path[i + 1];
                have_next = 1;
            }
            break;
        }
    }
    if (!have_next && !iwf_id_equal(&path[0], &s->self)) {
        next = path[0];
        have_next = 1;
    }
    if (!have_next) {
        return;
    }
    (void)iwf_path_store(s, dst, &next, seq);
}

static iwf_coord_entry *iwf_coord_find(iwf_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_COORDS; ++i) {
        iwf_coord_entry *e = &s->coords[i];

        if (!e->used || !iwf_id_equal(&e->dst, dst)) {
            continue;
        }
        if (s->now >= e->expires) {
            e->used = 0;
            if (e->coord != NULL) {
                s->host.alloc.free(s->host.alloc.ctx, e->coord);
                e->coord = NULL;
            }
            e->coord_cap = 0;
            e->coord_len = 0;
            return NULL;
        }
        return e;
    }
    return NULL;
}

static void iwf_coord_store(iwf_state *s, const jnet_node_id *dst,
                           const uint64_t *coord, size_t coord_len,
                           uint64_t seq)
{
    iwf_coord_entry *slot = NULL;
    size_t i;
    jnet_time_ms ttl;
    uint64_t *new_coord = NULL;

    if (!s->cfg.use_coords || coord == NULL || coord_len == 0 ||
        coord_len > IWF_COORD_CAP || iwf_id_equal(dst, &s->self)) {
        return;
    }
    for (i = 0; i < IW_MAX_COORDS; ++i) {
        iwf_coord_entry *e = &s->coords[i];

        if (e->used && iwf_id_equal(&e->dst, dst)) {
            if (seq != 0 && e->seq != 0 && seq <= e->seq) {
                iwf_stat(s, JNET_ROUTE_STAT_PATH_STALE, 1);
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
    if (slot->coord_cap < coord_len) {
        new_coord = (uint64_t *)s->host.alloc.alloc(
            s->host.alloc.ctx, coord_len * sizeof(uint64_t));
        if (new_coord == NULL) {
            return;
        }
        if (slot->coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, slot->coord);
        }
        slot->coord = new_coord;
        slot->coord_cap = (uint8_t)coord_len;
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->seq = seq;
    memcpy(slot->coord, coord, coord_len * sizeof(uint64_t));
    slot->coord_len = (uint8_t)coord_len;
    slot->expires = s->now + ttl;
}

static int iwf_data_have_route(iwf_state *s, const jnet_node_id *dst)
{
    return iwf_path_link_up(s, dst) || iwf_coord_find(s, dst) != NULL ||
           iwf_link_by_peer(s, dst) != NULL;
}

static void iwf_coord_remove(iwf_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_COORDS; ++i) {
        iwf_coord_entry *e = &s->coords[i];

        if (e->used && iwf_id_equal(&e->dst, dst)) {
            e->used = 0;
            if (e->coord != NULL) {
                s->host.alloc.free(s->host.alloc.ctx, e->coord);
                e->coord = NULL;
            }
            e->coord_cap = 0;
            e->coord_len = 0;
        }
    }
}

static iwf_reverse *iwf_reverse_find(iwf_state *s, uint64_t request_id,
                                   const jnet_node_id *origin,
                                   const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_REVERSE; ++i) {
        iwf_reverse *r = &s->reverse[i];

        if (!r->used || r->request_id != request_id ||
            !iwf_id_equal(&r->origin, origin) || !iwf_id_equal(&r->dst, dst)) {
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

static void iwf_reverse_store(iwf_state *s, uint64_t request_id,
                             const jnet_node_id *origin,
                             const jnet_node_id *dst, jnet_link_id link)
{
    iwf_reverse *slot = NULL;
    size_t i;

    if (link == JNET_LINK_NONE) {
        return;
    }
    for (i = 0; i < IW_MAX_REVERSE; ++i) {
        iwf_reverse *r = &s->reverse[i];

        if (r->used && r->request_id == request_id &&
            iwf_id_equal(&r->origin, origin) && iwf_id_equal(&r->dst, dst)) {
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

static int iwf_reverse_take(iwf_state *s, uint64_t request_id,
                           const jnet_node_id *origin,
                           const jnet_node_id *dst, jnet_link_id *link)
{
    iwf_reverse *r = iwf_reverse_find(s, request_id, origin, dst);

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
static int iwf_notify_path_link(iwf_state *s, const jnet_node_id *path,
                               size_t path_len, jnet_link_id *out)
{
    size_t i;

    for (i = 1; i < path_len; ++i) {
        iwf_neighbor *n;

        if (!iwf_id_equal(&path[i], &s->self)) {
            continue;
        }
        n = iwf_link_by_peer(s, &path[i - 1u]);
        if (n != NULL && n->up) {
            *out = n->id;
            return 1;
        }
        return 0;
    }
    return 0;
}

static int iwf_path_contains(const jnet_node_id *path, size_t path_len,
                            const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < path_len; ++i) {
        if (iwf_id_equal(&path[i], id)) {
            return 1;
        }
    }
    return 0;
}

static iwf_neighbor *iwf_pick_link(iwf_state *s, const jnet_node_id *dst,
                                 jnet_link_id incoming)
{
    iwf_neighbor *best = NULL;
    iwf_path_entry *cached;
    size_t i;

    cached = iwf_path_find(s, dst);
    if (cached != NULL) {
        iwf_neighbor *next = iwf_link_by_peer(s, &cached->next);

        if (next != NULL && next->up && next->id != incoming) {
            return next;
        }
        cached->used = 0;
    }

    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming) {
            continue;
        }
        if (iwf_is_child(s, n) && n->bloom != NULL &&
            iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            if (best == NULL || n->latency_ms < best->latency_ms) {
                best = n;
            }
        }
    }
    if (best != NULL) {
        return best;
    }
    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming) {
            continue;
        }
        if (iwf_is_parent(s, n) && n->bloom != NULL &&
            iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            best = n;
            break;
        }
    }
    if (best != NULL) {
        return best;
    }
    if (s->has_parent && s->parent_link != incoming) {
        return iwf_link_by_id(s, s->parent_link);
    }
    return NULL;
}

static int iwf_forward(iwf_state *s, const jnet_node_id *dst,
                      const uint8_t *frame, size_t len, jnet_link_id incoming)
{
    iwf_neighbor *next;

    if (iwf_id_equal(dst, &s->self)) {
        return 0;
    }
    next = iwf_pick_link(s, dst, incoming);
    if (next == NULL) {
        return -1;
    }
    return iwf_send_frame(s, next->id, frame, len) == JNET_OK ? 0 : -1;
}

static int iwf_coord_prefix(const uint64_t *prefix, size_t prefix_len,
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
static iwf_neighbor *iwf_pick_coord(iwf_state *s, const jnet_node_id *dst,
                                  const uint64_t *coord, size_t coord_len,
                                  jnet_link_id incoming, uint64_t *watermark)
{
    iwf_neighbor *best = NULL;
    uint64_t self_coord[IWF_COORD_CAP];
    size_t self_len;
    uint64_t self_dist;
    uint64_t best_dist;
    uint64_t best_cost = 0;
    size_t i;

    (void)dst;
    self_len = iwf_build_port_coord(s, &s->self, self_coord,
                                    IWF_COORD_CAP);
    if (self_len == 0 || coord_len == 0 || coord[0] != self_coord[0]) {
        iwf_stat(s, JNET_ROUTE_STAT_COORD_NO_ROOT, 1);
        return NULL;
    }
    self_dist = iwf_coord_dist(coord, coord_len, self_coord, self_len);
    if (self_dist == UINT64_MAX || self_dist == 0 || self_dist > *watermark) {
        iwf_stat(s, JNET_ROUTE_STAT_COORD_NO_ROOT, 1);
        return NULL;
    }
    best_dist = self_dist, *watermark = self_dist;
    /*
     * Ironwood-style candidate selection over port coordinates: every peer
     * strictly closer in treespace is a candidate, then minimize latency *
     * remaining distance.
     */
    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];
        uint64_t n_coord[IWF_COORD_CAP];
        size_t n_len;
        uint64_t dist;
        uint64_t cost;

        if (!n->used || !n->up || n->id == incoming) {
            continue;
        }
        n_len = iwf_build_port_coord(s, &n->peer, n_coord, IWF_COORD_CAP);
        if (n_len == 0) {
            continue;
        }
        dist = iwf_coord_dist(coord, coord_len, n_coord, n_len);
        if (dist >= best_dist) {
            continue;
        }
        cost = n->latency_ms != 0 ? n->latency_ms : 1u;
        if (best == NULL || cost * dist < best_cost * best_dist ||
            (cost * dist == best_cost * best_dist && dist < best_dist)) {
            best = n;
            best_dist = dist;
            best_cost = cost;
        }
    }
    if (best == NULL) {
        iwf_stat(s, JNET_ROUTE_STAT_COORD_NO_CHILD, 1);
        return NULL;
    }
    *watermark = best_dist;
    return best;
}

static int iwf_forward_coord(iwf_state *s, const jnet_node_id *dst,
                            const uint64_t *coord, size_t coord_len,
                            uint64_t *watermark, const uint8_t *frame,
                            size_t len, jnet_link_id incoming)
{
    iwf_neighbor *next = iwf_pick_coord(s, dst, coord, coord_len, incoming,
                                      watermark);

    if (next != NULL) {
        iwf_stat(s, JNET_ROUTE_STAT_COORD_ROUTE, 1);
        if (iwf_send_frame(s, next->id, frame, len) == JNET_OK) {
            return 0;
        }
        return -1;
    }
    iwf_stat(s, JNET_ROUTE_STAT_COORD_FALLBACK, 1);
    return iwf_forward(s, dst, frame, len, incoming);
}

static int iwf_forward_lookup(iwf_state *s, const jnet_node_id *dst,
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
    for (i = 0; i < s->links_cap; ++i) {
        iwf_neighbor *n = &s->links[i];

        if (!n->used || !n->up || n->id == incoming || n->bloom == NULL) {
            continue;
        }
        if (iw_bloom_test(n->bloom, dst->bytes, JNET_NODE_ID_SIZE)) {
            iwf_send_frame(s, n->id, frame, len);
            sent = 1;
        }
    }
    if (sent == 0) {
        iwf_stat(s, s->has_parent ? JNET_ROUTE_STAT_LOOKUP_DEAD_INCOMING
                                 : JNET_ROUTE_STAT_LOOKUP_DEAD_ROOT,
                1);
    }
    return sent ? 0 : -1;
}

static size_t iwf_build_lookup(uint8_t *out, size_t cap, uint64_t request_id,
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

/*
 * Canonical digest signed by the notify generator. The destination (the node
 * that produced a successful NOTIFY or an ACK) signs; relays only forward the
 * frame. The digest covers every field that affects the result.
 */
static int iwf_notify_digest(uint8_t type, uint64_t request_id,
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

    if (path_len > IW_MAX_PATH_NODES || coord_len > IWF_COORD_CAP ||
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

static size_t iwf_build_notify(iwf_state *s, uint8_t *out, size_t cap,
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

    if (path_len > IW_MAX_PATH_NODES || coord_len > IWF_COORD_CAP ||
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
        iwf_put_tag(out, &pos, coord[i]);
    }
    if (!iw_put_varint(out, cap, &pos, seq)) {
        return 0;
    }
    if (signature != NULL && signature_len != 0) {
        /* A relay re-emits the frame unchanged; preserve the origin's sig. */
        if (cap - pos >= 10u + signature_len &&
            iw_put_varint(out, cap, &pos, signature_len)) {
            memcpy(out + pos, signature, signature_len);
            pos += signature_len;
        }
    } else if ((type == (uint8_t)IW_PKT_PROTO_PATH_NOTIFY ||
                type == (uint8_t)IW_PKT_DATA_ACK) &&
               s->host.sign != NULL && iwf_id_equal(&s->self, dst)) {
        uint8_t digest[32];
        uint8_t sig[JNET_SIG_MAX_SIGNATURE];
        size_t sig_len = sizeof(sig);

        if (iwf_notify_digest(type, request_id, origin, dst, path, path_len,
                              coord, coord_len, seq, digest) &&
            s->host.sign(s->host.ctx, digest, sizeof(digest), sig,
                         &sig_len) == JNET_OK &&
            sig_len != 0 && sig_len <= 128u) {
            if (cap - pos >= 10u + sig_len &&
                iw_put_varint(out, cap, &pos, sig_len)) {
                memcpy(out + pos, sig, sig_len);
                pos += sig_len;
            }
        }
    }
    return pos;
}

static int iwf_parse_notify(const uint8_t *body, size_t len, size_t *pos,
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
        !iwf_take(body, len, pos, origin->bytes, sizeof(*origin)) ||
        !iwf_take(body, len, pos, dst->bytes, sizeof(*dst)) ||
        !iw_get_varint(body, len, pos, &count) ||
        count > IW_MAX_PATH_NODES ||
        (size_t)count * JNET_NODE_ID_SIZE > len - *pos) {
        return 0;
    }
    if (count != 0 && !iwf_take(body, len, pos, path,
                               (size_t)count * JNET_NODE_ID_SIZE)) {
        return 0;
    }
    if (!iw_get_varint(body, len, pos, &ccount) ||
        ccount > IWF_COORD_CAP ||
        (size_t)ccount * IW_TAG_BYTES > len - *pos) {
        return 0;
    }
    for (i = 0; i < (size_t)ccount; ++i) {
        coord[i] = iwf_get_tag(body, pos);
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

static int iwf_verify_notify(iwf_state *s, uint8_t type, uint64_t request_id,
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
    if (!iwf_notify_digest(type, request_id, origin, dst, path, path_len,
                           coord, coord_len, seq, digest)) {
        return 0;
    }
    return jnet_crypto_verify(JNET_ALG_SIG_ED25519, sig_pk, sig_pk_len, digest,
                              sizeof(digest), sig, sig_len) == JNET_OK;
}

static iwf_pending *iwf_pending_new_ex(iwf_state *s, uint64_t request_id,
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

static iwf_pending *iwf_pending_new(iwf_state *s, uint64_t request_id,
                                  const jnet_node_id *dst)
{
    return iwf_pending_new_ex(s, request_id, dst, 0, 0);
}

static iwf_pending *iwf_pending_find(iwf_state *s, uint64_t request_id)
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

static iwf_pending *iwf_pending_for_data(iwf_state *s, uint64_t data_id)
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

static iwf_pending *iwf_pending_for_dst(iwf_state *s, const jnet_node_id *dst)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING; ++i) {
        if (s->pending[i].used && s->pending[i].internal &&
            iwf_id_equal(&s->pending[i].dst, dst)) {
            return &s->pending[i];
        }
    }
    return NULL;
}

static iwf_pending_data *iwf_data_find(iwf_state *s, uint64_t request_id);

static void iwf_data_retry_dst(iwf_state *s, const jnet_node_id *dst,
                              jnet_time_ms delay)
{
    size_t i;

    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        iwf_pending_data *d = &s->pending_data[i];

        if (!d->used || d->wire_sent || !iwf_id_equal(&d->dst, dst)) {
            continue;
        }
        if (d->attempts >= 3u) {
            iwf_data_clear(s, d);
        } else {
            d->retry_at = s->now + delay;
        }
    }
}

static void iwf_complete_lookup(iwf_state *s, iwf_pending *p, jnet_status status,
                               const jnet_node_id *path, size_t path_len)
{
    int internal = p->internal;
    jnet_node_id full[IW_MAX_PATH_NODES + 1u];

    if (status == JNET_OK) {
        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_OK, 1);
    } else if (status == JNET_ERR_TIMEOUT) {
        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_TIMEOUT, 1);
    } else {
        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_NO_ROUTE, 1);
    }
    size_t full_len = 0;
    size_t i;

    if (status == JNET_OK) {
        full[full_len++] = s->self;
        for (i = 0; i < path_len && full_len < IW_MAX_PATH_NODES + 1u; ++i) {
            if (!iwf_id_equal(&path[i], &s->self)) {
                full[full_len++] = path[i];
            }
        }
    }
    if (internal) {
        iwf_data_retry_dst(s, &p->dst,
                          status == JNET_OK ? 1u : 200u);
    }
    if (!internal && s->host.lookup_result != NULL) {
        s->host.lookup_result(s->host.ctx, &p->dst, p->request_id, status,
                              status == JNET_OK ? full : NULL,
                              status == JNET_OK ? full_len : 0u);
    }
    p->used = 0;
}

static int iwf_throttle_allow(iwf_state *s, const jnet_node_id *dst)
{
    jnet_time_ms window = s->cfg.lookup_timeout_ms / 4u;
    iwf_throttle *slot = NULL;
    size_t i;

    if (window < 100u) {
        window = 100u;
    }
    for (i = 0; i < sizeof(s->throttle) / sizeof(s->throttle[0]); ++i) {
        iwf_throttle *t = &s->throttle[i];

        if (t->used && iwf_id_equal(&t->dst, dst)) {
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

static int iwf_start_internal_lookup(iwf_state *s, iwf_pending_data *d,
                                    int force)
{
    uint8_t frame[IW_FRAME_MAX];
    uint64_t request_id;
    iwf_pending *p;
    size_t len;

    d->wire_sent = 0;
    if (d->attempts >= 3u || iwf_pending_for_data(s, d->request_id) != NULL ||
        iwf_pending_for_dst(s, &d->dst) != NULL) {
        return 0;
    }
    if (!force && !iwf_throttle_allow(s, &d->dst)) {
        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_THROTTLED, 1);
        return 1;
    }
    request_id = IW_INTERNAL_LOOKUP_BIT | (++s->next_lookup_id);
    p = iwf_pending_new_ex(s, request_id, &d->dst, 1, d->request_id);
    if (p == NULL) {
        return -1;
    }
    len = iwf_build_lookup(frame, sizeof(frame), request_id, &s->self, &d->dst,
                          s->cfg.max_hops != 0 ? s->cfg.max_hops
                                               : IW_TTL_MAX,
                          NULL, 0);
    if (len == 0 || iwf_forward_lookup(s, &d->dst, frame, len,
                                      JNET_LINK_NONE) != 0) {
        iwf_complete_lookup(s, p, JNET_ERR_NO_ROUTE, NULL, 0);
        return -1;
    }
    return 0;
}

static int iwf_allow_broken(iwf_state *s)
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
static uint64_t iwf_next_path_seq(iwf_state *s)
{
    uint64_t next = s->now * 1000u;

    if (next <= s->path_seq) {
        next = s->path_seq + 1u;
    }
    s->path_seq = next;
    return next;
}

static void iwf_send_notify_link(iwf_state *s, jnet_link_id link,
                                const jnet_node_id *origin,
                                const jnet_node_id *dst, uint64_t request_id,
                                uint8_t type, const jnet_node_id *path,
                                size_t path_len, const uint64_t *coord,
                                uint8_t coord_len, uint64_t seq)
{
    uint8_t frame[IW_FRAME_MAX];
    size_t len = iwf_build_notify(s, frame, sizeof(frame), request_id, origin,
                                 dst, type, path, path_len, coord, coord_len,
                                 seq, NULL, 0);

    if (len != 0) {
        iwf_send_frame(s, link, frame, len);
    }
}

static void iwf_send_notify_coord(iwf_state *s, const jnet_node_id *origin,
                                 const jnet_node_id *dst, uint64_t request_id,
                                 uint8_t type, const uint64_t *coord,
                                 uint8_t coord_len, uint64_t seq)
{
    uint8_t frame[IW_FRAME_MAX];
    size_t len;

    if (type == (uint8_t)IW_PKT_PROTO_PATH_BROKEN && !iwf_allow_broken(s)) {
        return;
    }
    len = iwf_build_notify(s, frame, sizeof(frame), request_id, origin, dst,
                          type, NULL, 0, coord, coord_len, seq, NULL, 0);
    if (len == 0) {
        return;
    }
    if (coord != NULL && coord_len != 0) {
        uint64_t watermark = UINT64_MAX;

        if (iwf_forward_coord(s, origin, coord, coord_len, &watermark, frame,
                             len, JNET_LINK_NONE) == 0) {
            return;
        }
    }
    (void)iwf_forward_lookup(s, origin, frame, len, JNET_LINK_NONE);
}

static void iwf_send_ack(iwf_state *s, const jnet_node_id *src,
                        const jnet_node_id *dst, uint64_t request_id,
                        const uint64_t *from, uint8_t from_len)
{
    iwf_send_notify_coord(s, src, dst, request_id, (uint8_t)IW_PKT_DATA_ACK,
                         from, from_len, 0);
}

static void iwf_handle_infos(iwf_state *s, jnet_link_id link,
                             const uint8_t *body, size_t len)
{
    uint64_t count;
    size_t pos = 0;
    int changed = 0;
    uint64_t i;

    (void)link;
    if (!iw_get_varint(body, len, &pos, &count) ||
        count > 2u * (IWF_COORD_CAP + 1u)) {
        return;
    }
    for (i = 0; i < count; ++i) {
        jnet_node_id key;
        jnet_node_id parent;
        uint64_t seq;
        uint64_t depth;
        uint64_t port;
        uint64_t sig_len_raw;
        uint64_t psig_len_raw;
        const uint8_t *sig;
        const uint8_t *psig;

        if (!iwf_take(body, len, &pos, key.bytes, sizeof(key)) ||
            !iwf_take(body, len, &pos, parent.bytes, sizeof(parent)) ||
            !iw_get_varint(body, len, &pos, &seq) ||
            !iw_get_varint(body, len, &pos, &depth) ||
            !iw_get_varint(body, len, &pos, &port) ||
            !iw_get_varint(body, len, &pos, &sig_len_raw) ||
            !iw_get_varint(body, len, &pos, &psig_len_raw) ||
            depth > 254u || sig_len_raw > IWF_INFO_SIG_LEN ||
            psig_len_raw > IWF_INFO_SIG_LEN ||
            sig_len_raw > len - pos) {
            return;
        }
        sig = body + pos;
        pos += (size_t)sig_len_raw;
        if (psig_len_raw > len - pos) {
            return;
        }
        psig = body + pos;
        pos += (size_t)psig_len_raw;
        if (iwf_id_equal(&key, &s->self) || jnet_node_id_is_zero(&key) ||
            jnet_node_id_is_zero(&parent)) {
            continue;
        }
        if (iwf_info_requires_signature(s)) {
            if (sig_len_raw != IWF_INFO_SIG_LEN ||
                !iwf_info_verify(s, &key, &parent, port, seq,
                                 (uint32_t)depth, sig,
                                 (size_t)sig_len_raw)) {
                iwf_stat(s, JNET_ROUTE_STAT_SIGNED_INFO_BAD, 1);
                continue;
            }
            if (!iwf_id_equal(&key, &parent) &&
                (psig_len_raw != IWF_INFO_SIG_LEN ||
                 !iwf_info_verify_psig(s, &key, &parent, port, seq,
                                       (uint32_t)depth, psig,
                                       (size_t)psig_len_raw))) {
                iwf_stat(s, JNET_ROUTE_STAT_SIGNED_INFO_BAD, 1);
                continue;
            }
            iwf_stat(s, JNET_ROUTE_STAT_SIGNED_INFO_OK, 1);
        }
        iwf_info_store(s, &key, &parent, port, seq, (uint32_t)depth,
                       sig, (size_t)sig_len_raw, psig, (size_t)psig_len_raw);
        changed = 1;
    }
    if (changed) {
        iwf_recompute(s);
    }
}

static void iwf_handle_announce_sig(iwf_state *s, jnet_link_id link,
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
    iwf_neighbor *n = iwf_link_by_id(s, link);

    if (n == NULL ||
        !iwf_take(body, len, &pos, sender.bytes, sizeof(sender)) ||
        !iwf_take(body, len, &pos, hash, sizeof(hash)) ||
        !iw_get_varint(body, len, &pos, &sig_len_raw) ||
        sig_len_raw == 0 || sig_len_raw > JNET_SIG_MAX_SIGNATURE ||
        sig_len_raw > len - pos) {
        return;
    }
    sig = body + pos;
    if (!iwf_id_equal(&sender, &n->peer) || !n->announce_hash_valid ||
        memcmp(hash, n->announce_hash, sizeof(hash)) != 0 ||
        s->host.lookup_key == NULL) {
        return;
    }
    if (s->host.lookup_key(s->host.ctx, &sender, sig_pk, &sig_pk_len, pq_pk,
                           &pq_pk_len) != JNET_OK) {
        return; /* key not gossiped yet */
    }
    if (jnet_crypto_verify(JNET_ALG_SIG_ED25519, sig_pk, sig_pk_len, hash,
                           sizeof(hash), sig, (size_t)sig_len_raw) != JNET_OK) {
        if (!n->announce_bad) {
            n->announce_bad = 1;
            iwf_recompute(s);
        }
        return;
    }
    n->announce_bad = 0;
}

static void iwf_handle_announce(iwf_state *s, jnet_link_id link,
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
    uint64_t peer_port = 0;
    uint64_t sport[IWF_COORD_CAP];
    uint64_t sport_len = 0;
    int has_announce_seq = 0;
    int has_peer_port = 0;
    int has_sport = 0;
    int port_changed = 0;
    size_t pos = 0;
    size_t i;
    const uint8_t *bloom_data;
    iwf_neighbor *n = iwf_link_by_id(s, link);

    if (n == NULL || !iwf_take(body, len, &pos, sender.bytes, sizeof(sender)) ||
        !iwf_take(body, len, &pos, root.bytes, sizeof(root)) ||
        !iwf_take(body, len, &pos, parent.bytes, sizeof(parent)) ||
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
        coord[i] = iwf_get_tag(body, &pos);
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
    if (pos < len) {
        if (!iw_get_varint(body, len, &pos, &peer_port)) {
            return;
        }
        has_peer_port = 1;
    }
    if (pos < len) {
        if (!iw_get_varint(body, len, &pos, &sport_len) ||
            sport_len > IWF_COORD_CAP) {
            return;
        }
        for (i = 0; i < (size_t)sport_len; ++i) {
            if (!iw_get_varint(body, len, &pos, &sport[i])) {
                return;
            }
        }
        has_sport = 1;
    }
    if (has_announce_seq && n->announce_seq != 0 &&
        announce_seq <= n->announce_seq) {
        /* Duplicates still prove liveness, but must not roll back state. */
        n->last_seen = s->now;
        iwf_stat(s, JNET_ROUTE_STAT_ANNOUNCE_STALE, 1);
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
        if (!iwf_neighbor_coord_set(s, n, coord, (uint8_t)coord_len)) {
            n->coord_ok = 0;
        }
    }
    n->coord_ok = coord_len != 0 &&
                  n->coord != NULL &&
                  coord[0] == iwf_tag_of(&root) &&
                  coord[coord_len - 1u] == iwf_tag_of(&sender) &&
                  coord_len == depth + 1u &&
                  !iwf_coord_has_dup(coord, (size_t)coord_len);
    if (n->coord_ok && !jnet_node_id_is_zero(&parent) &&
        !iwf_id_equal(&parent, &sender)) {
        if (coord_len < 2u ||
            coord[coord_len - 2u] != iwf_tag_of(&parent)) {
            n->coord_ok = 0;
        }
    }
    if (has_sport && sport_len != 0 && sport_len == depth + 1u &&
        sport[0] == iwf_tag_of(&root)) {
        if (!n->port_ok || n->port_len != (uint8_t)sport_len ||
            memcmp(n->port_coord, sport,
                   (size_t)sport_len * sizeof(uint64_t)) != 0) {
            port_changed = 1;
        }
        if (!iwf_port_coord_set(s, n, sport, (uint8_t)sport_len)) {
            n->port_ok = 0;
        }
    } else if (has_sport) {
        n->port_ok = 0;
    }
    {
        uint64_t old_peer_port = n->peer_port;

        if (has_peer_port && peer_port != 0) {
            n->peer_port = peer_port;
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
        iwf_recompute(s);
        if (s->has_parent && s->parent_link == link) {
            /*
             * A changed parent-side port invalidates the port we advertise
             * upward, and recompute may not run when the parent itself is
             * unchanged. Re-publish self info so descendents rebuild paths.
             */
            if (port_changed ||
                (old_peer_port != 0 && n->peer_port != old_peer_port)) {
                /*
                 * Rebuild our path now, but let the next periodic announce
                 * propagate it instead of flooding every link from inside a
                 * receive handler.
                 */
                iwf_refresh_self_port(s);
                iwf_info_store_self(s);
            }
            iwf_refresh_coord(s);
        }
    }
}

static size_t iwf_build_traffic(uint64_t request_id, const jnet_node_id *src,
                               const jnet_node_id *dst, uint8_t ttl,
                               const uint64_t *coord, uint8_t coord_len,
                               uint64_t watermark, const uint64_t *from,
                               uint8_t from_len, uint64_t path_seq,
                               const uint8_t *data, size_t len, uint8_t *out,
                               size_t cap)
{
    size_t pos = 0;
    size_t i;

    if (coord_len > IWF_COORD_CAP || from_len > IWF_COORD_CAP ||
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
        iwf_put_tag(out, &pos, coord[i]);
    }
    if (!iw_put_varint(out, cap, &pos, watermark)) {
        return 0;
    }
    if (!iw_put_varint(out, cap, &pos, from_len)) {
        return 0;
    }
    for (i = 0; i < from_len; ++i) {
        iwf_put_tag(out, &pos, from[i]);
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

static iwf_pending_data *iwf_data_find(iwf_state *s, uint64_t request_id)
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

static iwf_pending_data *iwf_data_new(iwf_state *s, const jnet_node_id *dst,
                                    const uint8_t *data, size_t len)
{
    size_t i;

    if (len > s->cfg.max_payload) {
        return NULL;
    }
    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        if (!s->pending_data[i].used) {
            iwf_pending_data *p = &s->pending_data[i];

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

static int iwf_data_transmit(iwf_state *s, iwf_pending_data *p)
{
    uint8_t frame[IW_FRAME_MAX];
    const uint64_t *coord = NULL;
    uint8_t coord_len = 0;
    uint64_t self_coord[IWF_COORD_CAP];
    size_t self_len = 0;
    const uint64_t *from = NULL;
    uint8_t from_len = 0;
    uint64_t watermark = UINT64_MAX;
    uint64_t path_seq = 0;
    uint8_t ttl = s->cfg.max_hops != 0 ? s->cfg.max_hops : IW_TTL_MAX;
    size_t len;
    iwf_path_entry *pe = iwf_path_find(s, &p->dst);

    if (s->cfg.use_coords) {
        self_len = iwf_build_port_coord(s, &s->self, self_coord,
                                        IWF_COORD_CAP);
        if (self_len != 0) {
            from = self_coord;
            from_len = (uint8_t)self_len;
        }
    }
    if (pe != NULL) {
        path_seq = pe->seq;
        pe->expires = s->now + (s->cfg.lookup_timeout_ms * 2u);
    }
    if (s->cfg.use_coords) {
        iwf_coord_entry *ce = iwf_coord_find(s, &p->dst);

        if (ce != NULL && self_len != 0 && ce->coord[0] == self_coord[0]) {
            coord = ce->coord;
            coord_len = ce->coord_len;
            path_seq = ce->seq;
            ce->expires = s->now + (s->cfg.lookup_timeout_ms * 2u);
        }
    }
    if (coord != NULL) {
        watermark = iwf_coord_dist(coord, coord_len, self_coord, self_len);
        iwf_stat(s, JNET_ROUTE_STAT_COORD_DATA, 1);
    }
    len = iwf_build_traffic(p->request_id, &s->self, &p->dst, ttl, coord,
                           coord_len, watermark, from, from_len, path_seq,
                           p->data, p->len, frame, sizeof(frame));
    if (len == 0 && coord_len != 0) {
        coord = NULL;
        coord_len = 0;
        watermark = UINT64_MAX;
        len = iwf_build_traffic(p->request_id, &s->self, &p->dst, ttl, NULL, 0,
                               watermark, from, from_len, path_seq, p->data,
                               p->len, frame, sizeof(frame));
    }
    if (len == 0) {
        return -1;
    }
    if (coord != NULL) {
        int rc = iwf_forward_coord(s, &p->dst, coord, coord_len, &watermark,
                                   frame, len, JNET_LINK_NONE);

        p->wire_sent = rc == 0;
        return rc;
    }
    {
        int rc = iwf_forward(s, &p->dst, frame, len, JNET_LINK_NONE);

        p->wire_sent = rc == 0;
        return rc;
    }
}

static void iwf_handle_data(iwf_state *s, jnet_link_id link,
                           const uint8_t *frame, size_t len)
{
    uint64_t request_id;
    uint64_t coord_len_raw;
    uint64_t coord[IWF_COORD_CAP];
    uint64_t from_len_raw;
    uint64_t from[IWF_COORD_CAP];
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
        !iwf_take(frame, len, &pos, src.bytes, sizeof(src)) ||
        !iwf_take(frame, len, &pos, dst.bytes, sizeof(dst)) ||
        !iwf_take(frame, len, &pos, &ttl, sizeof(ttl))) {
        return;
    }
    ttl_pos = pos - 1u;
    if (!iw_get_varint(frame, len, &pos, &coord_len_raw) ||
        coord_len_raw > IWF_COORD_CAP ||
        coord_len_raw * IW_TAG_BYTES > len - pos) {
        return;
    }
    for (i = 0; i < (size_t)coord_len_raw; ++i) {
        coord[i] = iwf_get_tag(frame, &pos);
    }
    if (!iw_get_varint(frame, len, &pos, &watermark) ||
        !iw_get_varint(frame, len, &pos, &from_len_raw) ||
        from_len_raw > IWF_COORD_CAP ||
        from_len_raw * IW_TAG_BYTES > len - pos) {
        return;
    }
    for (i = 0; i < (size_t)from_len_raw; ++i) {
        from[i] = iwf_get_tag(frame, &pos);
    }
    if (!iw_get_varint(frame, len, &pos, &path_seq)) {
        return;
    }
    coord_len = (uint8_t)coord_len_raw;
    from_len = (uint8_t)from_len_raw;
    payload = frame + pos;
    payload_len = len - pos;
    if (iwf_id_equal(&dst, &s->self)) {
        if (s->host.deliver != NULL) {
            s->host.deliver(s->host.ctx, &src, &dst, payload, payload_len);
        }
        if (!s->cfg.disable_data_ack) {
            iwf_send_ack(s, &src, &dst, request_id, from, from_len);
        }
        return;
    }
    if (ttl <= 1u) {
        iwf_stat(s, JNET_ROUTE_STAT_DATA_BROKEN, 1);
        iwf_send_notify_coord(s, &src, &dst, request_id,
                             (uint8_t)IW_PKT_PROTO_PATH_BROKEN, from, from_len,
                             path_seq);
        return;
    }
    /*
     * Forward in place: only TTL changes on a normal hop. Rebuilding the
     * frame copied the entire 64 KB payload at every intermediate node.
     */
    ((uint8_t *)(uintptr_t)frame)[ttl_pos] = (uint8_t)(ttl - 1u);
    if (coord_len != 0) {
        if (iwf_forward_coord(s, &dst, coord, coord_len, &watermark, frame, len,
                              link) == 0) {
            return;
        }
    } else if (iwf_forward(s, &dst, frame, len, link) == 0) {
        return;
    }
    iwf_stat(s, JNET_ROUTE_STAT_DATA_BROKEN, 1);
    iwf_send_notify_coord(s, &src, &dst, request_id,
                         (uint8_t)IW_PKT_PROTO_PATH_BROKEN, from, from_len,
                         path_seq);
}

static void iwf_handle_lookup(iwf_state *s, jnet_link_id link,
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
        !iwf_take(body, len, &pos, origin.bytes, sizeof(origin)) ||
        !iwf_take(body, len, &pos, dst.bytes, sizeof(dst)) ||
        !iw_get_varint(body, len, &pos, &path_count) ||
        path_count > IW_MAX_PATH_NODES ||
        (size_t)path_count * JNET_NODE_ID_SIZE > len - pos ||
        (path_count != 0 &&
         !iwf_take(body, len, &pos, path,
                  (size_t)path_count * JNET_NODE_ID_SIZE))) {
        return;
    }
    if (iwf_id_equal(&dst, &s->self)) {
        if ((request_id & IW_INTERNAL_LOOKUP_BIT) == 0) {
            iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_HIT, 1);
        }
        if ((size_t)path_count < IW_MAX_PATH_NODES &&
            !iwf_path_contains(path, (size_t)path_count, &s->self)) {
            path[path_count++] = s->self;
        }
        {
            uint64_t dcoord[IWF_COORD_CAP];
            size_t dlen = iwf_build_port_coord(s, &s->self, dcoord,
                                               IWF_COORD_CAP);

            iwf_send_notify_link(s, link, &origin, &dst, request_id,
                                (uint8_t)IW_PKT_PROTO_PATH_NOTIFY,
                                path, (size_t)path_count, dcoord,
                                (uint8_t)dlen, iwf_next_path_seq(s));
        }
        return;
    }
    if (ttl <= 1u) {
        size_t send_len = (size_t)path_count;

        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_TTL, 1);
        if (send_len < IW_MAX_PATH_NODES &&
            !iwf_path_contains(path, send_len, &s->self)) {
            path[send_len++] = s->self;
        }
        iwf_send_notify_link(s, link, &origin, &dst, request_id,
                            (uint8_t)IW_PKT_PROTO_PATH_BROKEN, path, send_len,
                            NULL, 0, 0);
        return;
    }
    if ((size_t)path_count >= IW_MAX_PATH_NODES - 1u) {
        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_PATH_FULL, 1);
        iwf_send_notify_link(s, link, &origin, &dst, request_id,
                            (uint8_t)IW_PKT_PROTO_PATH_BROKEN, path,
                            (size_t)path_count, NULL, 0, 0);
        return;
    }
    path[path_count++] = s->self;
    iwf_reverse_store(s, request_id, &origin, &dst, link);
    {
        uint8_t frame[IW_FRAME_MAX];
        size_t frame_len = iwf_build_lookup(frame, sizeof(frame), request_id,
                                           &origin, &dst, (uint8_t)(ttl - 1u),
                                           path, (size_t)path_count);

        if (frame_len == 0 ||
            iwf_forward_lookup(s, &dst, frame, frame_len, link) != 0) {
            iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_DEAD_END, 1);
            iwf_send_notify_link(s, link, &origin, &dst, request_id,
                                (uint8_t)IW_PKT_PROTO_PATH_BROKEN, path,
                                (size_t)path_count, NULL, 0, 0);
        }
    }
}

static void iwf_handle_notify(iwf_state *s, jnet_link_id link,
                             const uint8_t *body, size_t len, int broken)
{
    uint64_t request_id;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id path[IW_MAX_PATH_NODES];
    uint64_t coord[IWF_COORD_CAP];
    size_t coord_len = 0;
    size_t path_len = 0;
    uint64_t seq = 0;
    size_t pos = 0;
    const uint8_t *sig = NULL;
    size_t sig_len = 0;
    iwf_pending *p;

    if (!iwf_parse_notify(body, len, &pos, &request_id, &origin, &dst,
                         path, &path_len, coord, &coord_len, &seq, &sig,
                         &sig_len)) {
        return;
    }
    if (!broken &&
        !iwf_verify_notify(s, (uint8_t)IW_PKT_PROTO_PATH_NOTIFY, request_id,
                           &origin, &dst, path, path_len, coord, coord_len,
                           seq, sig, sig_len)) {
        return;
    }
    if (broken) {
        if (seq == 0) {
            iwf_path_remove(s, &dst);
        } else {
            iwf_path_entry *pe = iwf_path_find(s, &dst);
            iwf_coord_entry *ce = iwf_coord_find(s, &dst);

            if (pe != NULL && pe->seq <= seq) {
                iwf_path_remove(s, &dst);
            }
            if (ce != NULL && ce->seq <= seq) {
                iwf_coord_remove(s, &dst);
            }
        }
    } else {
        iwf_cache_notify_path(s, &dst, path, path_len, seq);
        iwf_coord_store(s, &dst, coord, coord_len, seq);
    }
    if (iwf_id_equal(&origin, &s->self)) {
        p = iwf_pending_find(s, request_id);
        if (p != NULL) {
            if (broken) {
                /*
                 * PATH_BROKEN is advisory. A multicast lookup may have other
                 * live branches whose NOTIFY is still in flight; failing the
                 * whole lookup on the first broken branch caused most of the
                 * 5000/10000 no-route losses. Keep waiting for a successful
                 * NOTIFY or the normal lookup timeout.
                 */
                iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_BROKEN, 1);
                return;
            }
            iwf_complete_lookup(s, p, JNET_OK, path, path_len);
            return;
        }
        if (broken) {
            iwf_pending_data *d = iwf_data_find(s, request_id);

            if (d != NULL) {
                /* Keep the frame and refresh the lookup instead of dropping it
                 * on the third broken branch. */
                d->attempts = 0;
                d->wire_sent = 0;
                (void)iwf_start_internal_lookup(s, d, 0);
            }
        }
        return;
    }
    {
        uint8_t frame[IW_FRAME_MAX];
        size_t frame_len = iwf_build_notify(
            s, frame, sizeof(frame), request_id, &origin, &dst,
            broken ? (uint8_t)IW_PKT_PROTO_PATH_BROKEN
                   : (uint8_t)IW_PKT_PROTO_PATH_NOTIFY,
            path, path_len, coord, (uint8_t)coord_len, seq, sig, sig_len);

        if (frame_len != 0) {
            jnet_link_id back = JNET_LINK_NONE;

            if (iwf_notify_path_link(s, path, path_len, &back) ||
                iwf_reverse_take(s, request_id, &origin, &dst, &back)) {
                iwf_send_frame(s, back, frame, frame_len);
            } else {
                int routed = 0;

                if (coord_len != 0) {
                    uint64_t watermark = UINT64_MAX;

                    routed = iwf_forward_coord(s, &origin, coord, coord_len,
                                              &watermark, frame, frame_len,
                                              link) == 0;
                }
                if (!routed) {
                    iwf_stat(s, JNET_ROUTE_STAT_NOTIFY_REVERSE_MISS, 1);
                    (void)iwf_forward_lookup(s, &origin, frame, frame_len,
                                            link);
                }
            }
        }
    }
}

static void iwf_handle_ack(iwf_state *s, jnet_link_id link,
                          const uint8_t *body, size_t len)
{
    uint64_t request_id;
    jnet_node_id origin;
    jnet_node_id dst;
    jnet_node_id path[IW_MAX_PATH_NODES];
    uint64_t coord[IWF_COORD_CAP];
    size_t coord_len = 0;
    size_t path_len = 0;
    uint64_t seq = 0;
    size_t pos = 0;
    const uint8_t *sig = NULL;
    size_t sig_len = 0;

    if (!iwf_parse_notify(body, len, &pos, &request_id, &origin, &dst,
                         path, &path_len, coord, &coord_len, &seq, &sig,
                         &sig_len)) {
        return;
    }
    if (!iwf_verify_notify(s, (uint8_t)IW_PKT_DATA_ACK, request_id, &origin,
                           &dst, path, path_len, coord, coord_len, seq, sig,
                           sig_len)) {
        return;
    }
    if (iwf_id_equal(&origin, &s->self)) {
        iwf_pending_data *d = iwf_data_find(s, request_id);

        if (d != NULL) {
            iwf_data_clear(s, d);
        }
        return;
    }
    {
        uint8_t frame[IW_FRAME_MAX];
        size_t frame_len = iwf_build_notify(s, frame, sizeof(frame),
                                           request_id, &origin, &dst,
                                           (uint8_t)IW_PKT_DATA_ACK,
                                           path, path_len, coord,
                                           (uint8_t)coord_len, seq, sig,
                                           sig_len);

        if (frame_len != 0) {
            uint64_t watermark = UINT64_MAX;

            if (coord_len != 0 &&
                iwf_forward_coord(s, &origin, coord, coord_len, &watermark,
                                 frame, frame_len, link) == 0) {
                return;
            }
            (void)iwf_forward_lookup(s, &origin, frame, frame_len, link);
        }
    }
}

static jnet_status iwf_init(void *state_ptr, const jnet_route_config *config,
                           const jnet_route_host *host)
{
    iwf_state *s = (iwf_state *)state_ptr;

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
    s->links_max = (uint16_t)config->max_links;
    s->broken_tokens = IW_BROKEN_BURST;
    iwf_update_coord(s);
    iwf_refresh_self_port(s);
    iwf_info_store_self(s);
    return JNET_OK;
}

static void iwf_fini(void *state_ptr)
{
    iwf_state *s = (iwf_state *)state_ptr;
    size_t i;

    if (s == NULL) {
        return;
    }
    for (i = 0; i < s->links_cap; ++i) {
        iw_bloom_free(s, s->links[i].bloom);
        s->links[i].bloom = NULL;
        if (s->links[i].coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, s->links[i].coord);
            s->links[i].coord = NULL;
            s->links[i].coord_cap = 0;
        }
        if (s->links[i].port_coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, s->links[i].port_coord);
            s->links[i].port_coord = NULL;
            s->links[i].port_cap = 0;
            s->links[i].port_len = 0;
            s->links[i].port_ok = 0;
        }
    }
    if (s->links != NULL) {
        s->host.alloc.free(s->host.alloc.ctx, s->links);
        s->links = NULL;
        s->links_cap = 0;
    }
    for (i = 0; i < IW_MAX_COORDS; ++i) {
        if (s->coords[i].coord != NULL) {
            s->host.alloc.free(s->host.alloc.ctx, s->coords[i].coord);
            s->coords[i].coord = NULL;
            s->coords[i].coord_cap = 0;
            s->coords[i].coord_len = 0;
        }
    }
    for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
        iwf_data_clear(s, &s->pending_data[i]);
    }
}

static jnet_status iwf_event(void *state_ptr, const jnet_route_event *event)
{
    iwf_state *s = (iwf_state *)state_ptr;

    if (s == NULL || event == NULL) {
        return JNET_ERR_INVALID;
    }
    s->now = event->now_ms;
    switch (event->kind) {
    case JNET_ROUTE_EV_LINK_UP: {
        iwf_neighbor *n = iwf_link_by_id(s, event->link);

        if (n == NULL) {
            n = iwf_link_alloc(s, event->link);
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
        n->port = (uint64_t)event->link;
        n->peer_port = 0;
        n->port_len = 0;
        n->port_ok = 0;
        n->latency_ms = event->metrics.latency_ms;
        n->last_seen = s->now;
        if (n->bloom == NULL) {
            n->bloom = iw_bloom_new(s);
            if (n->bloom == NULL) {
                return JNET_ERR_NOMEM;
            }
        }
        iw_bloom_init(n->bloom);
        iwf_recompute(s);
        iwf_announce_all(s);
        return JNET_OK;
    }
    case JNET_ROUTE_EV_LINK_DOWN: {
        iwf_neighbor *n = iwf_link_by_id(s, event->link);

        if (n != NULL) {
            n->up = 0;
            n->coord_len = 0;
            n->coord_ok = 0;
            if (n->coord != NULL) {
                s->host.alloc.free(s->host.alloc.ctx, n->coord);
                n->coord = NULL;
                n->coord_cap = 0;
            }
            if (n->port_coord != NULL) {
                s->host.alloc.free(s->host.alloc.ctx, n->port_coord);
                n->port_coord = NULL;
                n->port_cap = 0;
            }
            n->port_len = 0;
            n->port_ok = 0;
            iwf_path_invalidate_peer(s, &n->peer);
            if (s->has_parent && s->parent_link == n->id) {
                s->has_parent = 0;
            }
            iw_bloom_free(s, n->bloom);
            n->bloom = NULL;
            n->used = 0;
        }
        iwf_recompute(s);
        iwf_announce_all(s);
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
            iwf_handle_heartbeat(s, event->link, event->data + pos,
                                 event->len - pos);
            break;
        case IW_PKT_PROTO_SIG_REQ:
            iwf_handle_sig_req(s, event->link, event->data + pos,
                               event->len - pos);
            break;
        case IW_PKT_PROTO_SIG_RES:
            iwf_handle_sig_res(s, event->link, event->data + pos,
                               event->len - pos);
            break;
        case IW_PKT_PROTO_ANNOUNCE:
            iwf_handle_announce(s, event->link, event->data + pos,
                               event->len - pos);
            break;
        case IW_PKT_ANNOUNCE_SIG:
            iwf_handle_announce_sig(s, event->link, event->data + pos,
                                    event->len - pos);
            break;
        case IW_PKT_ROUTER_INFO:
            iwf_handle_infos(s, event->link, event->data + pos,
                             event->len - pos);
            break;
        case IW_PKT_TRAFFIC:
            iwf_handle_data(s, event->link, event->data, event->len);
            break;
        case IW_PKT_PROTO_PATH_LOOKUP:
            iwf_handle_lookup(s, event->link, event->data + pos,
                             event->len - pos);
            break;
        case IW_PKT_PROTO_PATH_NOTIFY:
            iwf_handle_notify(s, event->link, event->data + pos,
                             event->len - pos, 0);
            break;
        case IW_PKT_PROTO_PATH_BROKEN:
            iwf_handle_notify(s, event->link, event->data + pos,
                             event->len - pos, 1);
            break;
        case IW_PKT_DATA_ACK:
            iwf_handle_ack(s, event->link, event->data + pos,
                          event->len - pos);
            break;
        default:
            break;
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_SEND: {
        iwf_pending_data *p;

        if (event->data == NULL && event->len != 0) {
            return JNET_ERR_INVALID;
        }
        if (event->len > s->cfg.max_payload) {
            return JNET_ERR_LIMIT;
        }
        if (iwf_id_equal(&event->dst, &s->self)) {
            if (s->host.deliver != NULL) {
                s->host.deliver(s->host.ctx, &s->self, &event->dst,
                                event->data, event->len);
            }
            return JNET_OK;
        }
        if (s->cfg.disable_data_ack) {
            iwf_pending_data local;

            memset(&local, 0, sizeof(local));
            local.used = 1;
            local.request_id = ++s->next_data_id;
            if (local.request_id == 0) {
                local.request_id = ++s->next_data_id;
            }
            local.dst = event->dst;
            local.data = (uint8_t *)(uintptr_t)event->data;
            local.len = event->len;
            if (!iwf_data_have_route(s, &event->dst)) {
                (void)iwf_start_internal_lookup(s, &local, 0);
                return JNET_OK;
            }
            (void)iwf_data_transmit(s, &local);
            return JNET_OK;
        }
        p = iwf_data_new(s, &event->dst, event->data, event->len);
        if (p == NULL) {
            return JNET_ERR_FULL;
        }
        if (!iwf_data_have_route(s, &event->dst)) {
            /*
             * Ironwood queues traffic as a rumor while the pathfinder runs.
             * Without this, the first packet to an unknown destination went
             * out by greedy/coords and could be lost before any lookup.
             */
            if (iwf_start_internal_lookup(s, p, 0) == 0) {
                iwf_stat(s, JNET_ROUTE_STAT_DATA_RUMOR, 1);
                return JNET_OK;
            }
        }
        if (iwf_data_transmit(s, p) != 0) {
            p->retry_at = s->now + 200u;
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_LOOKUP: {
        uint8_t frame[IW_FRAME_MAX];
        size_t len;
        iwf_pending *p;
        uint64_t request_id = event->request_id;

        iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_START, 1);
        if (iwf_id_equal(&event->dst, &s->self)) {
            jnet_node_id path[1] = { s->self };

            if (s->host.lookup_result != NULL) {
                s->host.lookup_result(s->host.ctx, &event->dst,
                                      event->request_id, JNET_OK, path, 1);
            }
            iwf_stat(s, JNET_ROUTE_STAT_LOOKUP_OK, 1);
            return JNET_OK;
        }
        p = iwf_pending_new(s, request_id, &event->dst);
        if (p == NULL) {
            return JNET_ERR_FULL;
        }
        len = iwf_build_lookup(frame, sizeof(frame), request_id, &s->self,
                              &event->dst,
                              s->cfg.max_hops != 0 ? s->cfg.max_hops
                                                   : IW_TTL_MAX,
                              NULL, 0);
        if (len == 0 ||
            iwf_forward_lookup(s, &event->dst, frame, len, JNET_LINK_NONE) !=
                0) {
            iwf_complete_lookup(s, p, JNET_ERR_NO_ROUTE, NULL, 0);
        }
        return JNET_OK;
    }
    case JNET_ROUTE_EV_TICK: {
        size_t i;
        int stale = 0;

        for (i = 0; i < IW_MAX_PENDING; ++i) {
            if (s->pending[i].used &&
                s->now >= s->pending[i].expires) {
                iwf_complete_lookup(s, &s->pending[i], JNET_ERR_TIMEOUT,
                                   NULL, 0);
            }
        }
        for (i = 0; i < IW_MAX_PENDING_DATA; ++i) {
            iwf_pending_data *d = &s->pending_data[i];

            if (!d->used) {
                continue;
            }
            if (s->now >= d->expires) {
                iwf_data_clear(s, d);
                continue;
            }
            if (d->retry_at != 0 && s->now >= d->retry_at) {
                ++d->attempts;
                if (d->attempts >= 3u) {
                    /*
                     * Refresh the path after a few fruitless attempts but never
                     * drop the frame early: the upper layer already considers
                     * it sent. Only the TTL or an ACK releases it.
                     */
                    d->attempts = 0;
                    d->wire_sent = 0;
                    (void)iwf_start_internal_lookup(s, d, 0);
                }
                if (iwf_data_transmit(s, d) != 0) {
                    d->retry_at = s->now + 200u;
                } else {
                    d->retry_at = 0;
                }
            }
        }
        for (i = 0; i < s->links_cap; ++i) {
            iwf_neighbor *n = &s->links[i];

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
            iwf_recompute(s);
        }
        /*
         * The parent may be slow or the first SIG_RES may be lost. Retry the
         * psig request from the tick path; iwf_send_sig_req is rate-limited.
         */
        if (iwf_info_requires_signature(s) && s->has_parent &&
            s->self_stmt_valid &&
            s->self_psig_len != IWF_INFO_SIG_LEN) {
            iwf_info_store_self(s);
        }
        if (s->cfg.heartbeat_interval_ms != 0 &&
            s->now - s->last_heartbeat >= s->cfg.heartbeat_interval_ms) {
            iwf_heartbeat_all(s);
        }
        if (s->now - s->last_announce >= s->cfg.announce_interval_ms) {
            iwf_announce_all(s);
        }
        return JNET_OK;
    }
    default:
        return JNET_OK;
    }
}

static size_t iwf_route_snapshot(void *state, jnet_route_entry *out,
                                 size_t max)
{
    iwf_state *s = (iwf_state *)state;
    size_t total = 0;
    size_t written = 0;
    size_t i;

    if (s == NULL) {
        return 0;
    }
    for (i = 0; i < IW_MAX_PATHS; ++i) {
        const iwf_path_entry *p = &s->paths[i];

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

static const jnet_route_algo_ops ironwood_full_ops = {
    "ironwood_full",
    JNET_ROUTE_ABI_VERSION,
    sizeof(iwf_state),
    iwf_init,
    iwf_fini,
    iwf_event,
    NULL,
    iwf_route_snapshot,
    NULL
};

const jnet_route_algo_ops *jnet_route_algo_ironwood_full(void)
{
    return &ironwood_full_ops;
}
