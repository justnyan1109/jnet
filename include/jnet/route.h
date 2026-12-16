#ifndef JNET_ROUTE_H
#define JNET_ROUTE_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/alloc.h"
#include "jnet/export.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_ROUTE_ABI_VERSION 6u
#define JNET_MAP_MAX_COORDS 32u
#define JNET_MAP_FLAG_SELF 0x01u
#define JNET_MAP_FLAG_PEER 0x02u
#define JNET_MAP_FLAG_UP 0x04u
#define JNET_MAP_FLAG_COORDS 0x08u
#define JNET_MAP_FLAG_KNOWN 0x10u
#define JNET_MAP_FLAG_CLIENT 0x20u
#define JNET_MAP_FLAG_FEDERATION 0x40u
#define JNET_MAP_FLAG_RELAY 0x80u
#define JNET_MAP_FLAG_STORAGE 0x100u
#define JNET_MAP_FLAG_BEACON 0x200u
#define JNET_MAP_FLAG_CAP_MASK                                                \
    (JNET_MAP_FLAG_CLIENT | JNET_MAP_FLAG_FEDERATION | JNET_MAP_FLAG_RELAY |  \
     JNET_MAP_FLAG_STORAGE | JNET_MAP_FLAG_BEACON)

typedef struct jnet_map_entry {
    jnet_node_id id;
    jnet_node_id parent;
    jnet_node_id root;
    uint64_t coords[JNET_MAP_MAX_COORDS];
    uint8_t coords_len;
    uint8_t depth;
    uint32_t latency_ms;
    jnet_time_ms last_seen_ms;
    uint32_t flags;
    uint8_t ipv6[16];
} jnet_map_entry;

/* A cached path-cache entry: destination and next hop. */
typedef struct jnet_route_entry {
    jnet_node_id dst;
    jnet_node_id next;
    jnet_time_ms expires_ms;
} jnet_route_entry;

/*
 * Pure routing model.
 *
 * The model never opens sockets, reads clocks, allocates from the OS directly,
 * performs crypto, or spawns threads. The host feeds events and receives
 * callbacks. This is the boundary that makes a routing algorithm replaceable
 * and simulatable in-process.
 *
 * Callbacks are synchronous. A callback MUST NOT re-enter jnet_route_dispatch()
 * on the same route object; enqueue the resulting event instead.
 */

typedef enum jnet_route_event_kind {
    JNET_ROUTE_EV_TICK = 0,      /* advance timers */
    JNET_ROUTE_EV_LINK_UP,       /* link became usable */
    JNET_ROUTE_EV_LINK_DOWN,     /* link became unusable */
    JNET_ROUTE_EV_LINK_METRICS,  /* link quality changed */
    JNET_ROUTE_EV_RECV,          /* bytes arrived on a link */
    JNET_ROUTE_EV_SEND,          /* local payload for a destination */
    JNET_ROUTE_EV_LOOKUP         /* resolve destination path */
} jnet_route_event_kind;

/*
 * Optional diagnostics emitted through jnet_route_host.stat. Algorithms may
 * emit a subset; counters are additive, gauges are absolute.
 */
typedef enum jnet_route_stat {
    JNET_ROUTE_STAT_LOOKUP_START = 1,
    JNET_ROUTE_STAT_LOOKUP_OK,
    JNET_ROUTE_STAT_LOOKUP_TIMEOUT,
    JNET_ROUTE_STAT_LOOKUP_NO_ROUTE,
    JNET_ROUTE_STAT_LOOKUP_BROKEN,
    JNET_ROUTE_STAT_LOOKUP_DEAD_END,
    JNET_ROUTE_STAT_LOOKUP_TTL,
    JNET_ROUTE_STAT_LOOKUP_PATH_FULL,
    JNET_ROUTE_STAT_NOTIFY_REVERSE_MISS,
    JNET_ROUTE_STAT_DATA_BROKEN,
    JNET_ROUTE_STAT_LOOKUP_HIT,
    JNET_ROUTE_STAT_LOOKUP_DEAD_ROOT,
    JNET_ROUTE_STAT_LOOKUP_DEAD_INCOMING,
    JNET_ROUTE_STAT_PATH_STALE,
    JNET_ROUTE_STAT_COORD_DATA,
    JNET_ROUTE_STAT_COORD_ROUTE,
    JNET_ROUTE_STAT_COORD_FALLBACK,
    JNET_ROUTE_STAT_COORD_NO_ROOT,
    JNET_ROUTE_STAT_COORD_NO_CHILD,
    JNET_ROUTE_STAT_COORD_NO_PARENT,
    JNET_ROUTE_STAT_DATA_RUMOR,
    JNET_ROUTE_STAT_ANNOUNCE_STALE,
    JNET_ROUTE_STAT_LOOKUP_THROTTLED,
    JNET_ROUTE_STAT_SIGNED_INFO_OK,
    JNET_ROUTE_STAT_SIGNED_INFO_BAD
} jnet_route_stat;

typedef struct jnet_route_event {
    jnet_route_event_kind kind;
    jnet_time_ms now_ms;

    jnet_link_id link;          /* LINK_*, RECV */
    jnet_node_id peer;          /* LINK_UP: peer on the new link */
    jnet_link_metrics metrics;  /* LINK_UP, LINK_METRICS */

    const uint8_t *data;        /* RECV, SEND: opaque payload/bytes */
    size_t len;

    jnet_node_id dst;           /* SEND, LOOKUP */
    uint64_t request_id;        /* LOOKUP: echoed in lookup_result */
} jnet_route_event;

struct jnet_locator_ops;

typedef struct jnet_route_config {
    jnet_node_id self;

    jnet_time_ms announce_interval_ms;
    /* Lightweight liveness probe. 0 disables; full announces still run on
     * topology changes and at announce_interval_ms. */
    jnet_time_ms heartbeat_interval_ms;
    jnet_time_ms parent_timeout_ms;
    jnet_time_ms parent_hold_ms;
    jnet_time_ms lookup_timeout_ms;
    jnet_time_ms cache_ttl_ms;
    jnet_time_ms pending_ttl_ms;

    uint16_t max_links;
    uint16_t max_depth;
    uint16_t max_payload;

    uint8_t lookup_ttl;
    uint8_t max_hops;
    uint8_t root_seq_bump; /* 1: increment root_seq on partition */
    uint8_t use_locator;   /* legacy: use jnet_locator_flood() */
    uint8_t use_bloom_data; /* 1: route data by subtree Bloom */
    uint8_t use_coords;     /* 1: use Ironwood-style tree coordinates for data */
    /* Fire-and-forget data: do not keep per-packet DATA_ACK state. For an L3
     * overlay the transport above (TCP) already retransmits; disabling this
     * removes a per-fragment ACK/pending round trip. */
    uint8_t disable_data_ack;
    const struct jnet_locator_ops *locator_ops; /* preferred: explicit locator */
    uint32_t latency_hysteresis_ms;
} jnet_route_config;

/*
 * Host callbacks.
 *
 * send:             transmit opaque bytes on a link. May copy.
 * deliver:          deliver a payload that reached this node.
 * lookup_result:    answer to JNET_ROUTE_EV_LOOKUP. path is a sequence of
 *                   node IDs starting at this node and ending at dst.
 *                   path is NULL when status != JNET_OK.
 * parent_changed:   tree parent changed; parent is NULL when this node is root.
 * log:              optional diagnostics; may be NULL.
 */
typedef struct jnet_route_host {
    void *ctx;
    jnet_allocator alloc;

    jnet_status (*send)(void *ctx, jnet_link_id link, const uint8_t *data,
                        size_t len);
    void (*deliver)(void *ctx, const jnet_node_id *src, const jnet_node_id *dst,
                    const uint8_t *data, size_t len);
    void (*lookup_result)(void *ctx, const jnet_node_id *dst, uint64_t request_id,
                          jnet_status status, const jnet_node_id *path,
                          size_t path_len);
    void (*parent_changed)(void *ctx, jnet_link_id link, const jnet_node_id *parent);
    /* Optional route diagnostics; counters are additive, gauges absolute. */
    void (*stat)(void *ctx, jnet_route_stat stat, uint64_t value);
    void (*log)(void *ctx, int level, const char *message);
    /* Optional: sign a domain-separated digest with the node identity. */
    jnet_status (*sign)(void *ctx, const uint8_t *data, size_t len,
                        uint8_t *sig, size_t *sig_len);
    /* Optional: self-certifying key lookup by node id (key directory). */
    jnet_status (*lookup_key)(void *ctx, const jnet_node_id *id,
                              uint8_t *sig_pk, size_t *sig_len,
                              uint8_t *pq_pk, size_t *pq_len);
} jnet_route_host;

typedef struct jnet_route_algo_ops {
    const char *name;
    uint32_t abi_version;
    size_t state_size;

    jnet_status (*init)(void *state, const jnet_route_config *config,
                        const jnet_route_host *host);
    void (*fini)(void *state);
    jnet_status (*event)(void *state, const jnet_route_event *event);
    /* Optional: copy a bounded map snapshot. Return the total number of
     * entries, even when out/max are smaller. */
    size_t (*map_snapshot)(void *state, jnet_map_entry *out, size_t max);
    /* Optional: copy cached destination -> next-hop entries. */
    size_t (*route_snapshot)(void *state, jnet_route_entry *out, size_t max);
    /* Optional: 1 when the backend already has a next hop/coords for dst. */
    int (*has_route)(void *state, const jnet_node_id *dst);
} jnet_route_algo_ops;

typedef struct jnet_route jnet_route;

JNET_API jnet_route_config jnet_route_config_default(jnet_node_id self);

JNET_API jnet_status jnet_route_create(const jnet_route_algo_ops *ops,
                                       const jnet_route_config *config,
                                       const jnet_route_host *host,
                                       jnet_route **out);
JNET_API void jnet_route_destroy(jnet_route *route);
JNET_API jnet_status jnet_route_dispatch(jnet_route *route,
                                         const jnet_route_event *event);
JNET_API const char *jnet_route_name(const jnet_route *route);
/* Copy a point-in-time map snapshot from the routing backend. Returns the
 * total number of entries; writes at most max. Backends without a snapshot
 * return 0. */
JNET_API size_t jnet_route_map_snapshot(const jnet_route *route,
                                        jnet_map_entry *out, size_t max);
/* Copy cached destination -> next-hop entries. */
JNET_API size_t jnet_route_snapshot(const jnet_route *route,
                                    jnet_route_entry *out, size_t max);
/* 1 when a cached next hop/direct link/coords exist for dst. This is a
 * fast-path check, not a guarantee that the destination is alive. */
JNET_API int jnet_route_has_route(const jnet_route *route,
                                  const jnet_node_id *dst);

/* Legacy reference algorithm: Yggdrasil-inspired tree + locator. Kept for
 * comparison and fallback; not the default. */
JNET_API const jnet_route_algo_ops *jnet_route_algo_tree(void);
/* Compact Ironwood model: the default backend. Bounded state, 64-bit tags,
 * path cache; wire-incompatible with the exact backend. */
JNET_API const jnet_route_algo_ops *jnet_route_algo_ironwood(void);
/* Exact-Ironwood behavior-port: routerInfo exchange, strict ancestry and
 * port coordinates. Opt-in (JNET_BACKEND_FULL=1) and wire-incompatible with
 * the compact backend; jnet wire and security layers still apply. */
JNET_API const jnet_route_algo_ops *jnet_route_algo_ironwood_full(void);
/* Copy of compact Ironwood with sticky parent hold/hysteresis for sparse
 * degree 3-5 mesh overlays. Wire-compatible with jnet_route_algo_ironwood. */
JNET_API const jnet_route_algo_ops *jnet_route_algo_ironwood_mesh(void);
/* Native link-state mesh backend: signed-link neighbour advertisements,
 * shortest-path next hops and hop-by-hop forwarding without root/parent. */
JNET_API const jnet_route_algo_ops *jnet_route_algo_mesh(void);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ROUTE_H */
